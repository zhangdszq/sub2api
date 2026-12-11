package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/replaytrial/slsstore"
	sls "github.com/aliyun/aliyun-log-go-sdk"
)

const store = "app-log"

type event struct {
	Time   int64             `json:"time"`
	Fields map[string]string `json:"fields"`
}
type batch struct {
	Topic  string  `json:"topic"`
	Events []event `json:"events"`
}
type writer struct{ client sls.ClientInterface }

var creds = regexp.MustCompile(`(?i)(Bearer[ \t]+[A-Za-z0-9._~+/=-]{8,}|sk-[A-Za-z0-9_-]{12,}|LTAI[A-Za-z0-9]{16,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})`)
var sensitive = regexp.MustCompile(`(?i)(?:^|[_-])(password|passwd|secret|authorization|access[_-]?token|refresh[_-]?token|api[_-]?key|cookie|set[_-]?cookie|request[_-]?body|response[_-]?body|raw[_-]?body|body[_-]?preview|messages|prompt)(?:$|[_-]value$)`)
var assignments = regexp.MustCompile(`(?i)((?:password|passwd|client_secret|access_token|refresh_token|api[_-]?key|authorization|cookie)["']?[ \t]*[:=][ \t]*["']?)[^"'\s,;&}]+`)
var queryParam = regexp.MustCompile(`([?&][A-Za-z0-9_.%~-]+)=([^&#\s"']*)`)

func cleanText(s string) string {
	return queryParam.ReplaceAllString(assignments.ReplaceAllString(creds.ReplaceAllString(s, "[redacted]"), "${1}[redacted]"), "${1}=[redacted]")
}
func cleanJSON(v any) any {
	switch x := v.(type) {
	case map[string]any:
		for k, y := range x {
			if sensitive.MatchString(k) {
				x[k] = "[redacted]"
			} else {
				x[k] = cleanJSON(y)
			}
		}
	case []any:
		for i, y := range x {
			x[i] = cleanJSON(y)
		}
	case string:
		return cleanText(x)
	}
	return v
}
func cleanValue(k, v string) string {
	if sensitive.MatchString(k) {
		return "[redacted]"
	}
	if k == "extra" || k == "message" {
		at := strings.IndexByte(v, '{')
		if at >= 0 {
			var doc any
			d := json.NewDecoder(strings.NewReader(v[at:]))
			d.UseNumber()
			if json.Valid([]byte(v[at:])) && d.Decode(&doc) == nil {
				b, e := json.Marshal(cleanJSON(doc))
				if e == nil {
					return cleanText(v[:at]) + string(b)
				}
			}
		}
	}
	return cleanText(v)
}
func category(e error) string {
	var api *sls.Error
	if errors.As(e, &api) {
		return api.Code
	}
	return fmt.Sprintf("%T", e)
}
func (w writer) put(b batch) error {
	if len(b.Events) == 0 {
		return nil
	}
	group := &sls.LogGroup{Topic: &b.Topic}
	for _, e := range b.Events {
		if e.Time < time.Now().Add(-30*24*time.Hour).Unix()-30 || e.Time > time.Now().Unix()+180 {
			return errors.New("event timestamp outside retention")
		}
		ts := uint32(e.Time)
		l := &sls.Log{Time: &ts}
		for k, v := range e.Fields {
			v = cleanValue(k, v)
			l.Contents = append(l.Contents, &sls.LogContent{Key: &k, Value: &v})
		}
		group.Logs = append(group.Logs, l)
	}
	if group.Size() > 4*1024*1024 {
		if len(b.Events) < 2 {
			return errors.New("single event exceeds archive limit")
		}
		mid := len(b.Events) / 2
		if e := w.put(batch{b.Topic, b.Events[:mid]}); e != nil {
			return e
		}
		return w.put(batch{b.Topic, b.Events[mid:]})
	}
	if e := w.client.PutLogs(slsstore.Project, store, group); e != nil {
		return fmt.Errorf("SLS write %s", category(e))
	}
	return nil
}
func (w writer) pipe() error {
	scan := bufio.NewScanner(os.Stdin)
	scan.Buffer(make([]byte, 65536), 32<<20)
	for scan.Scan() {
		var b batch
		if e := json.Unmarshal(scan.Bytes(), &b); e != nil {
			return errors.New("invalid archive batch")
		}
		if e := w.put(b); e != nil {
			return e
		}
		fmt.Printf("ok %d\n", len(b.Events))
	}
	return scan.Err()
}
func id(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
func main() {
	if len(os.Args) < 2 {
		os.Exit(2)
	}
	c, e := slsstore.NewClient()
	if e != nil {
		log.Fatal("role client unavailable")
	}
	defer c.Close()
	w := writer{c}
	switch os.Args[1] {
	case "pipe":
		e = w.pipe()
	case "rds", "rds-verify", "rds-prune", "rds-stats":
		e = w.rds(os.Args[1])
	case "index":
		e = w.index()
	case "status":
		e = w.status()
	default:
		os.Exit(2)
	}
	if e != nil {
		log.Fatal(e)
	}
}
