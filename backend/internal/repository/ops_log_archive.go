package repository

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/replaytrial/slsstore"
	"github.com/Wei-Shaw/sub2api/internal/service"
	sls "github.com/aliyun/aliyun-log-go-sdk"
)

const archiveStore = "app-log"

var arcClient = sync.OnceValues(slsstore.NewClient)
var indexLiteral = regexp.MustCompile(`^[a-zA-Z0-9_:@./-]{1,256}$`)

type archiveQuery struct {
	client        sls.ClientInterface
	start, end    int64
	search, where string
}

func (a archiveQuery) get(ctx context.Context, query string, limit int64) ([]map[string]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r, e := a.client.GetLogs(slsstore.Project, archiveStore, "ops-rds", a.start, a.end, query, limit, 0, true)
	if e != nil || !r.IsComplete() {
		return nil, errors.New("SLS operations log query unavailable")
	}
	return r.Logs, nil
}
func archiveEnabled() bool { return os.Getenv("ANYTOKEN_OPS_LOG_SLS_READ") == "true" }

// Exact indexed values narrow the search. Inputs outside the restricted search
// grammar are compared locally; user-supplied syntax never enters the query.
func makeArchiveQuery(f *service.OpsSystemLogFilter, now time.Time) (archiveQuery, bool) {
	lo, hi := now.Add(-30*24*time.Hour), now
	if f.StartTime != nil && f.StartTime.After(lo) {
		lo = *f.StartTime
	}
	if f.EndTime != nil && f.EndTime.Before(hi) {
		hi = *f.EndTime
	}
	a := archiveQuery{start: lo.Unix(), end: hi.Unix() + 1, search: "ops_visible:1", where: fmt.Sprintf("event_us >= %d AND event_us < %d", lo.UnixMicro(), hi.UnixMicro())}
	filtered := strings.TrimSpace(f.Query) != ""
	for _, p := range [][2]string{{"host", f.Host}, {"level", strings.ToLower(f.Level)}, {"component", f.Component}, {"request_id", f.RequestID}, {"client_request_id", f.ClientRequestID}, {"platform", f.Platform}, {"model", f.Model}} {
		if v := strings.TrimSpace(p[1]); v != "" {
			if indexLiteral.MatchString(v) {
				a.search += " AND " + p[0] + ":" + strconv.Quote(v)
			} else {
				filtered = true
			}
		}
	}
	for _, p := range []struct {
		k string
		v *int64
	}{{"user_id", f.UserID}, {"account_id", f.AccountID}, {"api_key_id", f.APIKeyID}} {
		if p.v != nil && *p.v > 0 {
			a.search += fmt.Sprintf(" AND %s:%d", p.k, *p.v)
		}
	}
	return a, filtered
}
func archiveRow(m map[string]string) (*service.OpsSystemLog, error) {
	id, e := strconv.ParseInt(m["ops_id"], 10, 64)
	if e != nil {
		return nil, e
	}
	stamp, e := time.Parse(time.RFC3339Nano, m["created_at"])
	if e != nil {
		return nil, e
	}
	n := &service.OpsSystemLog{ID: id, CreatedAt: stamp, Host: m["host"], Level: m["level"], Component: m["component"], Message: m["message"], RequestID: m["request_id"], ClientRequestID: m["client_request_id"], Platform: m["platform"], Model: m["model"]}
	for k, out := range map[string]**int64{"user_id": &n.UserID, "account_id": &n.AccountID, "api_key_id": &n.APIKeyID} {
		if val := m[k]; val != "" {
			i, e := strconv.ParseInt(val, 10, 64)
			if e != nil {
				return nil, e
			}
			*out = &i
		}
	}
	if v := m["extra"]; v != "" && v != "{}" {
		if e := json.Unmarshal([]byte(v), &n.Extra); e != nil {
			return nil, e
		}
	}
	return n, nil
}
func (a archiveQuery) page(ctx context.Context, at, size int) ([]map[string]string, error) {
	q := fmt.Sprintf("%s | SELECT ops_id, max(event_us) AS us FROM log WHERE %s GROUP BY ops_id ORDER BY us DESC, ops_id DESC LIMIT %d,%d", a.search, a.where, at, size)
	ids, e := a.get(ctx, q, int64(size))
	if e != nil {
		return nil, e
	}
	result := make([]map[string]string, 0, len(ids))
	for i := 0; i < len(ids); i += 100 {
		group := ids[i:min(i+100, len(ids))]
		terms := make([]string, len(group))
		for j, row := range group {
			v, e := strconv.ParseInt(row["ops_id"], 10, 64)
			if e != nil {
				return nil, e
			}
			terms[j] = fmt.Sprintf("ops_id:%d", v)
		}
		rows, e := a.get(ctx, "("+strings.Join(terms, " OR ")+")", 1000)
		if e != nil {
			return nil, e
		}
		byID := map[string]map[string]string{}
		for _, r := range rows {
			byID[r["ops_id"]] = r
		}
		for _, row := range group {
			r, found := byID[row["ops_id"]]
			if !found {
				return nil, errors.New("SLS operation record temporarily unavailable")
			}
			result = append(result, r)
		}
	}
	return result, nil
}

// Match the dashboard's SQL ILIKE substring search, including its wildcards.
func archiveMatcher(q string) (*regexp.Regexp, error) {
	if q == "" {
		return nil, nil
	}
	var b strings.Builder
	b.WriteString("(?is)")
	escaped := false
	for _, c := range q {
		switch {
		case escaped:
			b.WriteString(regexp.QuoteMeta(string(c)))
			escaped = false
		case c == '\\':
			escaped = true
		case c == '%':
			b.WriteString(".*")
		case c == '_':
			b.WriteByte('.')
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	if escaped {
		b.WriteString(`\\`)
	}
	return regexp.Compile(b.String())
}
func listArchive(ctx context.Context, f *service.OpsSystemLogFilter) (*service.OpsSystemLogList, error) {
	if f == nil {
		f = &service.OpsSystemLogFilter{}
	}
	page, size := max(1, f.Page), f.PageSize
	if size <= 0 {
		size = 50
	}
	size = min(size, 200)
	out := &service.OpsSystemLogList{Page: page, PageSize: size, Logs: []*service.OpsSystemLog{}}
	a, filterLocal := makeArchiveQuery(f, time.Now())
	if a.end <= a.start {
		return out, nil
	}
	c, e := arcClient()
	if e != nil {
		return nil, e
	}
	a.client = c
	rows, e := a.get(ctx, fmt.Sprintf("%s | SELECT count(DISTINCT ops_id) AS n FROM log WHERE %s", a.search, a.where), 1)
	if e != nil {
		return nil, e
	}
	if len(rows) != 1 {
		return nil, errors.New("incomplete SLS operation count")
	}
	total, e := strconv.Atoi(rows[0]["n"])
	if e != nil {
		return nil, e
	}
	if page-1 > int(^uint(0)>>1)/size {
		return nil, errors.New("page index too large")
	}
	offset := (page - 1) * size
	if !filterLocal {
		out.Total = total
		if offset >= total {
			return out, nil
		}
		rows, e := a.page(ctx, offset, size)
		if e != nil {
			return nil, e
		}
		for _, r := range rows {
			v, e := archiveRow(r)
			if e != nil {
				return nil, e
			}
			out.Logs = append(out.Logs, v)
		}
		return out, nil
	}
	match, e := archiveMatcher(strings.TrimSpace(f.Query))
	if e != nil {
		return nil, e
	}
	for at := 0; at < total; at += 500 {
		rows, e := a.page(ctx, at, 500)
		if e != nil {
			return nil, e
		}
		for _, r := range rows {
			found := true
			for _, p := range [][2]string{{"host", f.Host}, {"component", f.Component}, {"request_id", f.RequestID}, {"client_request_id", f.ClientRequestID}, {"platform", f.Platform}, {"model", f.Model}} {
				if x := strings.TrimSpace(p[1]); x != "" && r[p[0]] != x {
					found = false
					break
				}
			}
			if !found || match != nil && !(match.MatchString(r["message"]) || match.MatchString(r["extra"]) || match.MatchString(r["request_id"]) || match.MatchString(r["client_request_id"])) {
				continue
			}
			if out.Total >= offset && len(out.Logs) < size {
				v, e := archiveRow(r)
				if e != nil {
					return nil, e
				}
				out.Logs = append(out.Logs, v)
			}
			out.Total++
		}
	}
	return out, nil
}
