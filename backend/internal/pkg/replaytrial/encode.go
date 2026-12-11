package replaytrial

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"reflect"
	"regexp"
	"strings"

	"github.com/Wei-Shaw/sub2api/internal/util/logredact"
)

const omitted = "[omitted]"

var obviousCredential = regexp.MustCompile("(?i)(?:bearer[ \\t]+[A-Za-z0-9._~+/=-]{8,}|sk-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9_]{16,}|-----BEGIN [A-Z ]*PRIVATE KEY-----[\\s\\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$))")
var protected = []string{"authorization", "api_key", "apikey", "x-api-key", "cookie", "set-cookie", "token", "secret", "password", "access_token", "refresh_token", "client_secret"}

func clean(v any, depth int) any {
	if depth > 48 {
		return omitted
	}
	switch val := v.(type) {
	case map[string]any:
		if kind, ok := val["type"].(string); ok {
			switch strings.ToLower(kind) {
			case "image", "image_url", "input_image", "image_generation_call", "document", "input_file", "input_audio", "audio", "file", "base64":
				return map[string]any{"type": kind, "content": omitted}
			}
		}
		for k, item := range val {
			switch strings.ToLower(k) {
			case "authorization", "proxy-authorization", "api_key", "api-key", "apikey", "x-api-key", "cookie", "set-cookie", "token", "access_token", "refresh_token", "id_token", "secret", "client_secret", "password", "credential", "credentials", "headers", "data", "b64_json", "file_data", "inlinedata", "inline_data", "signature", "encrypted_content", "thinking":
				val[k] = omitted
			default:
				val[k] = clean(item, depth+1)
			}
		}
	case []any:
		for i, item := range val {
			val[i] = clean(item, depth+1)
		}
	case string:
		if strings.Contains(strings.ToLower(val), ";base64,") {
			return omitted
		}
		// Tool arguments/results are sometimes JSON serialized within a string.
		trimmed := strings.TrimSpace(val)
		if len(trimmed) > 1 && (trimmed[0] == '{' || trimmed[0] == '[') && json.Valid([]byte(trimmed)) {
			b, err := json.Marshal(clean(decode([]byte(trimmed)), depth+1))
			if err == nil {
				return string(b)
			}
		}
		if trimmed == "" {
			return val
		}
		text := obviousCredential.ReplaceAllString(logredact.RedactText(trimmed, protected...), "[redacted]")
		if trimmed == text {
			return val
		}
		at := strings.Index(val, trimmed)
		return val[:at] + text + val[at+len(trimmed):]
	}
	return v
}
func decode(raw []byte) any {
	if !json.Valid(raw) {
		return omitted
	}
	var v any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if d.Decode(&v) != nil {
		return omitted
	}
	return v
}

func cleanStream(raw []byte) []any {
	var frames []any
	for line := range bytes.SplitSeq(raw, []byte{'\n'}) {
		data, ok := bytes.CutPrefix(bytes.TrimSpace(line), []byte("data:"))
		if !ok {
			continue
		}
		data = bytes.TrimSpace(data)
		if bytes.Equal(data, []byte("[DONE]")) {
			frames = append(frames, "[DONE]")
			continue
		}
		frames = append(frames, clean(decode(data), 0))
	}
	return frames
}

func encode(r *capture) ([]byte, error) {
	r.Request = clean(decode(r.input), 0)
	if r.ForwardObserved && !bytes.Equal(r.input, r.forward) {
		before, _ := r.Request.(map[string]any)
		after, ok := clean(decode(r.forward), 0).(map[string]any)
		if ok {
			for k, v := range after {
				prev, exists := before[k]
				if !exists || !reflect.DeepEqual(prev, v) {
					if r.ForwardChanged == nil {
						r.ForwardChanged = make(map[string]any)
					}
					r.ForwardChanged[k] = v
				}
			}
			for k := range before {
				if _, ok := after[k]; !ok {
					r.ForwardRemoved = append(r.ForwardRemoved, k)
				}
			}
		} else {
			r.ForwardObserved = false
		}
	}
	r.forward = nil
	if r.Stream {
		r.Response = cleanStream(r.output)
	} else {
		r.Response = clean(decode(r.output), 0)
	}
	r.input = nil
	r.output = nil
	var buf bytes.Buffer
	z, err := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	if err != nil {
		return nil, err
	}
	if err = json.NewEncoder(z).Encode(r); err != nil {
		return nil, err
	}
	if err = z.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
