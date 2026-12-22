package service

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/tidwall/gjson"
)

// Opt in only on the final, authorized native Messages hop. Use the same policy
// for generation and token counting. Other protocols retain the original split.
var systemCacheBoundaryEnabled = os.Getenv("ANYTOKEN_ZERO_SYSTEM_CACHE_BOUNDARY") == "true"

func nativeDualAnchor(body []byte) []byte {
	if systemCacheBoundaryEnabled {
		body = alignSystemCacheBoundary(body)
	}
	return experimentalDualAnchor(body)
}

// alignSystemCacheBoundary moves a single trailing LF across a system text
// boundary. This keeps the original cold write intact on models that trim an
// end-of-system LF but tokenize it differently before a new system block.
// Never synthesize text, move content between roles or adjust response usage.
func alignSystemCacheBoundary(body []byte) []byte {
	if len(body) > 256*1024 || !gjson.GetBytes(body, "system.1.cache_control").Exists() {
		return body
	}
	switch gjson.GetBytes(body, "model").String() {
	case "claude-opus-5-6", "claude-sonnet-5-6", "claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5", "claude-fable-5-2", "claude-fable-5-1", "claude-opus-5":
	default:
		return body
	}
	if !utf8.Valid(body) || !validJSONUnicodeEscapes(body) {
		return body
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if rejectDuplicateJSON(dec) != nil {
		return body
	}
	if _, err := dec.Token(); err != io.EOF {
		return body
	}
	root := gjson.ParseBytes(body)
	for k := range root.Map() {
		switch k {
		case "model", "system", "messages", "max_tokens", "stream", "temperature", "top_p", "top_k", "stop_sequences", "metadata":
		default:
			return body
		}
	}
	messages := root.Get("messages")
	if !messages.IsArray() || len(messages.Array()) != 1 || messages.Get("0.role").String() != "user" ||
		messages.Get("0.content").Type != gjson.String || len(messages.Get("0").Map()) != 2 {
		return body
	}
	blocks := root.Get("system")
	if !blocks.IsArray() || len(blocks.Array()) != 2 {
		return body
	}
	for i, b := range blocks.Array() {
		if b.Get("type").String() != "text" || b.Get("text").Type != gjson.String {
			return body
		}
		cc := b.Get("cache_control")
		if !cc.Exists() && i == 0 && len(b.Map()) == 2 {
			continue
		}
		if len(b.Map()) != 3 || cc.Get("type").String() != "ephemeral" {
			return body
		}
		if ttl := cc.Get("ttl"); ttl.Exists() {
			if ttl.String() != "5m" || len(cc.Map()) != 2 {
				return body
			}
		} else if len(cc.Map()) != 1 {
			return body
		}
	}
	a, b := root.Get("system.0.text"), root.Get("system.1.text")
	if !strings.HasSuffix(a.Str, "\n") || len(a.Str) < 513 || len(b.Str) < 512 ||
		strings.Contains(a.Str, "```") || strings.Contains(b.Str, "```") ||
		strings.Contains(a.Str, "~~~") || strings.Contains(b.Str, "~~~") {
		return body
	}
	last, _ := utf8.DecodeLastRuneInString(a.Str[:len(a.Str)-1])
	first, _ := utf8.DecodeRuneInString(b.Str)
	if !unicode.IsPunct(last) || (!unicode.IsLetter(first) && !unicode.IsDigit(first)) {
		return body
	}
	// Preserve JSON escaping, all other fields and byte length verbatim. Array
	// order guarantees that the two quoted strings occur in this order.
	end, start := a.Index+len(a.Raw)-1, b.Index+1
	n := 2
	if strings.HasSuffix(a.Raw, `\u000a"`) || strings.HasSuffix(a.Raw, `\u000A"`) {
		n = 6
	}
	if end-n <= a.Index || end >= start || start >= len(body) ||
		!bytes.Equal(body[a.Index:end+1], []byte(a.Raw)) || !bytes.HasPrefix(body[b.Index:], []byte(b.Raw)) {
		return body
	}
	out := bytes.Clone(body)
	copy(out[end-n:], body[end:start])
	copy(out[start-n:], body[end-n:end])
	return out
}
