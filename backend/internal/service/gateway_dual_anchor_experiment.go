package service

// This research-only transformer is deliberately not wired to request paths.
// Tenant-scoped policy and the final outbound sequence must be reviewed first.
import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// Startup-only snapshot; absent or malformed config always disables the feature.
var experimentalDualAnchorConfig = loadDualAnchorConfig(os.Getenv)
var experimentalDualAnchorActivation = experimentalDualAnchorConfig.enabled

// rejectDuplicateJSON checks every object, including nested tool schemas. Ambiguous
// client input must not be reinterpreted using a different JSON parser.
func rejectDuplicateJSON(dec *json.Decoder) error {
	t, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := t.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			k, e := dec.Token()
			if e != nil {
				return e
			}
			key, ok := k.(string)
			if !ok || seen[key] {
				return io.ErrUnexpectedEOF
			}
			seen[key] = true
			if e = rejectDuplicateJSON(dec); e != nil {
				return e
			}
		}
		_, err = dec.Token()
		return err
	case '[':
		for dec.More() {
			if e := rejectDuplicateJSON(dec); e != nil {
				return e
			}
		}
		_, err = dec.Token()
		return err
	default:
		return io.ErrUnexpectedEOF
	}
}

func countAllCacheControl(v any) int {
	switch n := v.(type) {
	case map[string]any:
		c := 0
		for k, x := range n {
			if k == "cache_control" {
				c++
			}
			c += countAllCacheControl(x)
		}
		return c
	case []any:
		c := 0
		for _, x := range n {
			c += countAllCacheControl(x)
		}
		return c
	}
	return 0
}

// validJSONUnicodeEscapes rejects unpaired UTF-16 surrogate escapes before
// decoding. JSON's normal parser replaces those with U+FFFD, which would alter
// client text if the block were re-encoded. Other JSON syntax is validated by
// the request parser. Scan only strings, respecting escaped backslashes.
func validJSONUnicodeEscapes(raw []byte) bool {
	inString := false
	hex4 := func(i int) (uint16, bool) {
		if i+4 > len(raw) {
			return 0, false
		}
		var v uint16
		for _, c := range raw[i : i+4] {
			v <<= 4
			switch {
			case c >= '0' && c <= '9':
				v += uint16(c - '0')
			case c >= 'a' && c <= 'f':
				v += uint16(c - 'a' + 10)
			case c >= 'A' && c <= 'F':
				v += uint16(c - 'A' + 10)
			default:
				return 0, false
			}
		}
		return v, true
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if !inString {
			if c == '"' {
				inString = true
			}
			continue
		}
		if c == '"' {
			inString = false
			continue
		}
		if c != '\\' {
			continue
		}
		i++
		if i >= len(raw) {
			return false
		}
		if raw[i] != 'u' {
			continue
		}
		v, ok := hex4(i + 1)
		if !ok {
			return false
		}
		i += 4
		if v >= 0xd800 && v <= 0xdbff {
			if i+6 >= len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' {
				return false
			}
			low, ok := hex4(i + 3)
			if !ok || low < 0xdc00 || low > 0xdfff {
				return false
			}
			i += 6
		} else if v >= 0xdc00 && v <= 0xdfff {
			return false
		}
	}
	return !inString
}

// experimentalDualAnchor transforms ONLY raw client input, before any gateway
// attribution blocks exist. Short or unknown system blocks remain untouched.
// Explicitly return the original bytes for ambiguity. Marker exhaustion keeps
// the original marker on the tail without adding a new head marker.
func experimentalDualAnchor(body []byte) []byte {
	// Bound research-transform parsing work; large multi-modal requests fall back.
	// A later cross-turn fallback may cause a cache miss and is not a full fix.
	if len(body) > 256*1024 || !utf8.Valid(body) {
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
	var doc map[string]any
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	if decoder.Decode(&doc) != nil {
		return body
	}
	system, ok := doc["system"].([]any)
	if !ok {
		return body
	}
	count := countAllCacheControl(doc)
	if count > 4 {
		return body
	}
	rawBlocks := gjson.GetBytes(body, "system").Array()
	if len(rawBlocks) != len(system) {
		return body
	}
	out := make([][]byte, 0, len(system)*2)
	changed := false
	for idx, item := range system {
		rawItem := []byte(rawBlocks[idx].Raw)
		b, ok := item.(map[string]any)
		if !ok {
			out = append(out, rawItem)
			continue
		}
		for k := range b {
			if k != "type" && k != "text" && k != "cache_control" {
				ok = false
			}
		}
		s, textOK := b["text"].(string)
		if !validJSONUnicodeEscapes(rawItem) {
			out = append(out, rawItem)
			continue
		}
		if !ok || !textOK || b["type"] != "text" || !utf8.ValidString(s) || len(s) < 512 {
			out = append(out, rawItem)
			continue
		}
		i := strings.LastIndex(strings.TrimRight(s, " \t\r\n"), " ")
		if i < 256 || i+1 >= len(s) || len(s[i+1:]) > 128 || s[i+1] < '!' || s[i+1] > '~' || strings.TrimSpace(s[i+1:]) == "" {
			out = append(out, rawItem)
			continue
		}
		cc, has := b["cache_control"]
		if has {
			obj, valid := cc.(map[string]any)
			if !valid || obj["type"] != "ephemeral" {
				return body
			}
			for k, v := range obj {
				if k != "type" && k != "ttl" {
					return body
				}
				if k == "ttl" && v != "5m" && v != "1h" {
					return body
				}
			}
		}
		left := map[string]any{"type": "text", "text": s[:i+1]}
		right := map[string]any{"type": "text", "text": s[i+1:]}
		if has {
			right["cache_control"] = cc
			if count < 4 {
				left["cache_control"] = cc
				count++
			}
		}
		leftJSON, err := json.Marshal(left)
		if err != nil {
			return body
		}
		rightJSON, err := json.Marshal(right)
		if err != nil {
			return body
		}
		out = append(out, leftJSON, rightJSON)
		changed = true
	}
	if !changed {
		return body
	}
	enc := append([]byte("["), bytes.Join(out, []byte(","))...)
	enc = append(enc, ']')
	result, err := sjson.SetRawBytes(body, "system", enc)
	if err != nil {
		return body
	}
	return result
}
