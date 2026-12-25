package service

import (
	"crypto/sha256"
	"strconv"
	"strings"

	"github.com/tidwall/gjson"
)

// A successful HTTP exchange can contain a failed server tool. Observe the
// original result without retrying the request or recording any tool payload.
// An exit status alone cannot establish whether the caller got the right answer.
const maxObservedNativeTools = 32

type nativeToolObservations struct {
	// The key is a non-logged digest so a gjson substring cannot retain an
	// entire message. Completed IDs stay present to reject duplicate results.
	calls              map[[sha256.Size]byte]string
	outcomes           []string
	unpaired           []nativeToolReturn
	continued          []string
	limited, unmatched int
	truncated          bool
	declarations       nativeToolDeclarations
}

type nativeToolReturn struct {
	key           [sha256.Size]byte
	name, outcome string
}

func (s *messageResponseShape) observeNativeTool(kind string, b gjson.Result) {
	isCall := kind == "server_tool_use"
	var name string
	var id gjson.Result
	if isCall {
		v := b.Get("name")
		name = diagnosticEnum(v, "web_search", "web_fetch", "code_execution", "bash_code_execution", "text_editor_code_execution", "advisor")
		if v.Type != gjson.String || name == "other" {
			return
		}
		id = b.Get("id")
	} else {
		// kind is an allowlisted literal from messageResponseShape.block.
		name = strings.TrimSuffix(kind, "_tool_result")
		id = b.Get("tool_use_id")
	}
	if s.nativeTools == nil {
		s.nativeTools = &nativeToolObservations{calls: make(map[[sha256.Size]byte]string)}
	}
	o := s.nativeTools
	if id.Type != gjson.String || len(id.Str) == 0 || len(id.Str) > 256 {
		o.unmatched++
		return
	}
	key := sha256.Sum256([]byte(id.Str))
	called, exists := o.calls[key]
	if isCall {
		if exists {
			o.unmatched++
		} else if len(o.calls) >= maxObservedNativeTools {
			o.truncated = true
		} else {
			o.calls[key] = name
		}
		return
	}
	if !exists {
		o.unmatched++
		if len(o.unpaired) < maxObservedNativeTools {
			o.unpaired = append(o.unpaired, nativeToolReturn{key, name, nativeToolOutcome(name, b.Get("content"))})
		} else {
			o.truncated = true
		}
		return
	}
	if called != name {
		o.unmatched++
		return
	}
	o.calls[key] = ""
	outcome := nativeToolOutcome(called, b.Get("content"))
	if outcome == "too_many_requests" {
		o.limited++
	}
	o.outcomes = append(o.outcomes, called+"."+outcome)
}

// A native call can pause alongside a client tool and return in the next
// response. Match only outstanding IDs in the immediately preceding assistant
// turn. Keep these counts separate because the submitted history is untrusted.
func (o *nativeToolObservations) correlateContinuation(wire []byte) {
	if o == nil || len(o.unpaired) == 0 {
		return
	}
	if len(wire) > 2<<20 {
		o.truncated = true
		return
	}
	var previous, last gjson.Result
	messages := gjson.GetBytes(wire, "messages")
	if !messages.IsArray() {
		return
	}
	messages.ForEach(func(_, v gjson.Result) bool {
		previous, last = last, v
		return true
	})
	if last.Get("role").Str == "user" {
		last = previous
	}
	if last.Get("role").Str != "assistant" {
		return
	}
	// Use a temporary tracker: never copy earlier counts or text into this event.
	var prior messageResponseShape
	content := last.Get("content")
	if !content.IsArray() {
		return
	}
	content.ForEach(func(_, b gjson.Result) bool {
		kind := b.Get("type").Str
		if kind == "server_tool_use" || strings.HasSuffix(kind, "_tool_result") {
			prior.block(b)
		}
		return true
	})
	p := prior.nativeTools
	if p == nil || p.truncated || p.unmatched != len(p.unpaired) {
		return
	}
	// A turn can finish a call from an earlier turn and start another.
	// An older result only makes the history ambiguous if its ID was
	// reused by a call in this turn. Never count the older result here.
	for _, earlier := range p.unpaired {
		if _, reused := p.calls[earlier.key]; reused {
			return
		}
	}
	for _, result := range o.unpaired {
		if _, sameResponse := o.calls[result.key]; sameResponse || p.calls[result.key] != result.name {
			continue
		}
		delete(p.calls, result.key)
		o.unmatched--
		o.continued = append(o.continued, result.name+"."+result.outcome)
		if result.outcome == "too_many_requests" {
			o.limited++
		}
	}
	o.unpaired = nil
}

func nativeToolOutcome(tool string, content gjson.Result) string {
	if tool == "web_search" && content.IsArray() {
		first := content.Get("0")
		if !first.Exists() {
			return "empty"
		}
		if first.Get("type").Str == "web_search_result" && first.Get("url").Str != "" {
			return "results"
		}
		return "unknown"
	}
	t := content.Get("type").Str
	if t == tool+"_tool_result_error" {
		v := content.Get("error_code")
		code := diagnosticEnum(v, "too_many_requests", "max_uses_exceeded", "invalid_tool_input", "unavailable",
			"execution_time_exceeded", "output_file_too_large", "file_not_found")
		if v.Type == gjson.String && code != "other" {
			return code
		}
		return "error"
	}
	if content.Get("error_code").Exists() {
		return "unknown"
	}
	switch tool {
	case "bash_code_execution", "code_execution":
		// Programmatic search can encrypt stdout while preserving the exit code.
		if t == tool+"_result" || (tool == "code_execution" && t == "encrypted_code_execution_result") {
			rc := content.Get("return_code")
			if rc.Type == gjson.Number {
				if n, err := strconv.ParseInt(rc.Raw, 10, 32); err == nil {
					if n == 0 {
						return "exit_zero"
					}
					return "exit_nonzero"
				}
			}
		}
	case "text_editor_code_execution":
		switch t {
		case "text_editor_code_execution_view_result", "text_editor_code_execution_create_result", "text_editor_code_execution_str_replace_result":
			return "editor_result"
		}
	case "web_fetch":
		if t == "web_fetch_result" {
			return "fetch_result"
		}
	case "advisor":
		if t == "advisor_redacted_result" || t == "advisor_result" {
			return "advisor_result"
		}
	}
	return "unknown"
}
