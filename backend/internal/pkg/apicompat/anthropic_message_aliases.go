package apicompat

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"unicode/utf8"
	"unsafe"

	"github.com/Wei-Shaw/sub2api/internal/pkg/claude"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// RectifyAnthropicMessageAliases normalizes mixed-protocol fields on an
// already parsed, duplicate-checked native Messages request. Only edit named
// paths. Rebuilding through the Chat/Responses bridge would apply token floors,
// fill in defaults and create thinking blocks. No partial result on error.
func RectifyAnthropicMessageAliases(body []byte, legacySchema bool) ([]byte, []string, error) {
	out, fields, err := normalizeMessageLimits(body)
	if err != nil {
		return nil, nil, err
	}
	budget := gjson.GetBytes(out, "max_tokens")
	stop := gjson.GetBytes(body, "stop")
	choice := gjson.GetBytes(body, "tool_choice")
	effort := gjson.GetBytes(body, "reasoning_effort")
	old := gjson.GetBytes(body, "output_format")
	format := gjson.GetBytes(body, "response_format")
	forced := IsForcedAnthropicToolChoice(choice)
	nativeOnly := !forced && len(fields) == 0 && !stop.Exists() && choice.Type != gjson.String && !effort.Exists() && !format.Exists()
	if nativeOnly && (!legacySchema || !old.Exists() || old.Get("type").Str != "json_schema" || !old.Get("schema").IsObject()) {
		return nil, nil, nil
	}
	if !utf8.Valid(body) || !gjson.ValidBytes(body) {
		return nil, nil, errors.New("invalid Messages JSON")
	}
	if !validMessageAliasBudget(budget) {
		if nativeOnly {
			return nil, nil, nil
		}
		return nil, nil, errMessageAliasBudget
	}
	// Only rewrite aliases. Preserve messages, tools, cache controls and signed history.
	limitFields := len(fields)
	if stop.Exists() {
		raw, err := wrapStopSequences(stop)
		if err != nil {
			return nil, nil, err
		}
		out, err = setAlias(out, "stop_sequences", raw)
		if err != nil {
			return nil, nil, err
		}
		fields = append(fields, "stop")
	}
	if choice.Type == gjson.String || forced {
		converted, err := enterpriseToolChoice(body, choice, forced)
		if err != nil {
			return nil, nil, err
		}
		out, err = sjson.SetRawBytes(out, "tool_choice", converted)
		if err != nil {
			return nil, nil, err
		}
		fields = append(fields, "tool_choice")
	}
	if effort.Exists() || format.Exists() || old.Exists() {
		if cfg := gjson.GetBytes(body, "output_config"); cfg.Exists() && !cfg.IsObject() {
			return nil, nil, errors.New("output_config must be an object")
		}
	}
	if effort.Exists() {
		model := gjson.GetBytes(body, "model").Str
		// Only introduce the lowest supported effort. Higher levels may only
		// collapse an identical explicit native setting. Never set thinking.type.
		if effort.Type != gjson.String || !slices.Contains(claude.EffortLevelsForModel(model), effort.Str) ||
			(effort.Str != "low" && !gjson.GetBytes(body, "output_config.effort").Exists()) {
			return nil, nil, errors.New("reasoning_effort cannot be mapped without changing the thinking policy")
		}
		out, err = setAlias(out, "output_config.effort", []byte(effort.Raw))
		if err != nil {
			return nil, nil, err
		}
		fields = append(fields, "reasoning_effort")
	}
	// Structured outputs add a provider-side prompt. Only migrate an already
	// active Claude schema, or deduplicate a matching alias. Never unwrap a Chat
	// json_schema, infer strictness, inject a beta header or introduce a schema.
	if old.Exists() || format.Exists() {
		active := gjson.GetBytes(body, "output_config.format").Exists()
		if !active && !(legacySchema && old.Exists()) {
			return nil, nil, errors.New("structured output conversion requires an existing native format or explicit legacy beta")
		}
		for _, name := range []string{"output_format", "response_format"} {
			value := gjson.GetBytes(body, name)
			if !value.Exists() {
				continue
			}
			if !value.IsObject() || value.Get("type").Str != "json_schema" || !value.Get("schema").IsObject() || value.Get("json_schema").Exists() {
				return nil, nil, errors.New("expected a native json_schema format")
			}
			out, err = setAlias(out, "output_config.format", []byte(value.Raw))
			if err != nil {
				return nil, nil, err
			}
			fields = append(fields, name)
		}
	}
	for _, field := range fields[limitFields:] {
		if field == "tool_choice" {
			continue
		}
		out, err = sjson.DeleteBytes(out, field)
		if err != nil {
			return nil, nil, err
		}
	}
	if gjson.GetBytes(out, "max_tokens").Raw != budget.Raw || !gjson.ValidBytes(out) {
		return nil, nil, errors.New("could not preserve the original token limit")
	}
	return out, fields, nil
}

var errMessageAliasBudget = errors.New("Messages field compatibility requires a positive integer token limit up to 32000")

func validMessageAliasBudget(budget gjson.Result) bool {
	limit, err := strconv.ParseUint(budget.Raw, 10, 32)
	return budget.Type == gjson.Number && err == nil && limit >= 1 && limit <= 32000
}

// RectifyAnthropicToolChoice handles only supported tool selections on large
// Messages requests. Keep the native budget and every byte outside the value.
func RectifyAnthropicToolChoice(body []byte) ([]byte, []string, error) {
	choice := gjson.GetBytes(body, "tool_choice")
	forced := IsForcedAnthropicToolChoice(choice)
	if !forced && !isAutoOrNoneString(choice) {
		return nil, nil, nil
	}
	if !utf8.Valid(body) || !gjson.ValidBytes(body) {
		return nil, nil, errors.New("invalid Messages JSON")
	}
	if !validMessageAliasBudget(gjson.GetBytes(body, "max_tokens")) {
		return nil, nil, errMessageAliasBudget
	}
	converted, err := enterpriseToolChoice(body, choice, forced)
	if err != nil {
		return nil, nil, err
	}
	// Replace the parsed value in one allocation, preserving the original
	// snapshot, escaped key spelling and all bytes outside the value.
	start, end := choice.Index, choice.Index+len(choice.Raw)
	if start <= 0 || end > len(body) || string(body[start:end]) != choice.Raw {
		return nil, nil, errors.New("invalid tool_choice range")
	}
	out := make([]byte, 0, len(body)-len(choice.Raw)+len(converted))
	out = append(out, body[:start]...)
	out = append(out, converted...)
	out = append(out, body[end:]...)
	return out, []string{"tool_choice"}, nil
}

func setAlias(body []byte, path string, raw []byte) ([]byte, error) {
	if original := gjson.GetBytes(body, path); original.Exists() {
		if !equivalentAlias(path, original, raw) {
			return nil, fmt.Errorf("conflicting values for %s and its alias", path)
		}
		return body, nil
	}
	return sjson.SetRawBytes(body, path, raw)
}

// JSON escape spelling can differ between the canonical field and its alias.
// Keep the caller's canonical bytes, and keep schema order and numbers exact.
func equivalentAlias(path string, original gjson.Result, raw []byte) bool {
	switch path {
	case "output_config.effort":
		return original.Type == gjson.String && original.Str == gjson.ParseBytes(raw).Str
	case "stop_sequences":
		var native, alias []string
		return json.Unmarshal([]byte(original.Raw), &native) == nil &&
			json.Unmarshal(raw, &alias) == nil && slices.Equal(native, alias)
	default:
		return anthropicSchemaJSONEqual([]byte(original.Raw), raw)
	}
}

func wrapStopSequences(stop gjson.Result) ([]byte, error) {
	if stop.Type == gjson.String && stop.Str != "" {
		return []byte("[" + stop.Raw + "]"), nil
	}
	if stop.IsArray() {
		count := 0
		valid := true
		stop.ForEach(func(_, s gjson.Result) bool {
			count++
			valid = s.Type == gjson.String && s.Str != ""
			return valid
		})
		if valid && count > 0 {
			return []byte(stop.Raw), nil
		}
	}
	return nil, errors.New("stop must be a nonempty string or an array of nonempty strings")
}

// IsForcedAnthropicToolChoice is shared by native validation and the enterprise
// compatibility path. Outside the opted-in route the original 400 still applies.
func IsForcedAnthropicToolChoice(choice gjson.Result) bool {
	if choice.Type == gjson.String {
		return choice.Str == "required"
	}
	switch choice.Get("type").Str {
	case "any", "tool", "function", "custom", "namespace":
		return true
	}
	return false
}

func isAutoOrNoneString(choice gjson.Result) bool {
	return choice.Type == gjson.String && (choice.Str == "auto" || choice.Str == "none")
}

// Only change the selection policy. Don't erase unknown constraints or modify
// the available tools, their schemas or the client's parallelism preference.
func enterpriseToolChoice(body []byte, choice gjson.Result, forced bool) ([]byte, error) {
	if !forced {
		if !isAutoOrNoneString(choice) {
			return nil, errors.New("unsupported string tool_choice; use auto or none")
		}
		return convertResponsesToAnthropicToolChoice([]byte(choice.Raw))
	}
	if tools := gjson.GetBytes(body, "tools"); !tools.IsArray() || !tools.Get("0").IsObject() {
		return nil, errors.New("forced tool_choice requires a nonempty tools array")
	}
	auto, err := convertResponsesToAnthropicToolChoice([]byte(`"auto"`))
	if err != nil || choice.Type == gjson.String {
		return auto, err
	}
	kind := choice.Get("type").Str
	seen := make(map[string]bool)
	valid := true
	choice.ForEach(func(k, v gjson.Result) bool {
		if seen[k.Str] {
			valid = false
			return false
		}
		seen[k.Str] = true
		switch k.Str {
		case "type":
		case "name":
			valid = kind != "any" && v.Str != ""
		case "function":
			valid = kind == "function" && v.IsObject() && v.Get("name").Str != ""
			count := 0
			v.ForEach(func(_, _ gjson.Result) bool {
				count++
				return count == 1
			})
			valid = valid && count == 1
		case "disable_parallel_tool_use":
			valid = v.Type == gjson.True || v.Type == gjson.False
		default:
			valid = false
		}
		return valid
	})
	if !valid || (kind != "any" && seen["name"] == seen["function"]) {
		return nil, errors.New("invalid or unsupported forced tool_choice options")
	}
	if parallel := choice.Get("disable_parallel_tool_use"); parallel.Exists() {
		return sjson.SetRawBytes(auto, "disable_parallel_tool_use", []byte(parallel.Raw))
	}
	return auto, nil
}

// normalizeMessageLimits runs only on duplicate-checked Messages objects. Every
// explicit cap applies, so the smallest is the only safe upper bound. Never
// coerce a missing/invalid cap, change the thinking budget, or introduce a floor.
func normalizeMessageLimits(body []byte) ([]byte, []string, error) {
	var fields []string
	var limit gjson.Result
	for _, name := range []string{"max_completion_tokens", "max_output_tokens"} {
		v := gjson.GetBytes(body, name)
		if !v.Exists() {
			continue
		}
		if !validMessageAliasBudget(v) {
			return nil, nil, errMessageAliasBudget
		}
		if !limit.Exists() || v.Num < limit.Num {
			limit = v
		}
		fields = append(fields, name)
	}
	if len(fields) == 0 {
		return body, nil, nil
	}
	native := gjson.GetBytes(body, "max_tokens")
	if native.Exists() {
		if !validMessageAliasBudget(native) {
			return nil, nil, errMessageAliasBudget
		}
		if native.Num < limit.Num {
			limit = native
		}
	}
	if budget := gjson.GetBytes(body, "thinking.budget_tokens"); budget.Exists() {
		n, err := strconv.ParseUint(budget.Raw, 10, 32)
		if err != nil || budget.Type != gjson.Number || n == 0 || n >= uint64(limit.Num) {
			return nil, nil, errors.New("thinking.budget_tokens must be below the smallest output token limit")
		}
	}
	// Replace the first limit and omit the others in one copy. Keys may be
	// escaped, so use the parser's decoded key and source offsets. The view
	// never escapes this read-only walk. Only caller-owned bytes are returned.
	root := gjson.Parse(unsafe.String(unsafe.SliceData(body), len(body)))
	out := make([]byte, 0, len(body))
	last, remaining := 0, len(fields)
	if native.Exists() {
		remaining++
	}
	root.ForEach(func(k, v gjson.Result) bool {
		switch k.Str {
		case "max_tokens", "max_completion_tokens", "max_output_tokens":
			if k.Index < last || k.Index+len(k.Raw) > v.Index || v.Index+len(v.Raw) > len(body) {
				return false
			}
			if last == 0 {
				out = append(out, body[:k.Index]...)
				out = append(out, `"max_tokens"`...)
				out = append(out, body[k.Index+len(k.Raw):v.Index]...)
				out = append(out, limit.Raw...)
			} else {
				// This cannot be the first member. Its preceding comma is
				// outside both values, even for consecutive limit fields.
				comma := bytes.LastIndexByte(body[last:k.Index], ',')
				if comma < 0 {
					return false
				}
				out = append(out, body[last:last+comma]...)
			}
			last = v.Index + len(v.Raw)
			remaining--
		}
		return true
	})
	out = append(out, body[last:]...)
	if remaining != 0 || gjson.GetBytes(out, "max_tokens").Raw != limit.Raw {
		return nil, nil, errors.New("could not preserve the smallest token limit")
	}
	return out, fields, nil
}

// RectifyLargeAnthropicMessageAliases handles only token limits and tool choice.
// Other aliases, such as stop and reasoning_effort, remain small-body only.
func RectifyLargeAnthropicMessageAliases(body []byte) ([]byte, []string, error) {
	out, fields, err := normalizeMessageLimits(body)
	if err != nil {
		return nil, nil, err
	}
	if len(fields) == 0 {
		return RectifyAnthropicToolChoice(body)
	}
	if !utf8.Valid(body) || !gjson.ValidBytes(body) || !gjson.ValidBytes(out) {
		return nil, nil, errors.New("invalid Messages JSON")
	}
	clean, changed, err := RectifyAnthropicToolChoice(out)
	if err != nil {
		return nil, nil, err
	}
	if clean != nil {
		out = clean
	}
	return out, append(fields, changed...), nil
}

// RectifyAnthropicFunctionTools accepts only lossless, explicit declarations.
// Do not create tool results, infer schemas, drop strictness, or combine native
// and foreign tool lists. The caller already rejected duplicate JSON fields.
func RectifyAnthropicFunctionTools(body []byte) ([]byte, error) {
	if gjson.GetBytes(body, "tools.0.type").Str != "function" {
		return nil, nil
	}
	if !validMessageAliasBudget(gjson.GetBytes(body, "max_tokens")) {
		return nil, errMessageAliasBudget
	}
	if !utf8.Valid(body) || !gjson.ValidBytes(body) {
		return nil, errors.New("invalid Messages JSON")
	}
	tools := gjson.GetBytes(body, "tools")
	if !tools.IsArray() {
		return nil, errors.New("tools must be an array")
	}
	// Fixed diagnostics let operators distinguish malformed schemas from
	// unsupported options without logging tool names, schemas or arguments.
	invalid := errors.New("unsupported function tool option or mixed tool types")
	valid := true
	names := make(map[string]bool)
	out := []byte{'['}
	tools.ForEach(func(_, tool gjson.Result) bool {
		if !tool.IsObject() || tool.Get("type").Str != "function" {
			valid = false
			return false
		}
		fn := tool.Get("function")
		wrapped := fn.Exists()
		if wrapped {
			if !fn.IsObject() {
				valid = false
				return false
			}
			tool.ForEach(func(k, v gjson.Result) bool {
				valid = k.Str == "type" || k.Str == "function"
				return valid
			})
			if !valid {
				return false
			}
		} else {
			fn = tool
		}
		name := fn.Get("name")
		schema := fn.Get("parameters")
		if native := fn.Get("input_schema"); native.Exists() {
			if schema.Exists() {
				invalid = errors.New("function tools must provide only one of parameters and input_schema")
				valid = false
				return false
			}
			schema = native
		}
		if name.Type != gjson.String || name.Str == "" || names[name.Str] {
			invalid = errors.New("function tools require unique nonempty names")
			valid = false
			return false
		}
		if !schema.IsObject() || schema.Get("type").Str != "object" {
			invalid = errors.New("function tools require an explicit object schema in parameters or input_schema")
			valid = false
			return false
		}
		names[name.Str] = true
		if len(out) > 1 {
			out = append(out, ',')
		}
		out = append(out, '{')
		out = append(out, `"name":`...)
		out = append(out, name.Raw...)
		out = append(out, `,"input_schema":`...)
		out = append(out, schema.Raw...)
		fn.ForEach(func(k, v gjson.Result) bool {
			switch k.Str {
			case "name", "parameters", "input_schema":
			case "strict":
				// A false flag explicitly requests ordinary tool use. Never
				// turn strict:true into a weaker schema or add a grammar.
				valid = v.Type == gjson.False
				if !valid {
					invalid = errors.New("function tool compatibility cannot preserve this strict setting")
				}
			case "type":
				valid = !wrapped
			case "description":
				if v.Type == gjson.Null {
					return true
				}
				valid = v.Type == gjson.String
				out = append(out, `,"description":`...)
				out = append(out, v.Raw...)
			default:
				valid = false
			}
			return valid
		})
		out = append(out, '}')
		return valid
	})
	if !valid || len(names) == 0 {
		return nil, invalid
	}
	return sjson.SetRawBytes(body, "tools", append(out, ']'))
}
