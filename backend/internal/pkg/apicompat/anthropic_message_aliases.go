package apicompat

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"unicode/utf8"

	"github.com/Wei-Shaw/sub2api/internal/pkg/claude"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// RectifyAnthropicMessageAliases normalizes mixed-protocol fields on an
// already parsed, duplicate-checked native Messages request. Only edit named
// paths. Rebuilding through the Chat/Responses bridge would apply token floors,
// fill in defaults and create thinking blocks. No partial result on error.
func RectifyAnthropicMessageAliases(body []byte, legacySchema bool) ([]byte, []string, error) {
	var fields []string
	// Never turn a missing, zero or malformed limit into a generation budget.
	// Compare integer literals, avoiding float rounding on malformed input.
	budget := gjson.GetBytes(body, "max_tokens")
	for _, name := range []string{"max_completion_tokens", "max_output_tokens"} {
		alias := gjson.GetBytes(body, name)
		if !alias.Exists() {
			continue
		}
		if budget.Exists() && budget.Raw != alias.Raw {
			return nil, nil, errors.New("max_tokens, max_completion_tokens and max_output_tokens must agree")
		}
		budget = alias
		fields = append(fields, name)
	}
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
	var err error
	// sjson defaults to copy-on-write. Preserve the exact raw JSON outside the
	// individual fields, including prompt, tools, cache_control and thinking.
	out := body
	if len(fields) > 0 && !gjson.GetBytes(body, "max_tokens").Exists() {
		out, err = sjson.SetRawBytes(out, "max_tokens", []byte(budget.Raw))
		if err != nil {
			return nil, nil, err
		}
	}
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
	for _, field := range fields {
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
