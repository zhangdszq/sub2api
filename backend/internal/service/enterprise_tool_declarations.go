package service

import (
	"encoding/json"
	"strings"
	"unicode/utf8"

	"github.com/tidwall/gjson"
)

// A search or fetch can produce an execution error even without an explicit
// execution tool. Describe only what this hop sent. The declarations do not
// prove why a tool ran or what was declared in an earlier turn.
type nativeToolDeclarations struct {
	search, fetch, execution string
}

func inspectNativeToolDeclarations(wire []byte) nativeToolDeclarations {
	unknown := nativeToolDeclarations{"unknown", "unknown", "unknown"}
	if len(wire) > 2<<20 {
		return nativeToolDeclarations{"oversize", "oversize", "oversize"}
	}
	if !utf8.Valid(wire) || !json.Valid(wire) || !validJSONUnicodeEscapes(wire) {
		return unknown
	}
	root := parseRawJSONView(wire)
	if !root.IsObject() {
		return unknown
	}
	var tools gjson.Result
	var duplicate bool
	root.ForEach(func(k, v gjson.Result) bool {
		if k.Str == "tools" {
			if tools.Exists() {
				duplicate = true
				return false
			}
			tools = v
		}
		return true
	})
	d := nativeToolDeclarations{"absent", "absent", "absent"}
	if !tools.Exists() {
		return d
	}
	if duplicate || !tools.IsArray() {
		return unknown
	}
	n := 0
	tools.ForEach(func(_, tool gjson.Result) bool {
		n++
		if n > maxObservedNativeTools || !d.observe(tool) {
			d = unknown
			return false
		}
		return true
	})
	return d
}

func (d *nativeToolDeclarations) observe(tool gjson.Result) bool {
	if !tool.IsObject() {
		return false
	}
	var kind, name, callers gjson.Result
	valid := true
	tool.ForEach(func(k, v gjson.Result) bool {
		var field *gjson.Result
		switch k.Str {
		case "type":
			field = &kind
		case "name":
			field = &name
		case "allowed_callers":
			field = &callers
		default:
			return true
		}
		valid = !field.Exists()
		*field = v
		return valid
	})
	if !valid || (kind.Exists() && kind.Type != gjson.String) {
		return false
	}
	// Use only allowlisted constants. Never keep gjson strings from the wire.
	version := diagnosticEnum(kind, "web_search_20250305", "web_search_20260209", "web_search_20260318",
		"web_fetch_20250910", "web_fetch_20260209", "web_fetch_20260309", "web_fetch_20260318",
		"code_execution_20250522", "code_execution_20250825", "code_execution_20260120", "code_execution_20260521")
	var slot *string
	var expected string
	switch {
	case strings.HasPrefix(kind.Str, "web_search_"):
		slot, expected = &d.search, "web_search"
	case strings.HasPrefix(kind.Str, "web_fetch_"):
		slot, expected = &d.fetch, "web_fetch"
	case strings.HasPrefix(kind.Str, "code_execution_"):
		slot, expected = &d.execution, "code_execution"
	default:
		// A custom tool with a matching name isn't a native declaration.
		return true
	}
	if *slot != "absent" || version == "other" || name.Str != expected {
		return false
	}
	*slot = version
	if !callers.Exists() {
		return true
	}
	if !callers.IsArray() || callers.Get("1").Exists() {
		return false
	}
	switch callers.Get("0").Str {
	case "direct":
		*slot += ".direct"
	case "code_execution_20250825", "code_execution_20260120", "code_execution_20260521":
		*slot += ".programmatic"
	default:
		return false
	}
	return true
}
