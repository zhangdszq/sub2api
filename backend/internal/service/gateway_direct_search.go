package service

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"strconv"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// Dynamic filtering runs web search through the code execution sandbox.
// Direct invocation changes this behavior, so require a verified tenant and
// explicit deployment opt-in, never a client-supplied header or a tool error.
// "all" follows verified active ZERO enterprises, including future tenants.
// A canonical user:group pair remains available for a limited rollout.
var directSearchScope = os.Getenv("ANYTOKEN_DIRECT_SEARCH_SCOPE")

const (
	directSearchHeader = "X-AnyToken-Web-Search"
	directSearchMode   = "direct"
)

func directSearchAuthorized(ctx context.Context) bool {
	if directSearchScope == "" || !dualAnchorAuthorized(ctx) {
		return false
	}
	if directSearchScope == "all" {
		return DualAnchorAllEnterprisesEnabled()
	}
	id := ctx.Value(authorizedDualAnchorKey{}).(dualAnchorIdentity)
	return id.group > 0 && directSearchScope == strconv.FormatInt(id.user, 10)+":"+strconv.FormatInt(id.group, 10)
}

// Called at the final native Messages hop for both generation and counting.
// Preserve explicit caller choices, continuation semantics and other tools.
// Never retry a completed request or manufacture a server tool result.
func applyDirectSearch(ctx context.Context, c *gin.Context, body []byte) []byte {
	if !directSearchAuthorized(ctx) {
		return body
	}
	out, changed := directSearchBody(body)
	if changed && c != nil && c.Writer != nil {
		c.Header(directSearchHeader, directSearchMode)
	}
	return out
}

func directSearchBody(body []byte) ([]byte, bool) {
	if len(body) > 2<<20 || !bytes.Contains(body, []byte("web_search")) {
		return body, false
	}
	root := gjson.ParseBytes(body)
	tools := root.Get("tools")
	if !tools.IsArray() || root.Get("container").Exists() {
		return body, false
	}
	index := -1
	for i, tool := range tools.Array() {
		if !tool.IsObject() {
			return body, false
		}
		name, kind := tool.Get("name").String(), tool.Get("type").String()
		if name != "web_search" && kind != "web_search_20260209" && kind != "web_search_20260318" {
			continue
		}
		if index != -1 || name != "web_search" || (kind != "web_search_20260209" && kind != "web_search_20260318") ||
			tool.Get("allowed_callers").Exists() || tool.Get("response_inclusion").Exists() {
			return body, false
		}
		index = i
	}
	if index < 0 || !utf8.Valid(body) || !validJSONUnicodeEscapes(body) {
		return body, false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if rejectDuplicateJSON(dec) != nil {
		return body, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return body, false
	}
	// An in-flight programmatic tool call needs its original caller contract.
	for _, message := range root.Get("messages").Array() {
		blocks := message.Get("content")
		if !blocks.IsArray() {
			continue
		}
		for _, b := range blocks.Array() {
			if caller := b.Get("caller.type"); caller.Exists() && caller.String() != "direct" {
				return body, false
			}
			switch b.Get("type").String() {
			case "code_execution_tool_result", "bash_code_execution_tool_result", "text_editor_code_execution_tool_result":
				return body, false
			case "server_tool_use":
				switch b.Get("name").String() {
				case "code_execution", "bash_code_execution", "text_editor_code_execution":
					return body, false
				}
			}
		}
	}
	path := "tools." + strconv.Itoa(index) + ".allowed_callers"
	next, err := sjson.SetRawBytes(body, path, []byte(`["direct"]`))
	if err != nil || gjson.GetBytes(next, path).Raw != `["direct"]` {
		return body, false
	}
	return next, true
}
