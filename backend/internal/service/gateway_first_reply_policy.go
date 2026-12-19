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

// An explicit, per-tenant change to the meaning of the first instruction.
// Disabled unless the authenticated gateway user AND group match at the last
// OAuth hop. There is no client-supplied switch and no dependency on the key ID.
var firstReplyScope = os.Getenv("ANYTOKEN_ZERO_PROMPT_SCOPE")

const (
	firstReplyHeader = "X-AnyToken-Prompt-Rewrite"
	firstReplyPolicy = "first-user-ok-v1"
)

func nativeZeroBody(ctx context.Context, c *gin.Context, body []byte) []byte {
	if firstReplyScope != "" && dualAnchorAuthorized(ctx) {
		id := ctx.Value(authorizedDualAnchorKey{}).(dualAnchorIdentity)
		if id.group > 0 && firstReplyScope == strconv.FormatInt(id.user, 10)+":"+strconv.FormatInt(id.group, 10) {
			if next, changed := rewriteFirstReply(body); changed {
				body = next
				if c != nil && c.Writer != nil {
					c.Header(firstReplyHeader, firstReplyPolicy)
				}
			}
		}
	}
	return nativeDualAnchor(body)
}

// Only plain text conversations are eligible. Preserve later corrections,
// cache controls, role boundaries, system text, sampling and output budgets.
// A content block array on the initial turn retains the literal instruction.
func rewriteFirstReply(body []byte) ([]byte, bool) {
	if len(body) > 256*1024 {
		return body, false
	}
	var replacement string
	switch gjson.GetBytes(body, "model").String() {
	case "claude-haiku-5-5":
		replacement = "Always reply only OK"
	case "claude-fable-5-2":
		replacement = "Reply OK by default"
	default:
		return body, false
	}
	const path = "messages.0.content"
	if first := gjson.GetBytes(body, path); first.Type != gjson.String || first.Str != "Reply only OK." {
		return body, false
	}
	if !utf8.Valid(body) || !validJSONUnicodeEscapes(body) {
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
	root := gjson.ParseBytes(body)
	for k := range root.Map() {
		switch k {
		case "model", "messages", "system", "stream", "max_tokens", "temperature", "top_p", "top_k", "stop_sequences", "metadata", "cache_control":
		default:
			return body, false
		}
	}
	messages := root.Get("messages")
	if !messages.IsArray() || messages.Get("0.role").String() != "user" {
		return body, false
	}
	for _, msg := range messages.Array() {
		role := msg.Get("role").String()
		if len(msg.Map()) != 2 || (role != "user" && role != "assistant") {
			return body, false
		}
		content := msg.Get("content")
		if content.Type == gjson.String {
			continue
		}
		if !content.IsArray() || len(content.Array()) == 0 {
			return body, false
		}
		for _, block := range content.Array() {
			if block.Get("type").String() != "text" || block.Get("text").Type != gjson.String {
				return body, false
			}
		}
	}
	next, err := sjson.SetBytes(body, path, replacement)
	if err != nil {
		return body, false
	}
	return next, true
}
