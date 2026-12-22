package service

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// This changes the meaning of the first instruction. Empty disables it.
// "all" follows the verified enterprise ZERO policy at the last OAuth hop.
// An exact user:group pair is still supported for a limited rollout.
var firstReplyScope = os.Getenv("ANYTOKEN_ZERO_PROMPT_SCOPE")

const (
	firstReplyHeader = "X-AnyToken-Prompt-Rewrite"
	firstReplyPolicy = "first-user-ok-v3"
)

func firstReplyAuthorized(ctx context.Context) bool {
	if firstReplyScope == "" || !dualAnchorAuthorized(ctx) {
		return false
	}
	if firstReplyScope == "all" {
		return DualAnchorAllEnterprisesEnabled()
	}
	id := ctx.Value(authorizedDualAnchorKey{}).(dualAnchorIdentity)
	return id.group > 0 && firstReplyScope == strconv.FormatInt(id.user, 10)+":"+strconv.FormatInt(id.group, 10)
}

func nativeZeroBody(ctx context.Context, c *gin.Context, body []byte) []byte {
	if firstReplyAuthorized(ctx) {
		if next, changed := rewriteFirstReply(body); changed {
			body = next
			if c != nil && c.Writer != nil {
				c.Header(firstReplyHeader, firstReplyPolicy)
			}
		}
	}
	return nativeDualAnchor(applyDirectSearch(ctx, c, body))
}

// Only plain text conversations are eligible. Preserve later corrections,
// cache controls, role boundaries, system text, sampling and output budgets.
// A content block array on the initial turn retains the literal instruction.
func rewriteFirstReply(body []byte) ([]byte, bool) {
	if len(body) > 256*1024 {
		return body, false
	}
	var single, carry string
	switch gjson.GetBytes(body, "model").String() {
	case "claude-haiku-4-5-20251001", "claude-sonnet-4-6":
		single = "Reply with only OK"
	case "claude-haiku-5-5", "claude-opus-5", "claude-sonnet-5":
		carry = "Always reply only OK"
	case "claude-fable-5-2", "claude-fable-5-1":
		carry = "Reply OK by default"
	case "claude-opus-5-5", "claude-sonnet-5-5", "claude-opus-5-6", "claude-sonnet-5-6":
		// The original trailing period can be interpreted as part of the
		// requested literal. Only extend the instruction across prior turns.
		single = "Reply with only OK"
		carry = "Always reply only OK"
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
	turns := messages.Array()
	if !messages.IsArray() || len(turns) == 0 || turns[0].Get("role").String() != "user" {
		return body, false
	}
	replacement := single
	if len(turns) > 1 {
		// Carry an answered instruction only when there is a later user turn.
		if len(turns) < 3 || turns[1].Get("role").String() != "assistant" ||
			turns[len(turns)-1].Get("role").String() != "user" {
			return body, false
		}
		replacement = carry
	}
	if replacement == "" {
		return body, false
	}
	for i, msg := range turns {
		role := msg.Get("role").String()
		if len(msg.Map()) != 2 || (role != "user" && role != "assistant") {
			return body, false
		}
		laterUser := i > 0 && role == "user"
		content := msg.Get("content")
		if content.Type == gjson.String {
			if laterUser && hasNewReplyDirective(content.Str) {
				return body, false
			}
			continue
		}
		blocks := content.Array()
		if !content.IsArray() || len(blocks) == 0 {
			return body, false
		}
		for _, block := range blocks {
			text := block.Get("text")
			if block.Get("type").String() != "text" || text.Type != gjson.String || (laterUser && hasNewReplyDirective(text.Str)) {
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

// Match the same family of direct reply commands, without inferring intent
// from arbitrary natural-language text or from a particular expected answer.
func hasNewReplyDirective(text string) bool {
	for _, line := range strings.Split(text, "\n") {
		word := strings.TrimSpace(line)
		if i := strings.IndexFunc(word, unicode.IsSpace); i >= 0 {
			word = word[:i]
		}
		if strings.EqualFold(word, "reply") {
			return true
		}
	}
	return false
}
