package service

import (
	"fmt"
	"strings"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

const (
	// responsesCacheablePrefixMinBytes is the minimum byte size for a Responses
	// instructions/developer/system prefix (or leading multi-block user prefix)
	// to anchor sticky account affinity without colliding short generic prompts.
	responsesCacheablePrefixMinBytes = 1024

	// responsesAutoCacheMinBytes is the minimum prompt payload byte size for
	// automatically attaching Anthropic ephemeral cache_control breakpoints to
	// converted /v1/responses requests (Anthropic requires >= 1,024 tokens).
	responsesAutoCacheMinBytes = 1024

	// responsesAutoCacheSystemMinBytes is the minimum system text byte size for
	// placing a dedicated system cache_control breakpoint.
	responsesAutoCacheSystemMinBytes = 512

	responsesEphemeralCacheControlJSON = `{"type":"ephemeral"}`
)

// compatStablePrefixAnchor returns a stable cacheable prefix for OpenAI
// Responses and Chat Completions requests so repeated turns and changed-suffix
// requests stay on the same upstream Anthropic account when no explicit session
// or prompt_cache_key is supplied. Returns "" for short prompts so existing
// behavior is kept.
func compatStablePrefixAnchor(parsed *ParsedRequest) string {
	if parsed == nil {
		return ""
	}
	switch parsed.protocol {
	case "responses":
		return responsesStablePrefixAnchor(parsed)
	case "chat_completions":
		return chatCompletionsStablePrefixAnchor(parsed)
	default:
		return ""
	}
}

func chatCompletionsStablePrefixAnchor(parsed *ParsedRequest) string {
	if parsed == nil || parsed.protocol != "chat_completions" {
		return ""
	}
	messages := parseRawJSONView(parsed.MessagesRaw())
	if !messages.IsArray() {
		return ""
	}
	var prefix strings.Builder
	var firstUserContent gjson.Result
	messages.ForEach(func(_, msg gjson.Result) bool {
		switch msg.Get("role").String() {
		case "system", "developer":
			appendResponsesContentText(&prefix, msg.Get("content"))
		case "user":
			firstUserContent = msg.Get("content")
			return false
		}
		return true
	})
	if prefix.Len() >= responsesCacheablePrefixMinBytes {
		return "sys:" + prefix.String()
	}
	if firstUserContent.IsArray() {
		parts := firstUserContent.Array()
		if len(parts) >= 2 {
			var lead strings.Builder
			if prefix.Len() > 0 {
				_, _ = lead.WriteString(prefix.String())
				_, _ = lead.WriteString("\n")
			}
			for i := 0; i < len(parts)-1; i++ {
				part := parts[i]
				switch part.Get("type").String() {
				case "input_text", "text":
					if text := part.Get("text").String(); text != "" {
						_, _ = lead.WriteString(text)
					}
				}
			}
			if lead.Len() >= responsesCacheablePrefixMinBytes {
				return "lead:" + lead.String()
			}
		}
	}
	return ""
}

// responsesStablePrefixAnchor returns a stable cacheable prefix for OpenAI
// Responses requests so repeated turns and changed-suffix requests stay on the
// same upstream Anthropic account when no explicit session or prompt_cache_key
// is supplied. Returns "" for small/short prompts so existing behavior is kept.
func responsesStablePrefixAnchor(parsed *ParsedRequest) string {
	if parsed == nil || parsed.protocol != "responses" {
		return ""
	}

	// 1. Collect system/instructions + leading developer/system items from input.
	var prefix strings.Builder
	if sysText := extractTextFromSystemRaw(parsed.SystemRaw()); sysText != "" {
		_, _ = prefix.WriteString(sysText)
	}
	input := parseRawJSONView(parsed.InputRaw())
	var firstUserContent gjson.Result
	if input.IsArray() {
		input.ForEach(func(_, item gjson.Result) bool {
			if item.Type == gjson.String {
				return false
			}
			switch item.Get("role").String() {
			case "system", "developer":
				appendResponsesContentText(&prefix, item.Get("content"))
			case "user":
				firstUserContent = item.Get("content")
				return false
			}
			return true
		})
	}
	if prefix.Len() >= responsesCacheablePrefixMinBytes {
		return "sys:" + prefix.String()
	}

	// 2. If a single user message has multiple content blocks and its leading
	// block(s) before the final suffix block already form a cacheable prefix,
	// anchor on those leading blocks so changed-suffix requests stay sticky.
	if firstUserContent.IsArray() {
		parts := firstUserContent.Array()
		if len(parts) >= 2 {
			var lead strings.Builder
			if prefix.Len() > 0 {
				_, _ = lead.WriteString(prefix.String())
				_, _ = lead.WriteString("\n")
			}
			for i := 0; i < len(parts)-1; i++ {
				part := parts[i]
				switch part.Get("type").String() {
				case "input_text", "text":
					if text := part.Get("text").String(); text != "" {
						_, _ = lead.WriteString(text)
					}
				}
			}
			if lead.Len() >= responsesCacheablePrefixMinBytes {
				return "lead:" + lead.String()
			}
		}
	}

	return ""
}

// applyResponsesAutoCacheBreakpoints attaches Anthropic ephemeral cache_control
// breakpoints to an Anthropic /v1/messages request body converted from OpenAI
// Responses API.
//
// Placement strategy (max 3 new breakpoints; enforceCacheControlLimit enforces <= 4):
//  1. system: last cacheable block (when system has >= 512 bytes of text and no
//     trailing cache_control yet) — enables cache hits on changed-suffix calls.
//  2. messages: last cacheable block of the final cacheable message — enables
//     cache hits on exact repeats and appended turns.
//  3. messages prefix boundary:
//     - if >= 2 messages: last cacheable block of the preceding cacheable message
//     - else if 1 message with >= 2 cacheable blocks: second-to-last cacheable block
//     This ensures changed-suffix calls with multi-block user input also hit cache.
func applyResponsesAutoCacheBreakpoints(body []byte, force bool) []byte {
	if len(body) == 0 {
		return body
	}
	if !force && responsesAnthropicPromptBytes(body) < responsesAutoCacheMinBytes {
		return body
	}

	body = injectResponsesSystemCacheBreakpoint(body)
	body = injectResponsesMessageCacheBreakpoints(body)
	return body
}

func responsesAnthropicPromptBytes(body []byte) int {
	total := 0
	if sys := gjson.GetBytes(body, "system"); sys.Exists() {
		total += len(sys.Raw)
	}
	if msgs := gjson.GetBytes(body, "messages"); msgs.Exists() {
		total += len(msgs.Raw)
	}
	if tools := gjson.GetBytes(body, "tools"); tools.Exists() {
		total += len(tools.Raw)
	}
	return total
}

func injectResponsesSystemCacheBreakpoint(body []byte) []byte {
	sys := gjson.GetBytes(body, "system")
	if !sys.Exists() {
		return body
	}
	if sys.Type == gjson.String {
		text := sys.String()
		if len(text) < responsesAutoCacheSystemMinBytes {
			return body
		}
		blockRaw := fmt.Sprintf(
			`[{"type":"text","text":%s,"cache_control":%s}]`,
			mustJSONString(text), responsesEphemeralCacheControlJSON,
		)
		if next, err := sjson.SetRawBytes(body, "system", []byte(blockRaw)); err == nil {
			return next
		}
		return body
	}
	if !sys.IsArray() {
		return body
	}
	arr := sys.Array()
	textBytes := 0
	lastCacheable := -1
	for i, item := range arr {
		if !isAnthropicCacheableBlock(item) {
			continue
		}
		if item.Get("type").String() == "text" {
			textBytes += len(item.Get("text").String())
		} else {
			textBytes += len(item.Raw)
		}
		lastCacheable = i
	}
	if lastCacheable < 0 || textBytes < responsesAutoCacheSystemMinBytes {
		return body
	}
	if arr[lastCacheable].Get("cache_control").Exists() {
		return body
	}
	path := fmt.Sprintf("system.%d.cache_control", lastCacheable)
	if next, err := sjson.SetRawBytes(body, path, []byte(responsesEphemeralCacheControlJSON)); err == nil {
		return next
	}
	return body
}

func injectResponsesMessageCacheBreakpoints(body []byte) []byte {
	msgs := gjson.GetBytes(body, "messages")
	if !msgs.IsArray() {
		return body
	}
	arr := msgs.Array()
	if len(arr) == 0 {
		return body
	}

	// Find up to two latest messages that have a cacheable block.
	lastMsgIdx := -1
	prevMsgIdx := -1
	for i := len(arr) - 1; i >= 0; i-- {
		if !messageHasCacheableBlock(arr[i]) {
			continue
		}
		if lastMsgIdx < 0 {
			lastMsgIdx = i
		} else {
			prevMsgIdx = i
			break
		}
	}
	if lastMsgIdx < 0 {
		return body
	}

	// Mark the last cacheable block of the final cacheable message.
	body = setEphemeralCacheControlOnMessage(body, lastMsgIdx, arr[lastMsgIdx], false)

	// Mark the preceding boundary for changed-suffix / multi-turn prefix reuse.
	if prevMsgIdx >= 0 {
		body = setEphemeralCacheControlOnMessage(body, prevMsgIdx, arr[prevMsgIdx], false)
	} else {
		// Single cacheable message: if it has >= 2 cacheable content blocks,
		// also mark the second-to-last cacheable block so changing only the
		// trailing suffix block still hits cache on the leading block(s).
		body = setEphemeralCacheControlOnMessage(body, lastMsgIdx, arr[lastMsgIdx], true)
	}
	return body
}

func messageHasCacheableBlock(msg gjson.Result) bool {
	content := msg.Get("content")
	if content.Type == gjson.String {
		return strings.TrimSpace(content.String()) != ""
	}
	if !content.IsArray() {
		return false
	}
	for _, block := range content.Array() {
		if isAnthropicCacheableBlock(block) {
			return true
		}
	}
	return false
}

func isAnthropicCacheableBlock(block gjson.Result) bool {
	if !block.IsObject() {
		return false
	}
	blockType := block.Get("type").String()
	switch blockType {
	case "", "thinking", "redacted_thinking":
		return false
	case "text":
		return strings.TrimSpace(block.Get("text").String()) != ""
	default:
		return true
	}
}

func setEphemeralCacheControlOnMessage(body []byte, msgIdx int, msg gjson.Result, secondToLast bool) []byte {
	content := msg.Get("content")
	if content.Type == gjson.String {
		if secondToLast {
			return body
		}
		text := content.String()
		if strings.TrimSpace(text) == "" {
			return body
		}
		blockRaw := fmt.Sprintf(
			`[{"type":"text","text":%s,"cache_control":%s}]`,
			mustJSONString(text), responsesEphemeralCacheControlJSON,
		)
		if next, err := sjson.SetRawBytes(body, fmt.Sprintf("messages.%d.content", msgIdx), []byte(blockRaw)); err == nil {
			return next
		}
		return body
	}
	if !content.IsArray() {
		return body
	}
	blocks := content.Array()
	targetIdx := -1
	seen := 0
	for i := len(blocks) - 1; i >= 0; i-- {
		if !isAnthropicCacheableBlock(blocks[i]) {
			continue
		}
		seen++
		if (!secondToLast && seen == 1) || (secondToLast && seen == 2) {
			targetIdx = i
			break
		}
	}
	if targetIdx < 0 {
		return body
	}
	if blocks[targetIdx].Get("cache_control").Exists() {
		return body
	}
	path := fmt.Sprintf("messages.%d.content.%d.cache_control", msgIdx, targetIdx)
	if next, err := sjson.SetRawBytes(body, path, []byte(responsesEphemeralCacheControlJSON)); err == nil {
		return next
	}
	return body
}
