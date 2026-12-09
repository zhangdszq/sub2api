package service

import (
	"encoding/json"
	"log/slog"
	"strconv"
	"strings"

	"github.com/Wei-Shaw/sub2api/internal/domain"
	"github.com/cespare/xxhash/v2"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// HasAnthropicThread reports whether an Anthropic Messages request carries a
// message-threads directive (e.g. thread: {"type":"create"} or {"type":"continue",...}).
func HasAnthropicThread(parsed *ParsedRequest) bool {
	if parsed == nil || parsed.Body == nil {
		return false
	}
	return gjson.GetBytes(parsed.Body.Bytes(), "thread").IsObject()
}

// AnthropicThreadMessageStickyKey returns a tenant/API-key-scoped sticky cache key
// for an Anthropic server-side thread message ID ("msg_...").
// Server-side threads belong strictly to the upstream OAuth account/organization
// that produced previous_message_id; routing a continue turn to another account
// returns 404 thread_not_found.
func AnthropicThreadMessageStickyKey(apiKeyID int64, messageID string) string {
	messageID = strings.TrimSpace(messageID)
	if messageID == "" {
		return ""
	}
	digest := xxhash.New()
	for _, field := range []string{"anthropic-thread-msg-v1", strconv.FormatInt(apiKeyID, 10), messageID} {
		_, _ = digest.WriteString(strconv.Itoa(len(field)))
		_, _ = digest.WriteString(":")
		_, _ = digest.WriteString(field)
	}
	return "thr:" + strconv.FormatUint(digest.Sum64(), 36)
}

// AnthropicThreadContinueStickyKey returns the sticky key for a message-threads
// continuation turn (thread.type == "continue" with non-empty previous_message_id).
func AnthropicThreadContinueStickyKey(parsed *ParsedRequest) string {
	if parsed == nil || parsed.Body == nil {
		return ""
	}
	body := parsed.Body.Bytes()
	prevMsgID, ok := claudeThreadContinuationPrevMessageID(body)
	if !ok || prevMsgID == "" {
		return ""
	}
	var keyID int64
	if parsed.SessionContext != nil {
		keyID = parsed.SessionContext.APIKeyID
	}
	return AnthropicThreadMessageStickyKey(keyID, prevMsgID)
}

// GenerateNativeAnthropicSessionHash is the native Messages routing policy for
// authenticated MICRO enterprises. The legacy policy remains unchanged for all
// other entry points. These are account-affinity keys, not upstream cache keys:
// the upstream still validates the complete prompt prefix and thinking signature.
// Anonymous clients enabling/disabling all cache markers may enter/leave a
// shared prefix bucket; a user/session identity is required to bridge that change.
func (s *GatewayService) GenerateNativeAnthropicSessionHash(parsed *ParsedRequest) string {
	if parsed == nil || parsed.protocol != domain.PlatformAnthropic {
		return s.GenerateSessionHash(parsed)
	}

	// All native identifiers are scoped to the authenticated API key. A client
	// cannot borrow another customer's account binding by guessing their user or
	// session identifier. Do not include IP/UA, which can change between turns.
	var keyID int64
	if parsed.SessionContext != nil {
		keyID = parsed.SessionContext.APIKeyID
	}
	hash := func(source string, fields ...string) string {
		digest := xxhash.New()
		for _, field := range append([]string{"native-anthropic-session-v1", strconv.FormatInt(keyID, 10), source}, fields...) {
			_, _ = digest.WriteString(strconv.Itoa(len(field)))
			_, _ = digest.WriteString(":")
			_, _ = digest.WriteString(field)
		}
		result := strconv.FormatUint(digest.Sum64(), 36)
		slog.Info("sticky.hash_source", "source", "native_"+source, "hash", result)
		return result
	}

	if parsed.SessionContext != nil && parsed.SessionContext.ExplicitSessionID != "" {
		return hash("x_session_id", parsed.SessionContext.ExplicitSessionID)
	}
	if parsed.MetadataUserID != "" {
		if uid := ParseMetadataUserID(parsed.MetadataUserID); uid != nil && uid.SessionID != "" {
			return hash("metadata_session", uid.SessionID)
		}
	}
	if parsed.SessionContext != nil && parsed.SessionContext.ClaudeCodeSessionID != "" {
		return hash("session_header", parsed.SessionContext.ClaudeCodeSessionID)
	}
	if parsed.MetadataUserID != "" {
		// Plain metadata.user_id is a valid client identity too. Ignoring it and
		// hashing the growing transcript changes accounts during signed thinking.
		return hash("metadata_user", parsed.MetadataUserID)
	}

	var body gjson.Result
	if parsed.Body != nil {
		body = parseRawJSONView(parsed.Body.Bytes())
	}
	system := parseRawJSONView(parsed.SystemRaw())
	messages := parseRawJSONView(parsed.MessagesRaw())
	tools := body.Get("tools")
	systemAnchor := nativeAnthropicContentAnchor(system, true)
	firstUser := messages.Get(`#(role=="user").content`)
	userAnchor := nativeAnthropicContentAnchor(firstUser, false)

	toolsAnchor := nativeAnthropicContentAnchor(tools, false)
	if body.Get("cache_control.type").String() == "ephemeral" ||
		nativeAnthropicHasCacheMarker(tools) || nativeAnthropicHasCacheMarker(system) || nativeAnthropicMessagesHaveCacheMarker(messages) {
		// Tools precede system/messages in every cached prefix, even when the
		// marker has moved to a later field. Changing the anchor when the tool
		// marker moves would abandon the account holding that prefix.
		if toolsAnchor != "" {
			return hash("cached_tool", nativeAnthropicContentAnchor(tools, true))
		}
		if systemAnchor != "" {
			// Anonymous calls sharing a key and cached system prefix deliberately
			// share account affinity. Including the first user (after the system
			// breakpoint) would discard an otherwise reusable prefix. A supplied
			// user_id/session above separates users; API keys are always isolated.
			// Use the initial system block so sliding/appended breakpoints do not
			// abandon the account holding the preceding cache entry.
			return hash("cached_system", toolsAnchor, systemAnchor)
		}
		if userAnchor != "" {
			return hash("conversation", toolsAnchor, "", userAnchor)
		}
	}
	if systemAnchor == "" && userAnchor == "" && toolsAnchor == "" {
		return ""
	}
	// Without an explicit identity, the first user content distinguishes
	// conversations and remains unchanged when assistant/tool turns are appended.
	return hash("conversation", toolsAnchor, systemAnchor, userAnchor)
}

func nativeAnthropicHasCacheMarker(blocks gjson.Result) bool {
	return blocks.IsArray() && blocks.Get(`#(cache_control.type=="ephemeral")`).Exists()
}

func nativeAnthropicMessagesHaveCacheMarker(messages gjson.Result) bool {
	found := false
	messages.ForEach(func(_, message gjson.Result) bool {
		found = nativeAnthropicHasCacheMarker(message.Get("content"))
		return !found
	})
	return found
}

// nativeAnthropicContentAnchor canonicalizes only the anchor blocks, keeping
// images/documents/tool results distinct while excluding mutable cache markers.
// String and one-text-block representations of the same input are equivalent.
func nativeAnthropicContentAnchor(content gjson.Result, firstOnly bool) string {
	if content.Type == gjson.String {
		if content.String() == "" {
			return ""
		}
		block, _ := json.Marshal(map[string]string{"type": "text", "text": content.String()})
		return "[" + normalizeCompatSeedJSON(block) + "]"
	}
	if !content.IsArray() {
		return ""
	}
	blocks := make([]json.RawMessage, 0, 1)
	content.ForEach(func(_, block gjson.Result) bool {
		if !block.IsObject() || (block.Get("type").String() == "text" && block.Get("text").String() == "") {
			return true
		}
		withoutMarker, err := sjson.Delete(block.Raw, "cache_control")
		if err != nil {
			withoutMarker = block.Raw
		}
		blocks = append(blocks, json.RawMessage(normalizeCompatSeedJSON(json.RawMessage(withoutMarker))))
		return !firstOnly
	})
	if len(blocks) == 0 {
		return ""
	}
	normalized, _ := json.Marshal(blocks)
	return string(normalized)
}
