package service

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
)

// ClientSessionIDHeader is the explicit client sticky-session and response echo header.
const ClientSessionIDHeader = openCodeSessionIDHeader

// resolvedTraceSessionIDGinKey stores the gateway's resolved sticky session identifier
// on gin.Context so downstream trace emitters (including error and local-validation paths)
// can correlate requests even when the client did not send an explicit X-Session-Id header.
const resolvedTraceSessionIDGinKey = "anytoken_resolved_trace_session_id"

// maxPersistedSessionIDLength bounds the persisted client session identifier to the
// usage_logs.session_id column width (VARCHAR(255)). Longer values are rejected so
// distinct identifiers can never alias through truncation.
const maxPersistedSessionIDLength = 255

// clientSessionIDHeaders extends the OpenAI-compatible sticky-session signals with
// native protocol identifiers that are safe to persist but must not alter OpenAI
// scheduling behavior.
var clientSessionIDHeaders = append(
	append([]string(nil), explicitOpenAIHeaderSessionNames...),
	claudeCodeSessionHeader,
)

// ClientSessionIDFromHeader returns the sanitized value of the explicit X-Session-Id
// request header. Returns "" when absent or invalid (e.g. control chars / overlong).
func ClientSessionIDFromHeader(c *gin.Context) string {
	if c == nil || c.Request == nil {
		return ""
	}
	return sanitizeSessionID(c.GetHeader(ClientSessionIDHeader))
}

// EchoClientSessionIDHeader reads the sanitized X-Session-Id request header and echoes
// the exact same value on the HTTP response header so callers can verify session affinity.
func EchoClientSessionIDHeader(c *gin.Context) string {
	sid := ClientSessionIDFromHeader(c)
	if sid != "" && c.Writer != nil {
		c.Header(ClientSessionIDHeader, sid)
	}
	return sid
}

// DeriveAnyTokenRelaySessionID computes a deterministic, API-key-scoped sticky session
// token for trusted internal AnyToken relay hops so two customers sharing a downstream
// relay worker key can never collide on the same x-session-id value.
func DeriveAnyTokenRelaySessionID(apiKeyID int64, rawSessionID string) string {
	sid := sanitizeSessionID(rawSessionID)
	if sid == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("anytoken-relay-session-v1\n" + strconv.FormatInt(apiKeyID, 10) + "\n" + sid))
	return "at-sid-v1-" + hex.EncodeToString(sum[:16])
}

func apiKeyIDFromGinContext(c *gin.Context) int64 {
	if c == nil {
		return 0
	}
	v, exists := c.Get("api_key")
	if !exists || v == nil {
		return 0
	}
	if apiKey, ok := v.(*APIKey); ok && apiKey != nil {
		return apiKey.ID
	}
	return 0
}

// responsesPromptCacheKeyRelayContextKey stores a sanitized OpenAI Responses
// prompt_cache_key on the gin.Context so trusted internal AnyToken relay hops
// preserve sticky routing even when the client did not send X-Session-Id.
const responsesPromptCacheKeyRelayContextKey = "anytoken_responses_prompt_cache_key"

const nativeMessagesRelaySessionKey = "anytoken_native_messages_relay_session"

// SetNativeMessagesRelaySession remembers the native affinity hash for Messages
// and count_tokens. The trace ID may come from a different header.
func SetNativeMessagesRelaySession(c *gin.Context, hash string) {
	if c != nil {
		c.Set(nativeMessagesRelaySessionKey, hash)
	}
}

// setResponsesPromptCacheKeyForRelay attaches a sanitized prompt_cache_key to c
// for downstream AnyToken relay session propagation.
func setResponsesPromptCacheKeyForRelay(c *gin.Context, raw string) {
	if c == nil {
		return
	}
	if key := sanitizeSessionID(raw); key != "" {
		c.Set(responsesPromptCacheKeyRelayContextKey, key)
	}
}

func responsesPromptCacheKeyForRelay(c *gin.Context) string {
	if c == nil {
		return ""
	}
	v, exists := c.Get(responsesPromptCacheKeyRelayContextKey)
	if !exists || v == nil {
		return ""
	}
	key, ok := v.(string)
	if !ok {
		return ""
	}
	return sanitizeSessionID(key)
}

// applyAnyTokenRelaySessionHeader propagates a tenant-scoped X-Session-Id ONLY across
// trusted internal AnyToken relay accounts (never to public Anthropic or third-party
// upstreams), ensuring multi-hop deployments stay sticky on both the gateway and worker.
func applyAnyTokenRelaySessionHeader(c *gin.Context, account *Account, req *http.Request) {
	if req == nil || req.Header == nil {
		return
	}
	deleteHeaderAllForms(req.Header, ClientSessionIDHeader)
	if !isTrustedAnyTokenRelayTarget(account, req) {
		return
	}
	sid := ClientSessionIDFromHeader(c)
	if sid == "" {
		if pck := responsesPromptCacheKeyForRelay(c); pck != "" {
			sid = "prompt-cache-key:" + pck
		}
	}
	keyID := apiKeyIDFromGinContext(c)
	if keyID <= 0 {
		return
	}
	relaySID := DeriveAnyTokenRelaySessionID(keyID, sid)
	if relaySID == "" && account.Platform == PlatformAnthropic {
		if hash := c.GetString(nativeMessagesRelaySessionKey); hash != "" {
			// Keep generated bindings distinct from identical caller-supplied IDs.
			sum := sha256.Sum256([]byte("anytoken-messages-relay-v1\n" + strconv.FormatInt(keyID, 10) + "\n" + hash))
			relaySID = "at-sid-v1-" + hex.EncodeToString(sum[:16])
		}
	}
	if relaySID != "" {
		req.Header.Set(ClientSessionIDHeader, relaySID)
	}
}

// ClaudeCodeSessionIDFromHeader returns the stable Claude Code conversation
// identifier carried by X-Claude-Code-Session-Id. It is intentionally exposed
// separately from ExtractClientSessionID: callers that use it for routing must
// make that scope explicit rather than accidentally changing every protocol's
// session semantics.
func ClaudeCodeSessionIDFromHeader(c *gin.Context) string {
	if c == nil || c.Request == nil {
		return ""
	}
	return sanitizeSessionID(c.GetHeader(claudeCodeSessionHeader))
}

// ExtractClientSessionID resolves the explicit client-provided session identifier from
// request headers for usage-log correlation and returns it sanitized. It is
// protocol-agnostic and shared by every gateway handler so all supported protocols
// record session_id through one seam. Returns "" when no valid identifier is present.
//
// This value feeds only usage_logs.session_id persistence. It does NOT affect sticky
// routing, account selection, request_id semantics, or upstream prompt caching, which
// keep their own (intentionally broader) session-signal resolution.
func ExtractClientSessionID(c *gin.Context) string {
	if c == nil || c.Request == nil {
		return ""
	}
	for _, header := range clientSessionIDHeaders {
		if sessionID := sanitizeSessionID(c.GetHeader(header)); sessionID != "" {
			return sessionID
		}
	}
	if isGrokRequestContext(c) {
		if sessionID := sanitizeSessionID(c.GetHeader(grokConversationIDHeader)); sessionID != "" {
			return sessionID
		}
	}
	return ""
}

// ResolveTraceSessionID returns the sanitized explicit client session ID when present,
// falling back to the gateway's effective sticky session key (e.g. sessionHash derived
// from metadata.user_id, prompt_cache_key, or content hash) or a previously stored
// resolved session ID on gin.Context.
//
// Like ExtractClientSessionID, this feeds only usage/trace persistence and never changes
// sticky routing or upstream request headers.
func ResolveTraceSessionID(c *gin.Context, fallbackSessionKey string) string {
	if explicit := ExtractClientSessionID(c); explicit != "" {
		return explicit
	}
	if sid := sanitizeSessionID(fallbackSessionKey); sid != "" {
		return sid
	}
	if c != nil {
		if v, exists := c.Get(resolvedTraceSessionIDGinKey); exists && v != nil {
			if stored, ok := v.(string); ok {
				return sanitizeSessionID(stored)
			}
		}
	}
	return ""
}

// SetResolvedTraceSessionID stores the resolved trace session identifier on gin.Context
// and returns it so subsequent usage and error trace emissions share one consistent value.
func SetResolvedTraceSessionID(c *gin.Context, fallbackSessionKey string) string {
	sid := ResolveTraceSessionID(c, fallbackSessionKey)
	if c != nil && sid != "" {
		c.Set(resolvedTraceSessionIDGinKey, sid)
	}
	return sid
}

// sanitizeSessionID normalizes a raw client-supplied session identifier for safe
// persistence: it trims surrounding whitespace, rejects the value outright if it
// contains any control character (CR/LF/tab/NUL/…) so a log- or header-injection style
// payload cannot slip into stored correlation data, and rejects values longer than
// the DB column bound. Absent or invalid input yields "".
func sanitizeSessionID(raw string) string {
	if !utf8.ValidString(raw) {
		return ""
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	count := 0
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			// An explicit correlation id never legitimately contains control
			// characters; drop the whole value rather than persist a mangled or
			// partially-injected identifier.
			return ""
		}
		count++
		if count > maxPersistedSessionIDLength {
			return ""
		}
	}
	return trimmed
}
