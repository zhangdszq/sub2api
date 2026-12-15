//go:build unit

package service

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/util/responseheaders"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func newSessionHeaderContext(t *testing.T, headers map[string]string) *gin.Context {
	t.Helper()
	gin.SetMode(gin.TestMode)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	req := httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	c.Request = req
	return c
}

func TestSanitizeSessionID(t *testing.T) {
	longRunes := strings.Repeat("a", maxPersistedSessionIDLength+50)
	multibyte := strings.Repeat("好", maxPersistedSessionIDLength+10)

	tests := []struct {
		name string
		in   string
		want string
	}{
		{"empty", "", ""},
		{"whitespace only", "   \t  ", ""},
		{"trims surrounding whitespace", "  sess-123  ", "sess-123"},
		{"plain value", "conv_abc-123.XYZ", "conv_abc-123.XYZ"},
		{"uuid", "550e8400-e29b-41d4-a716-446655440000", "550e8400-e29b-41d4-a716-446655440000"},
		{"reject CR", "sess\r123", ""},
		{"reject LF", "sess\n123", ""},
		{"reject CRLF injection", "sess-1\r\nSet-Cookie: x=y", ""},
		{"reject tab inside", "sess\t123", ""},
		{"reject NUL", "sess\x00123", ""},
		{"reject DEL", "sess\x7f123", ""},
		{"reject invalid UTF-8", string([]byte{'s', 'e', 's', 's', '-', 0xff}), ""},
		{"accepts value at column bound", strings.Repeat("b", maxPersistedSessionIDLength), strings.Repeat("b", maxPersistedSessionIDLength)},
		{"rejects overlong value", longRunes, ""},
		{"rejects overlong multibyte value", multibyte, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := sanitizeSessionID(tc.in)
			require.Equal(t, tc.want, got, "sanitizeSessionID(%q)", tc.in)
			// Sanitized output must never exceed the DB column bound (rune-counted).
			require.LessOrEqual(t, len([]rune(got)), maxPersistedSessionIDLength)
		})
	}
}

func TestExtractClientSessionID_NilContext(t *testing.T) {
	require.Equal(t, "", ExtractClientSessionID(nil))
}

func TestExtractClientSessionID_NilRequest(t *testing.T) {
	require.Equal(t, "", ExtractClientSessionID(&gin.Context{}))
}

func TestExtractClientSessionID_AbsentReturnsEmpty(t *testing.T) {
	c := newSessionHeaderContext(t, nil)
	require.Equal(t, "", ExtractClientSessionID(c))
}

func TestExtractClientSessionID_SupportedHeaders(t *testing.T) {
	tests := []struct {
		name   string
		header string
		value  string
	}{
		{"session_id", "session_id", "sess-A"},
		{"conversation_id", "conversation_id", "conv-B"},
		{"X-Session-Affinity", openCodeSessionAffinityHeader, "aff-C"},
		{"X-Session-Id", openCodeSessionIDHeader, "sid-D"},
		{"X-OpenCode-Session", openCodeNativeSessionHeader, "oc-E"},
		{"X-Conversation-ID", codeBuddyConversationHeader, "cb-F"},
		{"X-Claude-Code-Session-Id", claudeCodeSessionHeader, "cc-G"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := newSessionHeaderContext(t, map[string]string{tc.header: tc.value})
			require.Equal(t, tc.value, ExtractClientSessionID(c))
		})
	}
}

func TestExtractClientSessionID_HeaderPrecedence(t *testing.T) {
	// session_id ranks ahead of conversation_id and the X-* variants.
	c := newSessionHeaderContext(t, map[string]string{
		"session_id":                "primary",
		"conversation_id":           "secondary",
		openCodeSessionIDHeader:     "tertiary",
		codeBuddyConversationHeader: "quaternary",
	})
	require.Equal(t, "primary", ExtractClientSessionID(c))
}

func TestExtractClientSessionID_Sanitizes(t *testing.T) {
	c := newSessionHeaderContext(t, map[string]string{openCodeSessionIDHeader: "  clean-123  "})
	require.Equal(t, "clean-123", ExtractClientSessionID(c))
}

func TestExtractClientSessionID_IgnoresNonSessionHeaders(t *testing.T) {
	// prompt_cache_key, request/message ids, and a Grok conversation header on a
	// non-Grok request are NOT persisted as session_id.
	c := newSessionHeaderContext(t, map[string]string{
		"prompt_cache_key": "cache-key-should-not-persist",
		"X-Request-Id":     "req-should-not-persist",
		"x-grok-conv-id":   "grok-conv-should-not-persist",
	})
	require.Equal(t, "", ExtractClientSessionID(c))
}

func TestExtractClientSessionID_GrokConversationHeader(t *testing.T) {
	c := newSessionHeaderContext(t, map[string]string{
		grokConversationIDHeader: "grok-native-session",
	})
	c.Set("api_key", &APIKey{
		ID:    42,
		Group: &Group{Platform: PlatformGrok},
	})

	require.Equal(t, "grok-native-session", ExtractClientSessionID(c))
}

func TestExtractClientSessionID_GrokConversationHeaderForCompositeRoute(t *testing.T) {
	c := newSessionHeaderContext(t, map[string]string{
		grokConversationIDHeader: "grok-composite-session",
	})
	c.Set("api_key", &APIKey{
		ID:    43,
		Group: &Group{Platform: PlatformComposite},
	})
	c.Request = c.Request.WithContext(WithResolvedTargetPlatform(context.Background(), PlatformGrok))

	require.Equal(t, "grok-composite-session", ExtractClientSessionID(c))
}

func TestExtractClientSessionID_InjectionHeaderDropped(t *testing.T) {
	// A supported header carrying a CRLF payload is rejected, not persisted mangled.
	c := newSessionHeaderContext(t, map[string]string{"session_id": "abc"})
	c.Request.Header.Set("session_id", "abc\r\nX-Injected: 1")
	require.Equal(t, "", ExtractClientSessionID(c))
}

func TestEchoClientSessionIDHeader(t *testing.T) {
	gin.SetMode(gin.TestMode)

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	c.Request.Header.Set("x-session-id", "  sess-bench-001  ")

	got := EchoClientSessionIDHeader(c)
	require.Equal(t, "sess-bench-001", got)
	require.Equal(t, "sess-bench-001", rec.Header().Get("X-Session-Id"))

	// Invalid CRLF header must neither be returned nor echoed.
	recBad := httptest.NewRecorder()
	cBad, _ := gin.CreateTestContext(recBad)
	cBad.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	cBad.Request.Header.Set("X-Session-Id", "bad\r\nX-Evil: 1")
	require.Empty(t, EchoClientSessionIDHeader(cBad))
	require.Empty(t, recBad.Header().Get("X-Session-Id"))
}

func TestDeriveAnyTokenRelaySessionID_DeterministicAndTenantIsolated(t *testing.T) {
	s1 := DeriveAnyTokenRelaySessionID(101, "shared-session-id")
	s1Repeat := DeriveAnyTokenRelaySessionID(101, "  shared-session-id ")
	s2 := DeriveAnyTokenRelaySessionID(202, "shared-session-id")

	require.True(t, strings.HasPrefix(s1, "at-sid-v1-"))
	require.Equal(t, s1, s1Repeat)
	require.NotEqual(t, s1, s2, "different API keys must not collide on downstream relay workers")
	require.NotEqual(t, "shared-session-id", s1)
	require.Empty(t, DeriveAnyTokenRelaySessionID(101, ""))
	require.Empty(t, DeriveAnyTokenRelaySessionID(101, "bad\nline"))
}

func TestApplyAnyTokenRelaySessionHeader_TrustedRelayOnly(t *testing.T) {
	c := newSessionHeaderContext(t, map[string]string{"X-Session-Id": "client-sess-42"})
	c.Set("api_key", &APIKey{ID: 77})

	trustedRelay := &Account{
		ID:       9,
		Platform: PlatformAnthropic,
		Type:     AccountTypeAPIKey,
		Credentials: map[string]any{
			"api_key":  "sk-relay",
			"base_url": "https://us-worker01.internal/v1",
		},
		Extra: map[string]any{
			"anytoken_relay_node_code": "us-worker01",
		},
	}
	relayReq := httptest.NewRequest(http.MethodPost, "https://us-worker01.internal/v1/messages", nil)
	applyAnyTokenRelaySessionHeader(c, trustedRelay, relayReq)
	expectedRelaySID := DeriveAnyTokenRelaySessionID(77, "client-sess-42")
	require.Equal(t, expectedRelaySID, relayReq.Header.Get(ClientSessionIDHeader))

	// Direct Anthropic upstream or non-relay API-key account must NEVER receive X-Session-Id.
	directAnthropic := &Account{
		ID:       10,
		Platform: PlatformAnthropic,
		Type:     AccountTypeAPIKey,
		Credentials: map[string]any{
			"api_key":  "sk-ant-real",
			"base_url": "https://api.anthropic.com",
		},
		Extra: map[string]any{
			"anytoken_relay_node_code": "us-worker01",
		},
	}
	directReq := httptest.NewRequest(http.MethodPost, "https://api.anthropic.com/v1/messages", nil)
	directReq.Header.Set("x-session-id", "leaked-header")
	applyAnyTokenRelaySessionHeader(c, directAnthropic, directReq)
	require.Empty(t, directReq.Header.Get(ClientSessionIDHeader))

	nonRelayCustom := &Account{
		ID:       11,
		Platform: PlatformAnthropic,
		Type:     AccountTypeAPIKey,
		Credentials: map[string]any{
			"api_key":  "sk-third-party",
			"base_url": "https://third-party.example.com",
		},
	}
	thirdPartyReq := httptest.NewRequest(http.MethodPost, "https://third-party.example.com/v1/messages", nil)
	thirdPartyReq.Header.Set("X-Session-Id", "leaked-header")
	applyAnyTokenRelaySessionHeader(c, nonRelayCustom, thirdPartyReq)
	require.Empty(t, thirdPartyReq.Header.Get(ClientSessionIDHeader))
}

func TestNativeMessagesRelayPreservesAffinityAfterMetadataRemoval(t *testing.T) {
	svc := &GatewayService{}
	relay := &Account{Platform: PlatformAnthropic, Type: AccountTypeAPIKey,
		Credentials: map[string]any{"base_url": "https://worker.internal"},
		Extra:       map[string]any{"anytoken_relay_node_code": "worker"}}
	session := func(id int64, user, tool, path string) (string, string) {
		body := []byte(`{"metadata":{"user_id":"` + user + `"},"tools":[{"name":"` + tool + `","cache_control":{"type":"ephemeral"}}],"messages":[{"role":"user","content":"hello"}]}`)
		p, err := ParseGatewayRequest(NewRequestBodyRef(body), PlatformAnthropic)
		require.NoError(t, err)
		p.SessionContext = &SessionContext{APIKeyID: id}
		hash := svc.GenerateNativeAnthropicSessionHash(p)
		c := newSessionHeaderContext(t, nil)
		c.Set("api_key", &APIKey{ID: id})
		SetNativeMessagesRelaySession(c, hash)
		wire, err := svc.anthropicForwardingRequest(context.Background(), relay, p)
		require.NoError(t, err)
		require.Empty(t, wire.MetadataUserID)
		req := httptest.NewRequest(http.MethodPost, "https://worker.internal"+path, nil)
		applyAnyTokenRelaySessionHeader(c, relay, req)
		sid := req.Header.Get(ClientSessionIDHeader)
		require.NotEmpty(t, sid)
		require.NotContains(t, sid, user)
		require.NotEqual(t, DeriveAnyTokenRelaySessionID(id, hash), sid)
		wire.SessionContext = &SessionContext{APIKeyID: 200, ExplicitSessionID: sid}
		workerHash := svc.GenerateNativeAnthropicSessionHash(wire)
		req.URL.Host = "api.anthropic.com"
		applyAnyTokenRelaySessionHeader(c, relay, req)
		require.Empty(t, req.Header.Get(ClientSessionIDHeader))
		return sid, workerHash
	}
	id, a := session(7, "user-1", "tool-a", "/v1/messages")
	id2, b := session(7, "user-1", "tool-b", "/v1/messages/count_tokens")
	require.Equal(t, id, id2)
	require.Equal(t, a, b)
	_, other := session(7, "user-2", "tool-a", "/v1/messages")
	require.NotEqual(t, a, other)
	_, anotherTenant := session(8, "user-1", "tool-a", "/v1/messages")
	require.NotEqual(t, a, anotherTenant)
}

func TestNativeMessagesRelayDoesNotEchoWorkerSession(t *testing.T) {
	filter := responseheaders.CompileHeaderFilter(config.ResponseHeaderConfig{
		Enabled: true, AdditionalAllowed: []string{ClientSessionIDHeader, "x-extra"},
	})
	src := http.Header{"x-session-id": {"at-sid-v1-worker"}, "X-Extra": {"value"}}
	dst := make(http.Header)
	writeAnthropicPassthroughResponseHeaders(dst, src, filter)
	require.Empty(t, dst.Values(ClientSessionIDHeader))
	require.Equal(t, "value", dst.Get("X-Extra"))
	dst.Set(ClientSessionIDHeader, "client")
	writeAnthropicPassthroughResponseHeaders(dst, src, filter)
	require.Equal(t, []string{"client"}, dst.Values(ClientSessionIDHeader))
}

func TestResolveTraceSessionID_ExplicitHeaderPrecedesFallback(t *testing.T) {
	c := newSessionHeaderContext(t, map[string]string{"X-Session-Id": "explicit-sid-1"})
	require.Equal(t, "explicit-sid-1", ResolveTraceSessionID(c, "6o9q6qa53k08"))
	require.Equal(t, "explicit-sid-1", SetResolvedTraceSessionID(c, "6o9q6qa53k08"))
	require.Equal(t, "explicit-sid-1", ResolveTraceSessionID(c, ""))
}

func TestResolveTraceSessionID_FallsBackToSessionHashAndGinContext(t *testing.T) {
	c := newSessionHeaderContext(t, nil)
	require.Equal(t, "", ExtractClientSessionID(c))
	require.Equal(t, "6o9q6qa53k08", SetResolvedTraceSessionID(c, "  6o9q6qa53k08  "))
	require.Equal(t, "6o9q6qa53k08", ResolveTraceSessionID(c, ""))
	// Direct fallback beats invalid CRLF values and ignores control-char injections.
	cBad := newSessionHeaderContext(t, nil)
	require.Equal(t, "", SetResolvedTraceSessionID(cBad, "bad\r\nhash"))
	require.Equal(t, "", ResolveTraceSessionID(cBad, ""))
}
