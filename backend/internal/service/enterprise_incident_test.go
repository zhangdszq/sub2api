package service

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestRelayAuthorizationFailureIsHopScoped(t *testing.T) {
	svc := &GatewayService{}
	ctx := context.WithValue(context.Background(), trustedClaudeInjectionModeContextKey{}, ClaudeInjectionModeMicro)
	relay := &Account{Type: AccountTypeAPIKey, Platform: PlatformAnthropic, Credentials: map[string]any{"base_url": "https://region.example.test"}, Extra: map[string]any{"anytoken_relay_node_code": "region"}}
	for _, tc := range []struct {
		name                                           string
		internal, providerStop, wait, committed, retry bool
	}{
		{"regional authentication", true, false, false, false, true},
		{"public client", false, false, false, false, false},
		{"explicit stop", true, true, false, false, false},
		{"provider wait", true, false, true, false, false},
		{"stream in progress", true, false, false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
			if tc.internal {
				c.Request = c.Request.WithContext(ctx)
			}
			h := http.Header{}
			if tc.providerStop {
				h.Set("X-Should-Retry", "false")
			}
			if tc.wait {
				h.Set("Retry-After", "60")
			}
			svc.WritePreservedAnthropicErrorResponse(c, &http.Response{StatusCode: 401, Header: h}, []byte("PRIVATE"))
			require.Equal(t, 502, rec.Code)
			require.NotContains(t, rec.Body.String(), "PRIVATE")
			require.Equal(t, "false", rec.Header().Get("X-Should-Retry"))
			response := rec.Result()
			response.Request = httptest.NewRequest("POST", "https://region.example.test/v1/messages", nil)
			require.False(t, svc.shouldRetryAnthropicResponse(relay, response))
			entry := httptest.NewRecorder()
			ec, _ := gin.CreateTestContext(entry)
			ec.Request = httptest.NewRequest("POST", "/v1/messages", nil)
			if tc.committed {
				ec.Writer.WriteHeaderNow()
			}
			failure := svc.anthropicMessagesForwardError(ec, relay, response, rec.Body.Bytes())
			require.Equal(t, tc.retry, failure.ShouldRetryNextAccount())
			require.False(t, failure.RetryableOnSameAccount)
			require.Empty(t, failure.ResponseHeaders.Get(relayFailureHeader))
			if tc.retry {
				require.Equal(t, GatewayFailureScopeAccount, failure.Scope)
				other := &Account{Type: AccountTypeAPIKey, Platform: PlatformAnthropic}
				require.False(t, svc.anthropicMessagesForwardError(ec, other, response, nil).ShouldRetryNextAccount())
				response.Header.Set("Retry-After", "60")
				require.False(t, svc.anthropicMessagesForwardError(ec, relay, response, nil).ShouldRetryNextAccount())
				response.Header.Del("Retry-After")
				response.Request = httptest.NewRequest("POST", "https://api.anthropic.com/v1/messages", nil)
				require.False(t, svc.anthropicMessagesForwardError(ec, relay, response, nil).ShouldRetryNextAccount())
			}
		})
	}
}

func TestSignedThinkingHistoryPreserved(t *testing.T) {
	const msg = `[{"role":"user","content":"input"},{"role":"assistant","content":[{"type":"thinking","thinking":"opaque","signature":"original","cache_control":{"type":"ephemeral"}},{"type":"redacted_thinking","data":"xyz","cache_control":{"type":"ephemeral","ttl":"5m"}}]},{"role":"user","content":"next"}]`
	const raw = `{"model":"claude-opus-4-8","max_tokens":64,"messages":` + msg + `}`
	const invalid = `{"type":"error","error":{"type":"invalid_request_error","message":"thinking or redacted_thinking blocks in the latest assistant message cannot be modified"}}`
	require.Equal(t, msg, gjson.GetBytes(injectAnthropicCacheControlTTL1h([]byte(raw)), "messages").Raw)
	upstream := &protocolFixtureUpstream{respond: func(_ *http.Request, _ []byte) (*http.Response, error) {
		return protocolFixtureResponse(400, "application/json", invalid), nil
	}}
	svc, account := newProtocolFixtureService(t, upstream)
	rec, err := protocolFixtureCall(t, svc, account, raw, "")
	require.Error(t, err)
	require.Len(t, upstream.bodies, 1)
	require.Equal(t, msg, gjson.GetBytes(upstream.bodies[0], "messages").Raw)
	require.Equal(t, 400, rec.Code)
	require.Equal(t, invalid, rec.Body.String())
	require.Equal(t, "false", rec.Header().Get("X-Should-Retry"))
}

type incidentSessionCache struct{ SessionLimitCache }

func (incidentSessionCache) ReserveTimedSession(context.Context, int64, string, int, time.Duration, string) (bool, func(context.Context, bool) error, error) {
	return false, nil, nil
}
func (incidentSessionCache) CheckRelaySession(context.Context, int64, string, bool) (bool, error) {
	return false, nil
}

func TestSessionDenialCounters(t *testing.T) {
	s := &GatewayService{sessionLimitCache: incidentSessionCache{}}
	var stats SelectionDiagnostics
	state := &selectionSessionState{diagnostics: &stats}
	ctx := context.WithValue(context.Background(), selectionSessionKey{}, state)
	a := &Account{ID: 1, Type: AccountTypeOAuth, Platform: PlatformAnthropic, Extra: map[string]any{"max_sessions": 5, "session_idle_timeout_seconds": 60}}
	require.False(t, s.checkAndRegisterSession(ctx, a, "s"))
	require.True(t, s.checkAndRegisterSession(ctx, a, ""))
	a.Type = AccountTypeAPIKey
	require.False(t, s.checkAndRegisterSession(ctx, a, "s"))
	require.Equal(t, SelectionDiagnostics{SessionDenied: 1, RelayDenied: 1}, stats)
}
