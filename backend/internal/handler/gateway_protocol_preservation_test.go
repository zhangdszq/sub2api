package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func nativeProtocolHandlerContext(t *testing.T, authenticated bool) (*gin.Context, *httptest.ResponseRecorder) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	if authenticated {
		c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), ctxkey.UserID, int64(42)))
	}
	return c, rec
}

func TestNativeProtocolEffortPolicyRejectsSilentRewrite(t *testing.T) {
	h := &GatewayHandler{gatewayService: &service.GatewayService{}}
	body := []byte(`{"model":"claude-fable-5-1","output_config":{"effort":"max"}}`)
	key := &service.APIKey{Group: &service.Group{Platform: service.PlatformAnthropic, MaxReasoningEffort: "xhigh"}}
	c, _ := nativeProtocolHandlerContext(t, true)
	got, changed, err := h.applyNativeAnthropicReasoningEffortPolicy(c, key, body)
	require.ErrorContains(t, err, "conflicts with this channel's policy")
	require.False(t, changed)
	require.Equal(t, body, got)
	key.Group.MaxReasoningEffort = "max"
	got, changed, err = h.applyNativeAnthropicReasoningEffortPolicy(c, key, body)
	require.NoError(t, err)
	require.False(t, changed)
	require.Equal(t, body, got)
	legacy, _ := nativeProtocolHandlerContext(t, false)
	key.Group.MaxReasoningEffort = "xhigh"
	_, changed, err = h.applyNativeAnthropicReasoningEffortPolicy(legacy, key, body)
	require.NoError(t, err)
	require.True(t, changed)
}

func TestNativeProtocolWarmupMustReachUpstream(t *testing.T) {
	h := &GatewayHandler{gatewayService: &service.GatewayService{}}
	account := &service.Account{Platform: service.PlatformAnthropic, Credentials: map[string]any{"intercept_warmup_requests": true}}
	c, _ := nativeProtocolHandlerContext(t, true)
	require.False(t, h.shouldInterceptNativeWarmup(c, account))
	legacy, _ := nativeProtocolHandlerContext(t, false)
	require.True(t, h.shouldInterceptNativeWarmup(legacy, account))
	account.Platform = service.PlatformGemini
	require.True(t, h.shouldInterceptNativeWarmup(c, account))
}

func TestNativeProtocolBetaErrorWrittenExactlyOnce(t *testing.T) {
	h := &GatewayHandler{gatewayService: &service.GatewayService{}}
	c, rec := nativeProtocolHandlerContext(t, true)
	const original = `{"type":"error","error":{"type":"invalid_request_error","message":"beta conflict"},"request_id":"req_fixture"}`
	h.gatewayService.WritePreservedAnthropicErrorResponse(c, &http.Response{StatusCode: 400, Header: http.Header{}}, []byte(original))
	h.handleBetaPolicyError(c, nil, "claude-opus-5-5", 0, &service.BetaBlockedError{Message: "beta conflict"}, false)
	require.Equal(t, 400, rec.Code)
	require.Equal(t, original, rec.Body.String())

	c, rec = nativeProtocolHandlerContext(t, true)
	h.handleBetaPolicyError(c, nil, "claude-opus-5-5", 0, &service.BetaBlockedError{Message: "beta conflict"}, false)
	require.Equal(t, 400, rec.Code)
	require.JSONEq(t, `{"type":"error","error":{"type":"invalid_request_error","message":"beta conflict"}}`, rec.Body.String())
}

func TestNativeProtocolExhaustedFailoverPreservesFinalError(t *testing.T) {
	svc := gatewayWithVerifiedMicroForTest()
	// The real service entry freezes authenticated MICRO ownership before
	// validation. Missing max_tokens stops this setup before any upstream call.
	setup, _ := nativeProtocolHandlerContext(t, true)
	parsed, err := service.ParseGatewayRequest(service.NewRequestBodyRef([]byte(`{"model":"claude-sonnet-4-6","messages":[{"role":"user","content":"hello"}]}`)), service.PlatformAnthropic)
	require.NoError(t, err)
	_, err = svc.Forward(setup.Request.Context(), setup, &service.Account{Platform: service.PlatformAnthropic, Type: service.AccountTypeOAuth}, parsed)
	require.Error(t, err)
	require.True(t, service.IsAnthropicProtocolPreserved(setup.Request.Context()))
	c, rec := nativeProtocolHandlerContext(t, true)
	c.Request = c.Request.WithContext(setup.Request.Context())
	const body = `{"type":"error","error":{"type":"rate_limit_error","message":"retry later","future":"retained"},"request_id":"req_fixture"}`
	h := &GatewayHandler{gatewayService: svc}
	h.handleFailoverExhausted(c, &service.UpstreamFailoverError{StatusCode: 429, ResponseBody: []byte(body), ResponseHeaders: http.Header{"Retry-After": {"7"}, "Request-Id": {"req_fixture"}}}, service.PlatformAnthropic, false)
	require.Equal(t, 429, rec.Code)
	require.Equal(t, body, rec.Body.String())
	require.Equal(t, "7", rec.Header().Get("Retry-After"))
	require.Equal(t, "req_fixture", rec.Header().Get("Request-Id"))
}

func TestAnthropicRetryAfterReachesClient(t *testing.T) {
	h := &GatewayHandler{gatewayService: &service.GatewayService{}}
	for _, run := range []struct {
		name  string
		write func(*gin.Context, *service.UpstreamFailoverError, bool)
	}{
		{"messages", func(c *gin.Context, e *service.UpstreamFailoverError, started bool) {
			h.handleFailoverExhausted(c, e, service.PlatformAnthropic, started)
		}},
		{"chat", h.handleCCFailoverExhausted},
		{"responses", h.handleResponsesFailoverExhausted},
	} {
		t.Run(run.name, func(t *testing.T) {
			c, rec := nativeProtocolHandlerContext(t, false)
			e := &service.UpstreamFailoverError{
				StatusCode: http.StatusTooManyRequests, ResponseHeaders: http.Header{"Retry-After": {"120"}},
				Reason: service.AnthropicRetryStoppedReason, NextAccountAction: service.NextAccountStop,
				ClientMessage: "Upstream rate limit exceeded. Please retry later.",
			}
			state := NewFailoverState(3, false)
			require.Equal(t, FailoverExhausted, state.HandleFailoverError(c.Request.Context(), nil, 1, service.PlatformAnthropic, 3, e))
			require.Zero(t, state.SwitchCount)
			run.write(c, state.LastFailoverErr, false)
			require.Equal(t, http.StatusTooManyRequests, rec.Code)
			require.Equal(t, "120", rec.Result().Header.Get("Retry-After"))
			require.Equal(t, "false", rec.Result().Header.Get("X-Should-Retry"))
			require.Contains(t, rec.Body.String(), "rate_limit_error")
		})
	}
}

func TestNativeProtocolUpstreamUnauthorized(t *testing.T) {
	h := &GatewayHandler{gatewayService: &service.GatewayService{}}
	for _, body := range []string{"", `{"error":{"message":"sensitive"}}`} {
		c, rec := nativeProtocolHandlerContext(t, true)
		h.handleFailoverExhausted(c, &service.UpstreamFailoverError{StatusCode: 401, ResponseBody: []byte(body)}, service.PlatformAnthropic, false)
		require.Equal(t, 502, rec.Code)
		require.Equal(t, 401, c.GetInt(service.OpsUpstreamStatusCodeKey))
		require.NotContains(t, rec.Body.String(), "sensitive")
		require.Contains(t, rec.Body.String(), "upstream_error")
	}
	c, rec := nativeProtocolHandlerContext(t, false)
	h.Messages(c)
	require.Equal(t, 401, rec.Code)
}
