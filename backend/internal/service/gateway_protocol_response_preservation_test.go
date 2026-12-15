package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func protocolResponseContext(t *testing.T) (context.Context, *gin.Context, *httptest.ResponseRecorder) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	ctx := withAnthropicProtocolPreservation(context.Background())
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil).WithContext(ctx)
	return ctx, c, recorder
}

func TestProtocolPreservationSignatureErrorNeverRectifies(t *testing.T) {
	ctx, _, _ := protocolResponseContext(t)
	svc := &GatewayService{}
	for _, kind := range []string{AccountTypeOAuth, AccountTypeSetupToken, AccountTypeAPIKey} {
		account := &Account{Type: kind, Platform: PlatformAnthropic}
		require.False(t, svc.shouldRectifySignatureError(ctx, account, []byte(`{"error":{"message":"Invalid signature in thinking block"}}`), "claude-fable-5-2"))
	}
}

func TestThinkingRetryHint(t *testing.T) {
	const invalid = "messages.57.content.0: Invalid `signature` in `thinking` block"
	for _, tc := range []struct {
		name, message string
		status        int
		upstream      http.Header
		want          string
	}{
		{"indexed", invalid, 400, nil, "false"},
		{"plain", "Invalid signature in thinking block", 400, nil, "false"},
		{"quoted", "Invalid 'signature' in 'thinking' block", 400, nil, "false"},
		{"modified", "thinking blocks cannot be modified", 400, nil, "false"},
		{"other field", "Invalid signature on authorization header", 400, nil, ""},
		{"unrelated thinking", "thinking requires adaptive", 400, nil, ""},
		{"different status", invalid, 503, nil, ""},
		{"provider retry", invalid, 400, http.Header{"X-Should-Retry": {"true"}}, "true"},
		{"regional stop", invalid, 400, http.Header{"X-Should-Retry": {"false"}}, "false"},
		{"backoff", invalid, 400, http.Header{"Retry-After": {"12"}}, ""},
		{"ambiguous", invalid, 400, http.Header{"X-Should-Retry": {"false", "true"}}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, c, rec := protocolResponseContext(t)
			body := fmt.Sprintf(`{"type":"error","error":{"type":"invalid_request_error","message":%q}}`, tc.message)
			svc := &GatewayService{}
			svc.WritePreservedAnthropicErrorResponse(c, &http.Response{StatusCode: tc.status, Header: tc.upstream}, []byte(body))
			require.Equal(t, tc.status, rec.Code)
			require.Equal(t, body, rec.Body.String())
			require.Equal(t, tc.want, rec.Result().Header.Get("X-Should-Retry"))
			require.Equal(t, tc.upstream.Get("Retry-After"), rec.Result().Header.Get("Retry-After"))
		})
	}
}

func TestThinkingRetryHintAfterHeartbeat(t *testing.T) {
	_, c, rec := protocolResponseContext(t)
	c.Header("Content-Type", "text/event-stream")
	c.Writer.WriteHeaderNow()
	svc := &GatewayService{}
	svc.WritePreservedAnthropicErrorResponse(c, &http.Response{StatusCode: 400},
		[]byte(`{"type":"error","error":{"type":"invalid_request_error","message":"Invalid signature in thinking block"}}`))
	require.Equal(t, 200, rec.Code)
	require.Empty(t, rec.Header().Get("X-Should-Retry"))
	require.Equal(t, 1, strings.Count(rec.Body.String(), "event: error"))
	require.Contains(t, rec.Body.String(), "Invalid signature in thinking block")
}

func TestThinkingRetryHintPreservesWireAndStopsAtOneAttempt(t *testing.T) {
	const msg = `[{"role":"user","content":"first"},{"role":"assistant","content":[{"type":"thinking","thinking":"fixture","signature":"opaque+value/abc=="},{"type":"text","text":"done"}]},{"role":"user","content":"next"}]`
	const body = `{"model":"claude-haiku-5-5","stream":true,"max_tokens":64,"messages":` + msg + `}`
	const invalid = `{"type":"error","error":{"type":"invalid_request_error","message":"messages.1.content.0: Invalid signature in thinking block"}}`
	upstream := &protocolFixtureUpstream{respond: func(_ *http.Request, wire []byte) (*http.Response, error) {
		require.Contains(t, string(wire), msg)
		return protocolFixtureResponse(400, "application/json", invalid), nil
	}}
	svc, account := newProtocolFixtureService(t, upstream)
	account.Type = AccountTypeOAuth
	rec, err := protocolFixtureCall(t, svc, account, body, "")
	require.Error(t, err)
	require.False(t, IsGatewayRequestValidationError(err))
	require.Len(t, upstream.bodies, 1)
	require.Equal(t, 400, rec.Code)
	require.Equal(t, invalid, rec.Body.String())
	require.Equal(t, "false", rec.Result().Header.Get("X-Should-Retry"))
}

func TestProtocolPreservationPassthroughWireBodyAndBeta(t *testing.T) {
	ctx, c, _ := protocolResponseContext(t)
	svc := &GatewayService{cfg: &config.Config{}}
	account := &Account{ID: 1, Platform: PlatformAnthropic, Type: AccountTypeAPIKey}
	body := []byte(`{"model":"claude-opus-5-5","max_tokens":0,"metadata":{"user_id":"customer-id"},"context_management":{"edits":[{"type":"compact_20260112","trigger":{"type":"input_tokens","value":50000}}]},"messages":[{"role":"assistant","content":[{"type":"thinking","thinking":"","signature":"opaque"},{"type":"text","text":""}]}],"tools":[{"name":"lookup","defer_loading":true,"input_schema":{"type":"object"},"cache_control":{"type":"ephemeral","ttl":"5m"}}]}`)
	c.Request.Header.Add("anthropic-beta", "compact-2026-01-12")
	c.Request.Header.Add("anthropic-beta", "invalid-acceptance-beta-2099-01-01")
	c.Request.Header.Set("anthropic-version", "2023-06-01")
	c.Request.Header.Set("Authorization", "Bearer caller-secret")
	req, wire, err := svc.buildUpstreamRequestAnthropicAPIKeyPassthrough(ctx, c, account, body, "upstream-test-token")
	require.NoError(t, err)
	require.Equal(t, body, wire)
	transmitted, err := io.ReadAll(req.Body)
	require.NoError(t, err)
	require.Equal(t, body, transmitted)
	require.Contains(t, getHeaderRaw(req.Header, "anthropic-beta"), "compact-2026-01-12")
	require.Contains(t, getHeaderRaw(req.Header, "anthropic-beta"), "invalid-acceptance-beta-2099-01-01")
	require.Equal(t, "2023-06-01", getHeaderRaw(req.Header, "anthropic-version"))
	require.NotContains(t, fmt.Sprint(req.Header), "caller-secret")
}

func TestProtocolPreservationHTTPErrorRetainsFieldsAndStatus(t *testing.T) {
	for _, status := range []int{400, 403, 429, 500, 529} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			ctx, c, rec := protocolResponseContext(t)
			body := `{"type":"error","request_id":"req_original","error":{"type":"custom_upstream_error","message":"precise validation failure","details":{"path":"messages.0.content.1"}},"future_field":[1,2]}`
			resp := &http.Response{StatusCode: status, Header: http.Header{
				"Content-Type": {"application/json"}, "Request-Id": {"req_original"},
				"Retry-After": {"17"}, "Authorization": {"Bearer must-not-leak"}, "Set-Cookie": {"private=value"},
			}, Body: io.NopCloser(strings.NewReader(body))}
			svc := &GatewayService{cfg: &config.Config{}}
			_, err := svc.handleErrorResponse(ctx, resp, c, &Account{ID: 1, Platform: PlatformAnthropic})
			require.Error(t, err)
			require.Equal(t, status, rec.Code)
			require.Equal(t, body, rec.Body.String())
			require.Equal(t, "req_original", rec.Header().Get("request-id"))
			require.Equal(t, "17", rec.Header().Get("Retry-After"))
			require.Empty(t, rec.Header().Get("Authorization"))
			require.Empty(t, rec.Header().Get("Set-Cookie"))
		})
	}
}

func TestProtocolPreservationStartedSSEErrorRetainsCompleteJSON(t *testing.T) {
	_, c, rec := protocolResponseContext(t)
	c.Header("Content-Type", "text/event-stream")
	_, err := io.WriteString(c.Writer, "event: ping\ndata: {}\n\n")
	require.NoError(t, err)
	c.Writer.Flush()
	body := []byte("{\n\"type\":\"error\",\"request_id\":\"req_original\",\"error\":{\"type\":\"invalid_request_error\",\"message\":\"signature mismatch\",\"details\":{\"path\":\"messages.1\"}},\"future_field\":true\n}")
	svc := &GatewayService{}
	svc.WritePreservedAnthropicErrorResponse(c, &http.Response{StatusCode: 400, Header: http.Header{"Content-Type": {"application/json"}}}, body)
	require.Equal(t, 200, rec.Code)
	require.True(t, strings.HasPrefix(rec.Header().Get("Content-Type"), "text/event-stream"))
	require.Equal(t, 1, strings.Count(rec.Body.String(), "event: error"))
	parts := strings.Split(rec.Body.String(), "event: error\ndata: ")
	require.Len(t, parts, 2)
	require.JSONEq(t, string(body), strings.TrimSpace(parts[1]))
}

func TestProtocolPreservationNonStreamingUsageKeepsWireAndInternalPricingSeparate(t *testing.T) {
	ctx, c, rec := protocolResponseContext(t)
	body := `{"id":"msg_1","type":"message","model":"claude-opus-5-5","content":[{"type":"thinking","thinking":"","signature":"opaque"}],"stop_details":{"type":"refusal","category":"test","explanation":"detail"},"input_transformations":[{"type":"thinking_dropped"}],"future_field":{"keep":true},"usage":{"input_tokens":7,"output_tokens":3,"cache_read_input_tokens":11,"cache_creation_input_tokens":100,"cache_creation":{"ephemeral_5m_input_tokens":100,"ephemeral_1h_input_tokens":0}}}`
	resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}
	account := &Account{ID: 1, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Extra: map[string]any{"cache_ttl_override_enabled": true, "cache_ttl_override_target": "1h"}}
	svc := &GatewayService{cfg: &config.Config{}, rateLimitService: &RateLimitService{}}
	usage, err := svc.handleNonStreamingResponse(ctx, resp, c, account, "claude-opus-5-5", "claude-opus-5-5")
	require.NoError(t, err)
	require.Equal(t, body, rec.Body.String())
	require.Equal(t, 100, usage.CacheCreation1hTokens, "existing internal pricing override remains active")
	require.Zero(t, usage.CacheCreation5mTokens)
}

func TestProtocolPreservationForcedCacheBillingDoesNotRelabelWireUsage(t *testing.T) {
	ctx, c, rec := protocolResponseContext(t)
	ctx = WithForceCacheBilling(ctx)
	body := `{"id":"msg_1","type":"message","usage":{"input_tokens":34,"cache_read_input_tokens":0,"output_tokens":8}}`
	resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}
	svc := &GatewayService{cfg: &config.Config{}}
	usage, err := svc.handleNonStreamingResponseAnthropicAPIKeyPassthrough(ctx, resp, c, &Account{ID: 1})
	require.NoError(t, err)
	require.Equal(t, body, rec.Body.String())
	require.Equal(t, 34, usage.InputTokens)
	require.Zero(t, usage.CacheReadInputTokens)
	require.True(t, IsForceCacheBilling(ctx), "billing policy is retained independently of the upstream response")
}

func TestProtocolPreservationStreamingUnknownFieldsAndTTL(t *testing.T) {
	ctx, c, rec := protocolResponseContext(t)
	stream := "id: original-event\nevent: message_start\ndata: {\"type\":\"message_start\",\ndata: \"message\":{\"id\":\"msg_1\",\"model\":\"claude-opus-5-5\",\"usage\":{\"input_tokens\":7,\"cache_creation_input_tokens\":100,\"cache_creation\":{\"ephemeral_5m_input_tokens\":100,\"ephemeral_1h_input_tokens\":0}}}}\n\n" +
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"signature_delta\",\"signature\":\"opaque-signature\"},\"future_field\":true}\n\n" +
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\",\"stop_details\":{\"type\":\"refusal\",\"category\":\"test\",\"explanation\":\"keep\"}},\"usage\":{\"output_tokens\":8}}\n\n" +
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
	resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(stream))}
	account := &Account{ID: 1, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Extra: map[string]any{"cache_ttl_override_enabled": true, "cache_ttl_override_target": "1h"}}
	svc := &GatewayService{cfg: &config.Config{}, rateLimitService: &RateLimitService{}}
	result, err := svc.handleStreamingResponse(ctx, resp, c, account, time.Now(), "claude-opus-5-5", "claude-opus-5-5", true)
	require.NoError(t, err)
	require.Equal(t, stream, rec.Body.String())
	require.Equal(t, 7, result.usage.InputTokens)
	require.Equal(t, 8, result.usage.OutputTokens)
	require.Equal(t, 100, result.usage.CacheCreation1hTokens)
	require.Zero(t, result.usage.CacheCreation5mTokens)
}

func TestProtocolPreservationSSEErrorForwardsOnceAndReturnsPartialUsage(t *testing.T) {
	for _, directPassthrough := range []bool{false, true} {
		t.Run(fmt.Sprint(directPassthrough), func(t *testing.T) {
			ctx, c, rec := protocolResponseContext(t)
			stream := "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":10,\"output_tokens\":1}}}\n\n" +
				"event: error\ndata: {\"type\":\"error\",\ndata: \"request_id\":\"req_failed\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"busy\",\"future_detail\":{\"preserve\":true}}}\n\n"
			resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(stream))}
			svc := &GatewayService{cfg: &config.Config{}, rateLimitService: &RateLimitService{}}
			account := &Account{ID: 1, Platform: PlatformAnthropic}
			var result *streamingResult
			var err error
			if directPassthrough {
				result, err = svc.handleStreamingResponseAnthropicAPIKeyPassthrough(ctx, resp, c, account, time.Now(), "claude-opus-5-5")
			} else {
				result, err = svc.handleStreamingResponse(ctx, resp, c, account, time.Now(), "claude-opus-5-5", "claude-opus-5-5", true)
			}
			require.Error(t, err)
			var retryable *sseStreamErrorEventError
			require.False(t, errors.As(err, &retryable), "already-delivered SSE errors must not start failover")
			require.Equal(t, stream, rec.Body.String())
			require.Equal(t, 1, strings.Count(rec.Body.String(), "event: error"))
			require.Equal(t, 10, result.usage.InputTokens)
		})
	}
}

func TestProtocolPreservationPassthroughHeaderConflictIsClientError(t *testing.T) {
	ctx, c, rec := protocolResponseContext(t)
	svc := &GatewayService{cfg: &config.Config{}}
	account := &Account{ID: 1, Platform: PlatformAnthropic, Type: AccountTypeAPIKey, Credentials: map[string]any{
		"api_key": "test-upstream-key", credKeyHeaderOverrideEnabled: true,
		credKeyHeaderOverrides: map[string]any{"anthropic-beta": "different-beta-2099-01-01"},
	}}
	c.Request.Header.Set("anthropic-beta", "compact-2026-01-12")
	_, err := svc.forwardAnthropicAPIKeyPassthrough(ctx, c, account, []byte(`{"model":"claude-opus-5-5","max_tokens":64,"messages":[{"role":"user","content":"hello"}]}`), "claude-opus-5-5", "claude-opus-5-5", false, time.Now())
	var blocked *BetaBlockedError
	require.ErrorAs(t, err, &blocked)
	require.True(t, IsGatewayRequestValidationError(err))
	require.Equal(t, "false", rec.Result().Header.Get("X-Should-Retry"))
	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Contains(t, rec.Body.String(), "invalid_request_error")
	require.True(t, IsResponseCommitted(c))
}

func TestProtocolPreservationNativeStreamReadErrorRetainsRecovery(t *testing.T) {
	for _, started := range []bool{false, true} {
		t.Run(fmt.Sprint(started), func(t *testing.T) {
			ctx, c, rec := protocolResponseContext(t)
			var payload []byte
			if started {
				payload = []byte("event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":5}}}\n\n")
			}
			resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: &streamReadCloser{payload: payload, err: io.ErrUnexpectedEOF}}
			svc := &GatewayService{cfg: &config.Config{}, rateLimitService: &RateLimitService{}}
			result, err := svc.handleStreamingResponse(ctx, resp, c, &Account{ID: 1}, time.Now(), "claude-opus-5-5", "claude-opus-5-5", true)
			require.Error(t, err)
			var failover *UpstreamFailoverError
			if started {
				require.False(t, errors.As(err, &failover))
				require.NotNil(t, result)
				require.Contains(t, rec.Body.String(), "stream_read_error")
			} else {
				require.ErrorAs(t, err, &failover)
				require.Nil(t, result)
				require.True(t, failover.RetryableOnSameAccount)
				require.Empty(t, rec.Body.String())
			}
		})
	}
}

func TestProtocolPreservationUpstreamUnauthorized(t *testing.T) {
	for _, started := range []bool{false, true} {
		ctx, c, rec := protocolResponseContext(t)
		if started {
			c.Header("Content-Type", "text/event-stream")
			c.Writer.WriteHeaderNow()
		}
		resp := &http.Response{StatusCode: 401, Header: http.Header{"Www-Authenticate": {"Bearer private"}, "Retry-After": {"7"}, "Request-Id": {"private"}}, Body: io.NopCloser(strings.NewReader(`{"error":{"type":"authentication_error","message":"private"}}`))}
		svc := &GatewayService{cfg: &config.Config{}}
		_, err := svc.handleErrorResponse(ctx, resp, c, &Account{ID: 1, Platform: PlatformAnthropic, Type: AccountTypeOAuth})
		require.Error(t, err)
		require.Equal(t, 401, c.GetInt(OpsUpstreamStatusCodeKey))
		require.Empty(t, rec.Header().Get("WWW-Authenticate"))
		require.Empty(t, rec.Header().Get("Retry-After"))
		require.Empty(t, rec.Header().Get("Request-Id"))
		require.NotContains(t, rec.Body.String(), "private")
		require.Contains(t, rec.Body.String(), "upstream_error")
		if started {
			require.Equal(t, 200, rec.Code)
			require.Equal(t, 1, strings.Count(rec.Body.String(), "event: error"))
		} else {
			require.Equal(t, 502, rec.Code)
			require.Equal(t, "false", rec.Header().Get("X-Should-Retry"))
		}
	}
}
func TestMaskedRelayFailureStopsAtIngress(t *testing.T) {
	svc := &GatewayService{}
	acct := &Account{Platform: PlatformAnthropic, Type: AccountTypeAPIKey}
	resp := &http.Response{StatusCode: 502, Header: http.Header{"X-Should-Retry": {"false"}}}
	require.False(t, svc.shouldRetryAnthropicResponse(acct, resp))
	require.Equal(t, NextAccountStop, svc.anthropicForwardError(acct, resp, nil, false).NextAccountAction)
	resp.Header.Del("X-Should-Retry")
	require.NotEqual(t, NextAccountStop, svc.anthropicForwardError(acct, resp, nil, false).NextAccountAction)
}
