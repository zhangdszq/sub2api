package service

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/util/responseheaders"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestAnyTokenTracePreservesZeroActualCost(t *testing.T) {
	usage := &UsageLog{ID: 32, ActualCost: 0, TotalCost: 1.25}
	p := buildAnyTokenTracePayload(usage)
	require.Equal(t, p.TraceID, buildAnyTokenTracePayload(usage).TraceID)
	require.Zero(t, p.CostUSD)
	require.Equal(t, 1.25, p.OriginalCostUSD)
}

func TestChatStreamForwardsUpstreamIdentifiers(t *testing.T) {
	t.Parallel()

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)

	resp := &http.Response{
		Header: http.Header{"Request-Id": {"review-rid"}, "Anthropic-Organization-Id": {"review-org"}},
		Body: io.NopCloser(strings.NewReader(strings.Join([]string{
			`event:message_start`,
			`data:{"type":"message_start","message":{"id":"msg_c2","type":"message","role":"assistant","content":[],"model":"k3","stop_reason":"","usage":{"input_tokens":21,"cache_read_input_tokens":6,"cache_creation_input_tokens":1}}}`,
			``,
			`event:content_block_start`,
			`data:{"type":"content_block_start","index":0,"content_block":{"type":"text","text":"OK"}}`,
			``,
			`event:message_delta`,
			`data:{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":4}}`,
			``,
			`event:message_stop`,
			`data:{"type":"message_stop"}`,
			``,
		}, "\n"))),
	}

	svc := &GatewayService{responseHeaderFilter: responseheaders.CompileHeaderFilter(config.ResponseHeaderConfig{})}
	result, err := svc.handleCCStreamingFromAnthropic(resp, c, "k3", "k3", nil, time.Now())
	require.NoError(t, err)
	require.NotNil(t, result)
	require.Equal(t, "review-rid", rec.Result().Header.Get("Request-Id"))
	require.Equal(t, "review-org", rec.Result().Header.Get("Anthropic-Organization-Id"))
	require.Equal(t, "review-rid", result.RequestID)
	require.Equal(t, 21, result.Usage.InputTokens)
	require.Equal(t, 4, result.Usage.OutputTokens)
	require.Equal(t, 6, result.Usage.CacheReadInputTokens)
	require.Equal(t, 1, result.Usage.CacheCreationInputTokens)
	require.Contains(t, rec.Body.String(), `[DONE]`)
}

func TestAnthropicHeadersReplacePreviousAttemptAndHonorRemoval(t *testing.T) {
	dst := make(http.Header)
	writeAnthropicPassthroughResponseHeaders(dst, http.Header{"X-Request-Id": {"first"}, "Anthropic-Organization-Id": {"org"}}, nil)
	require.Equal(t, "first", dst.Get("Request-Id"))
	require.Equal(t, "org", dst.Get("Anthropic-Organization-Id"))

	filter := responseheaders.CompileHeaderFilter(config.ResponseHeaderConfig{Enabled: true, ForceRemove: []string{"request-id"}})
	writeAnthropicPassthroughResponseHeaders(dst, http.Header{"X-Request-Id": {"second"}}, filter)
	require.Equal(t, "second", dst.Get("X-Request-Id"))
	require.Empty(t, dst.Get("Request-Id"))
	require.Empty(t, dst.Get("Anthropic-Organization-Id"))
}

func TestMessagesStreamForwardsUpstreamIdentifiers(t *testing.T) {
	svc := &GatewayService{cfg: &config.Config{}, rateLimitService: &RateLimitService{}}
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	body := "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"m\",\"usage\":{\"input_tokens\":1}}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
	resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{"X-Request-Id": {"messages-id"}, "Anthropic-Organization-Id": {"messages-org"}}, Body: io.NopCloser(strings.NewReader(body))}
	_, err := svc.handleStreamingResponse(context.Background(), resp, c, &Account{ID: 1}, time.Now(), "model", "model", false)
	require.NoError(t, err)
	require.Equal(t, "messages-id", rec.Result().Header.Get("Request-Id"))
	require.Equal(t, "messages-org", rec.Result().Header.Get("Anthropic-Organization-Id"))
	require.Contains(t, rec.Body.String(), "message_stop")
}

func TestPassthroughAndNativeAnthropicRespectForceRemoveAndExtractRequestID(t *testing.T) {
	t.Parallel()

	filter := responseheaders.CompileHeaderFilter(config.ResponseHeaderConfig{
		Enabled:     true,
		ForceRemove: []string{"x-request-id"},
	})
	streamBody := "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"m\",\"usage\":{\"input_tokens\":2}}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"

	t.Run("passthrough_stream_honors_force_remove", func(t *testing.T) {
		svc := &GatewayService{cfg: &config.Config{}, responseHeaderFilter: filter}
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
		resp := &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Request-Id": {"pass-rid"}, "Anthropic-Organization-Id": {"pass-org"}},
			Body:       io.NopCloser(strings.NewReader(streamBody)),
		}
		_, err := svc.handleStreamingResponseAnthropicAPIKeyPassthrough(context.Background(), resp, c, &Account{ID: 1}, time.Now(), "model")
		require.NoError(t, err)
		require.Equal(t, "pass-rid", rec.Result().Header.Get("Request-Id"))
		require.Equal(t, "pass-org", rec.Result().Header.Get("Anthropic-Organization-Id"))
		require.Empty(t, rec.Result().Header.Get("X-Request-Id"))
	})

	t.Run("native_anthropic_stream_extracts_request_id_and_honors_force_remove", func(t *testing.T) {
		svc := &OpenAIGatewayService{cfg: &config.Config{}, responseHeaderFilter: filter}
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
		resp := &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Request-Id": {"native-rid"}, "Anthropic-Organization-Id": {"native-org"}},
			Body:       io.NopCloser(strings.NewReader(streamBody)),
		}
		res, err := svc.handleNativeAnthropicStreamingResponse(context.Background(), resp, c, &Account{ID: 1}, "model", "model", "model", nil, time.Now())
		require.NoError(t, err)
		require.Equal(t, "native-rid", res.RequestID)
		require.Equal(t, "native-rid", rec.Result().Header.Get("Request-Id"))
		require.Equal(t, "native-org", rec.Result().Header.Get("Anthropic-Organization-Id"))
		require.Empty(t, rec.Result().Header.Get("X-Request-Id"))
	})

	t.Run("native_anthropic_buffered_extracts_request_id", func(t *testing.T) {
		svc := &OpenAIGatewayService{cfg: &config.Config{}, responseHeaderFilter: filter}
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
		resp := &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Request-Id": {"native-buf-rid"}, "Content-Type": {"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"id":"m","type":"message","role":"assistant","content":[],"usage":{"input_tokens":3,"output_tokens":4}}`)),
		}
		res, err := svc.handleNativeAnthropicBufferedResponse(context.Background(), resp, c, &Account{ID: 1}, "model", "model", "model", nil, time.Now())
		require.NoError(t, err)
		require.Equal(t, "native-buf-rid", res.RequestID)
		require.Equal(t, "native-buf-rid", rec.Result().Header.Get("Request-Id"))
		require.Empty(t, rec.Result().Header.Get("X-Request-Id"))
	})

	t.Run("chat_buffered_empty_stream_error_forwards_request_id", func(t *testing.T) {
		svc := &GatewayService{responseHeaderFilter: responseheaders.CompileHeaderFilter(config.ResponseHeaderConfig{})}
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		resp := &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Request-Id": {"err-buf-rid"}, "Anthropic-Organization-Id": {"err-org"}},
			Body:       io.NopCloser(strings.NewReader("")),
		}
		_, err := svc.handleCCBufferedFromAnthropic(resp, c, "k3", "k3", nil, time.Now())
		require.Error(t, err)
		require.Equal(t, "err-buf-rid", rec.Result().Header.Get("Request-Id"))
		require.Equal(t, "err-org", rec.Result().Header.Get("Anthropic-Organization-Id"))
	})
}
