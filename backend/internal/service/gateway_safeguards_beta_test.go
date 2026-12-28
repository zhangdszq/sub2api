//go:build unit

package service

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestAnthropicSafeguardsBedrockForward(t *testing.T) {
	const body = `{"model":"claude-sonnet-4-5","max_tokens":16,"safeguards":{"review":true},"messages":[{"role":"user","content":"hi"}]}`
	ctx := t.Context()
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(body))
	c.Request.Header.Add("Anthropic-Beta", "compact-2026-01-12")
	PairSafeguardsBeta(c.Request.Header, []byte(body))
	PairSafeguardsBeta(c.Request.Header, []byte(body))
	require.Len(t, c.Request.Header.Values("Anthropic-Beta"), 2)
	require.Equal(t, safeguardsBeta, filterVertexBetaTokens(anthropicClientBetaHeader(c.Request.Header), nil))
	require.Error(t, checkSafeguardsBeta([]byte(body), filterVertexBetaTokens(safeguardsBeta, map[string]struct{}{safeguardsBeta: {}})))
	require.NoError(t, checkSafeguardsBeta([]byte("{}"), ""))
	upstream := &anthropicHTTPUpstreamRecorder{resp: &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"id":"msg_1","type":"message","role":"assistant","content":[],"usage":{"input_tokens":10,"output_tokens":2}}`))}}
	cfg := &config.Config{Gateway: config.GatewayConfig{MaxLineSize: defaultMaxLineSize}}
	svc := &GatewayService{cfg: cfg, httpUpstream: upstream, responseHeaderFilter: compileResponseHeaderFilter(cfg), rateLimitService: &RateLimitService{cfg: cfg}}
	parsed := &ParsedRequest{Model: "claude-sonnet-4-5", Body: NewRequestBodyRef([]byte(body))}
	_, err := svc.forwardBedrock(ctx, c, newBedrockErrorTestAccount(), parsed, time.Now())
	require.NoError(t, err)
	require.Contains(t, gjson.GetBytes(upstream.lastBody, "anthropic_beta").Raw, safeguardsBeta)
	require.True(t, gjson.GetBytes(upstream.lastBody, "safeguards.review").Bool())
}

func TestAnthropicSafeguardsNativePairBeforeOverride(t *testing.T) {
	body := []byte(`{"model":"k3","safeguards":{"review":true},"messages":[]}`)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	c.Request.Header.Set("Anthropic-Beta", "compact-2026-01-12")
	svc := &OpenAIGatewayService{}
	req, wire, err := svc.buildNativeAnthropicUpstreamRequest(t.Context(), c, nativeAnthropicTestAccount(), body, "test", "https://upstream.example/v1/messages")
	require.NoError(t, err)
	require.True(t, gjson.GetBytes(wire, "safeguards.review").Bool())
	require.True(t, containsBetaToken(anthropicClientBetaHeader(req.Header), safeguardsBeta))
	require.Equal(t, "compact-2026-01-12", anthropicClientBetaHeader(c.Request.Header))
}
