package service

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestAnthropicSafeguards(t *testing.T) {
	const beta = "dangerous-tool-use-2026-09-03"
	const field = `{"review":true}`
	const body = `{"model":"claude-opus-5-6","max_tokens":64,"safeguards":` + field + `,"messages":[{"role":"user","content":"hello"}]}`
	require.NoError(t, ValidateAnthropicMessagesTopLevelFields([]byte(body)))
	require.Error(t, ValidateAnthropicMessagesTopLevelFields([]byte(strings.Replace(body, "safeguards", "safeguard", 1))))
	bedrock, err := PrepareBedrockRequestBody([]byte(body), "claude-opus-5-6", beta)
	require.NoError(t, err)
	require.Equal(t, field, gjson.GetBytes(bedrock, "safeguards").Raw)
	require.Contains(t, gjson.GetBytes(bedrock, "anthropic_beta").Raw, beta)

	resetGatewayForwardingSettingsCacheForTest(t)
	t.Cleanup(func() { resetGatewayForwardingSettingsCacheForTest(t) })
	for _, mode := range []string{ClaudeInjectionModeMicro, ClaudeInjectionModeFull, ClaudeInjectionModeZero} {
		for _, stream := range []bool{false, true} {
			name := mode + "/json"
			payload := body
			ct := "application/json"
			response := `{"id":"msg_1","type":"message","role":"assistant","model":"claude-opus-5-6","content":[{"type":"tool_use","id":"toolu_test123","name":"check","input":{}}],"safeguard_results":[{"tool_use_id":"toolu_test123"}],"usage":{"input_tokens":10,"output_tokens":2}}`
			if stream {
				name = mode + "/sse"
				payload = strings.Replace(body, `"max_tokens"`, `"stream":true,"max_tokens"`, 1)
				ct = "text/event-stream"
				response = `event: message_start
data: {"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","content":[],"model":"claude-opus-5-6","usage":{"input_tokens":10,"output_tokens":0}}}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"tool_use"},"safeguard_results":[{"tool_use_id":"toolu_test123"}],"usage":{"output_tokens":2}}

event: message_stop
data: {"type":"message_stop"}

`
			}
			t.Run(name, func(t *testing.T) {
				cfg := &config.Config{Gateway: config.GatewayConfig{MaxLineSize: defaultMaxLineSize}}
				account := &Account{ID: 501, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Credentials: map[string]any{"access_token": "test"}, Status: StatusActive, Schedulable: true}
				upstream := &anthropicHTTPUpstreamRecorder{resp: &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{ct}}, Body: io.NopCloser(strings.NewReader(response))}}
				svc := &GatewayService{cfg: cfg, responseHeaderFilter: compileResponseHeaderFilter(cfg), httpUpstream: upstream, settingService: NewSettingService(&gatewayTTLSettingRepo{data: map[string]string{}}, cfg), rateLimitService: &RateLimitService{}, deferredService: &DeferredService{}}
				ctx := context.WithValue(t.Context(), trustedClaudeInjectionModeContextKey{}, mode)
				w := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(w)
				c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(payload)).WithContext(ctx)
				c.Request.Header.Add("Anthropic-Beta", "compact-2026-01-12")
				c.Request.Header.Add("Anthropic-Beta", beta)
				parsed, err := ParseGatewayRequest(NewRequestBodyRef([]byte(payload)), PlatformAnthropic)
				require.NoError(t, err)
				require.NoError(t, ValidateParsedAnthropicMessagesTopLevelFields(parsed))
				_, err = svc.Forward(ctx, c, account, parsed)
				require.NoError(t, err)
				require.True(t, containsBetaToken(getHeaderRaw(upstream.lastReq.Header, "anthropic-beta"), beta))
				require.Equal(t, field, gjson.GetBytes(upstream.lastBody, "safeguards").Raw)
				require.Contains(t, w.Body.String(), `"safeguard_results":[{"tool_use_id":"toolu_test123"}]`)
			})
		}
	}
}
