package service

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

// Redis snapshots from the previous release may retain the removed group flag.
// Loading one must not restore the retired pool override or break authentication.
func groupFromRetiredPassthroughSnapshot(t *testing.T) *Group {
	t.Helper()
	var snapshot APIKeyAuthSnapshot
	require.NoError(t, json.Unmarshal([]byte(`{
		"api_key_id":1,"user_id":42,"status":"active",
		"user":{"id":42,"status":"active"},
		"group":{"id":17,"name":"existing-pool","platform":"anthropic","status":"active","prompt_passthrough":true}
	}`), &snapshot))
	apiKeyService := &APIKeyService{}
	apiKey := apiKeyService.snapshotToAPIKey("test-key", &snapshot)
	require.NotNil(t, apiKey.Group)
	require.True(t, apiKey.Group.Hydrated)
	require.Equal(t, int64(17), apiKey.Group.ID)
	raw, err := json.Marshal(apiKeyService.snapshotFromAPIKey(context.Background(), apiKey))
	require.NoError(t, err)
	require.NotContains(t, string(raw), "prompt_passthrough")
	return apiKey.Group
}

func TestRetiredPoolPassthroughCannotOverrideEnterpriseMode(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, mode := range []string{ClaudeInjectionModeMicro, ClaudeInjectionModeFull} {
		for _, legacyAccountFlag := range []any{nil, true, "true"} {
			for _, endpoint := range []string{"messages", "messages/count_tokens", "chat/completions", "responses"} {
				t.Run(fmt.Sprintf("%s/account_flag=%v/%s", mode, legacyAccountFlag, endpoint), func(t *testing.T) {
					resetGatewayForwardingSettingsCacheForTest(t)
					t.Cleanup(func() { resetGatewayForwardingSettingsCacheForTest(t) })
					cfg := &config.Config{Gateway: config.GatewayConfig{MaxLineSize: defaultMaxLineSize}}
					settings := NewSettingService(&gatewayTTLSettingRepo{data: map[string]string{
						claudeOAuthUserInjectionModeKey(42):              mode,
						SettingKeyEnableClaudeOAuthSystemPromptInjection: "true",
						SettingKeyClaudeOAuthSystemPrompt:                "FULL policy marker",
						SettingKeyEnableClientDatelineNormalization:      "false",
						SettingKeyRewriteMessageCacheControl:             "false",
					}}, cfg)
					ctx := context.WithValue(context.Background(), ctxkey.UserID, int64(42))
					ctx = context.WithValue(ctx, ctxkey.Group, groupFromRetiredPassthroughSnapshot(t))
					account := &Account{
						ID: 101, Platform: PlatformAnthropic, Type: AccountTypeSetupToken,
						Status: StatusActive, Credentials: map[string]any{"access_token": "test-token"},
					}
					if legacyAccountFlag != nil {
						account.Extra = map[string]any{"anytoken_prompt_passthrough": legacyAccountFlag}
					}
					body := `{"model":"claude-sonnet-4-6","max_tokens":128,"system":[{"type":"text","text":"caller instruction"}],"messages":[{"role":"user","content":"hello"}]}`
					response := `{"id":"msg_test","type":"message","role":"assistant","model":"claude-sonnet-4-6","content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":12,"output_tokens":1}}`
					if endpoint == "messages/count_tokens" {
						response = `{"input_tokens":12}`
					} else if endpoint == "chat/completions" || endpoint == "responses" {
						response = retiredPoolPassthroughResponseStream
						if endpoint == "chat/completions" {
							body = `{"model":"claude-sonnet-4-6","max_tokens":128,"messages":[{"role":"system","content":"caller instruction"},{"role":"user","content":"hello"}],"stream":false}`
						} else {
							body = `{"model":"claude-sonnet-4-6","max_output_tokens":128,"instructions":"caller instruction","input":"hello","stream":false}`
						}
					}
					upstream := &anthropicHTTPUpstreamRecorder{resp: &http.Response{
						StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}},
						Body: io.NopCloser(strings.NewReader(response)),
					}}
					svc := &GatewayService{cfg: cfg, httpUpstream: upstream, settingService: settings,
						responseHeaderFilter: compileResponseHeaderFilter(cfg), rateLimitService: &RateLimitService{}, deferredService: &DeferredService{}}
					c, _ := gin.CreateTestContext(httptest.NewRecorder())
					c.Request = httptest.NewRequest(http.MethodPost, "/v1/"+endpoint, strings.NewReader(body)).WithContext(ctx)
					c.Request.Header.Set("User-Agent", "ordinary-client")
					var err error
					switch endpoint {
					case "chat/completions":
						_, err = svc.ForwardAsChatCompletions(ctx, c, account, []byte(body), nil)
					case "responses":
						_, err = svc.ForwardAsResponses(ctx, c, account, []byte(body), nil)
					default:
						parsed, parseErr := ParseGatewayRequest(NewRequestBodyRef([]byte(body)), PlatformAnthropic)
						require.NoError(t, parseErr)
						if endpoint == "messages/count_tokens" {
							err = svc.ForwardCountTokens(ctx, c, account, parsed)
						} else {
							_, err = svc.Forward(ctx, c, account, parsed)
						}
					}
					require.NoError(t, err)
					require.NotNil(t, upstream.lastReq)
					require.Contains(t, upstream.lastReq.Header.Get("User-Agent"), "claude-cli")
					system := gjson.GetBytes(upstream.lastBody, "system").Array()
					if mode == ClaudeInjectionModeMicro {
						expectedBlocks := 3
						identityIdx := 1
						if endpoint == "messages/count_tokens" {
							expectedBlocks = 2
							identityIdx = 0
						} else {
							require.True(t, strings.HasPrefix(system[0].Get("text").String(), "x-anthropic-billing-header:"))
						}
						require.Len(t, system, expectedBlocks)
						require.Equal(t, claudeCodeSystemPrompt, system[identityIdx].Get("text").String())
						require.Contains(t, gjson.GetBytes(upstream.lastBody, "system").Raw, "caller instruction")
						require.NotContains(t, string(upstream.lastBody), "FULL policy marker")
					} else {
						require.Contains(t, string(upstream.lastBody), "FULL policy marker")
					}
				})
			}
		}
	}
}

const retiredPoolPassthroughResponseStream = "event: message_start\n" +
	`data: {"type":"message_start","message":{"id":"msg_test","type":"message","role":"assistant","model":"claude-sonnet-4-6","content":[],"usage":{"input_tokens":12}}}` + "\n\n" +
	"event: content_block_start\n" + `data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}` + "\n\n" +
	"event: content_block_delta\n" + `data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"ok"}}` + "\n\n" +
	"event: content_block_stop\n" + `data: {"type":"content_block_stop","index":0}` + "\n\n" +
	"event: message_delta\n" + `data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":1}}` + "\n\n" +
	"event: message_stop\n" + `data: {"type":"message_stop"}` + "\n\n"
