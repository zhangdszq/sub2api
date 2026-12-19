//go:build unit

package service

import (
	"context"
	"encoding/json"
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

func TestZeroDualCompatOutboundAndUsage(t *testing.T) {
	enableExperimentalDualAnchorForTest(t)
	gin.SetMode(gin.TestMode)
	content := strings.Repeat("stable customer content ", 80) + "ending"
	for _, endpoint := range []string{"chat", "responses"} {
		for _, stream := range []bool{false, true} {
			for _, tc := range []struct {
				name, typ, mode       string
				relay, all, wantSplit bool
			}{
				{"oauth", AccountTypeOAuth, ClaudeInjectionModeZero, false, true, true},
				{"setup", AccountTypeSetupToken, ClaudeInjectionModeZero, false, true, true},
				{"api", AccountTypeAPIKey, ClaudeInjectionModeZero, false, true, false},
				{"relay", AccountTypeOAuth, ClaudeInjectionModeZero, true, true, false},
				{"relay-api", AccountTypeAPIKey, ClaudeInjectionModeZero, true, true, false},
				{"micro", AccountTypeOAuth, ClaudeInjectionModeMicro, false, true, false},
				{"all-off", AccountTypeOAuth, ClaudeInjectionModeZero, false, false, false},
			} {
				t.Run(endpoint+"/"+tc.name+"/"+map[bool]string{true: "stream", false: "buffered"}[stream], func(t *testing.T) {
					previousAll := experimentalDualAnchorConfig.allEnterprises
					experimentalDualAnchorConfig.allEnterprises = tc.all
					t.Cleanup(func() { experimentalDualAnchorConfig.allEnterprises = previousAll })
					req := map[string]any{"model": "claude-sonnet-4-6", "stream": stream, "prompt_cache_key": "stable-session"}
					if endpoint == "chat" {
						req["messages"] = []map[string]string{{"role": "system", "content": content}, {"role": "user", "content": "hello"}}
					} else {
						req["instructions"] = content
						req["input"] = "hello"
					}
					body, err := json.Marshal(req)
					require.NoError(t, err)
					repo := &gatewayTTLSettingRepo{data: map[string]string{claudeOAuthUserInjectionModeKey(2): tc.mode}}
					cfg := &config.Config{}
					var upstreamHeader http.Header
					upstream := &queuedHTTPUpstreamStub{responses: []*http.Response{{StatusCode: 200, Header: http.Header{"Content-Type": []string{"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(namespaceToolAnthropicStream()))}}, onCall: func(r *http.Request, _ *queuedHTTPUpstreamStub) { upstreamHeader = r.Header.Clone() }}
					svc := &GatewayService{cfg: cfg, settingService: NewSettingService(repo, cfg), httpUpstream: upstream, tlsFPProfileService: &TLSFingerprintProfileService{}}
					w := httptest.NewRecorder()
					c, _ := gin.CreateTestContext(w)
					ctx := context.WithValue(context.Background(), ctxkey.UserID, int64(2))
					c.Request = httptest.NewRequest(http.MethodPost, "/v1/"+endpoint, strings.NewReader(string(body))).WithContext(ctx)
					group := int64(48)
					c.Set("api_key", &APIKey{ID: 35, UserID: 2, GroupID: &group, Status: StatusActive})
					creds := map[string]any{"access_token": "test-token", "api_key": "test-key"}
					account := &Account{ID: 402, Platform: PlatformAnthropic, Type: tc.typ, Credentials: creds, Status: StatusActive, Schedulable: true}
					if tc.relay && tc.typ == AccountTypeAPIKey {
						account.Extra = map[string]any{"anytoken_relay_node_code": "test-node"}
						account.Credentials["base_url"] = "https://relay.example.com"
					} else if tc.relay {
						account.Extra = map[string]any{"custom_base_url_enabled": true, "custom_base_url": "https://relay.example.com"}
					}
					var result *ForwardResult
					if endpoint == "chat" {
						result, err = svc.ForwardAsChatCompletions(ctx, c, account, body, nil)
					} else {
						result, err = svc.ForwardAsResponses(ctx, c, account, body, nil)
					}
					require.NoError(t, err)
					require.NotNil(t, result)
					require.Len(t, upstream.requestBodies, 1)
					if tc.relay && tc.typ == AccountTypeAPIKey {
						relayCtx := WithVerifiedClaudeInjectionModeFromRelayRequest(context.Background(), upstreamHeader, http.MethodPost, "/v1/messages")
						require.True(t, dualAnchorAuthorized(relayCtx), "authorized internal relay must receive a valid assertion")
					}
					require.Equal(t, 10, result.Usage.InputTokens)
					require.Equal(t, 5, result.Usage.OutputTokens)
					message := gjson.GetBytes(upstream.requestBodies[0], "messages.0.content")
					if message.IsArray() {
						require.Equal(t, "hello", message.Get("0.text").String())
					} else {
						require.Equal(t, "hello", message.String())
					}
					if stream {
						require.Contains(t, w.Header().Get("Content-Type"), "text/event-stream")
					}
					blocks := gjson.GetBytes(upstream.requestBodies[0], "system").Array()
					var client []gjson.Result
					for _, b := range blocks {
						if !isRealClaudeBillingHeaderText(b.Get("text").String()) && b.Get("text").String() != claudeCodeSystemPrompt {
							client = append(client, b)
						}
					}
					if tc.wantSplit {
						require.Len(t, client, 2)
					} else {
						require.Len(t, client, 1)
					}
					var joined string
					for _, b := range client {
						joined += b.Get("text").String()
					}
					require.Equal(t, content, joined)
					if tc.wantSplit {
						require.True(t, client[0].Get("cache_control").Exists())
						require.True(t, client[1].Get("cache_control").Exists())
						require.NotContains(t, string(upstream.requestBodies[0]), claudeCodeSystemPrompt)
					}
				})
			}
		}
	}
}
