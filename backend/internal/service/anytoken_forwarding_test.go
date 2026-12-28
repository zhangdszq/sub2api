//go:build unit

package service

import (
	"bytes"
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

func TestManagedChannelNativeForwarding(t *testing.T) {
	for _, tc := range []struct{ path, mode, body, reply string }{
		{"responses", "force_responses", `{"model":"public","input":"hi","instructions":"client","reasoning":{"effort":"minimal"},"safety_identifier":"enduser","extra_test":true}`, `{"id":"resp_test","model":"deploy","output":[],"usage":{"input_tokens":3,"output_tokens":1},"vendor":42}`},
		{"chat/completions", "force_chat_completions", `{"model":"public","messages":[{"role":"user","content":"hi"}],"extra_test":true}`, `{"id":"chatcmpl_test","model":"deploy","choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":3,"completion_tokens":1},"vendor":42}`},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			for _, enabled := range []bool{false, true} {
				p := map[string]any{"requestBody": enabled, "responseBody": enabled, "requestHeaders": enabled, "headers": "OpenAI-Beta, X-Trace-Id, X-Api-Key, X-Forwarded-For, X-Admin-Token, Authorization", "injectPrompt": enabled, "prompt": "additional"}
				a := &Account{ID: 3, Name: "AT-CHANNEL-x", Platform: PlatformOpenAI, Type: AccountTypeAPIKey,
					Credentials: map[string]any{"base_url": "https://api.openai.com", "api_key": "managed-key", "model_mapping": map[string]any{"public": "deploy"}},
					Extra:       map[string]any{"openai_responses_mode": tc.mode, "anytoken_forwarding": p}}
				w := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(w)
				b := []byte(tc.body)
				c.Request = httptest.NewRequest("POST", "/v1/"+tc.path, bytes.NewReader(b))
				for _, k := range []string{"X-Trace-Id", "OpenAI-Beta", "X-Admin-Token", "X-Api-Key", "Authorization", "Cookie", "X-Forwarded-For"} {
					c.Request.Header.Set(k, "client")
				}
				up := &httpUpstreamRecorder{resp: newJSONResponse(200, tc.reply)}
				svc := &OpenAIGatewayService{cfg: &config.Config{}, httpUpstream: up}
				var result *OpenAIForwardResult
				var err error
				if tc.path == "responses" {
					result, err = svc.Forward(context.Background(), c, a, b)
				} else {
					result, err = svc.ForwardAsChatCompletions(context.Background(), c, a, b, "", "")
				}
				require.NoError(t, err)
				require.EqualValues(t, 3, result.Usage.InputTokens)
				require.EqualValues(t, 1, result.Usage.OutputTokens)
				require.Equal(t, "Bearer managed-key", up.lastReq.Header.Get("Authorization"))
				for _, k := range []string{"X-Admin-Token", "X-Api-Key", "X-Forwarded-For", "Cookie"} {
					require.Empty(t, up.lastReq.Header.Get(k))
				}
				for _, k := range []string{"X-Trace-Id", "OpenAI-Beta"} {
					require.Equal(t, enabled, up.lastReq.Header.Get(k) == "client")
				}
				require.Equal(t, "deploy", gjson.GetBytes(up.lastBody, "model").String())
				require.Equal(t, enabled, bytes.Contains(up.lastBody, []byte("additional")))
				require.Equal(t, enabled, gjson.Get(w.Body.String(), "model").String() == "deploy")
				if enabled {
					require.Equal(t, tc.reply, w.Body.String())
					require.True(t, gjson.GetBytes(up.lastBody, "extra_test").Bool())
					if tc.path == "responses" {
						require.Equal(t, "client\n\nadditional", gjson.GetBytes(up.lastBody, "instructions").String())
						require.Equal(t, "minimal", gjson.GetBytes(up.lastBody, "reasoning.effort").String())
						require.Equal(t, "enduser", gjson.GetBytes(up.lastBody, "safety_identifier").String())
					} else {
						require.Equal(t, "system", gjson.GetBytes(up.lastBody, "messages.0.role").String())
						require.Equal(t, "hi", gjson.GetBytes(up.lastBody, "messages.1.content").String())
					}
				}
			}
		})
	}
}

func TestManagedChannelIsolationAndErrors(t *testing.T) {
	p := map[string]any{"upstreamErrors": true, "injectPrompt": true}
	a := &Account{Type: AccountTypeOAuth, Platform: PlatformOpenAI, Name: "AT-CHANNEL-x", Extra: map[string]any{"anytoken_forwarding": p, "openai_responses_mode": "force_responses"}, Credentials: map[string]any{"api_key": "private-value"}}
	require.Nil(t, managedForwarding(a))
	a.Type = AccountTypeAPIKey
	a.Name = "unmanaged"
	require.Nil(t, managedForwarding(a))
	a.Name = "AT-CHANNEL-x"
	pol := managedForwarding(a)
	require.Equal(t, channelProtocolBlocked, pol.protocol(a, APIProtocolChatCompletions, APIProtocolResponses))
	p["autoConvert"] = true
	require.Equal(t, APIProtocolResponses, pol.protocol(a, APIProtocolChatCompletions, APIProtocolResponses))
	for _, enable := range []bool{true, false} {
		p["upstreamErrors"] = enable
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		require.Error(t, pol.clientError(c, a, http.StatusBadRequest, []byte(`{"error":{"message":"invalid private-value","code":"invalid_model","api_key":"private-value"}}`)))
		require.NotContains(t, w.Body.String(), "private-value")
		require.Equal(t, enable, gjson.Get(w.Body.String(), "error.code").Exists())
	}
}

func TestManagedChannelStreamAndProtocol(t *testing.T) {
	body := []byte(`{"model":"public","messages":[{"role":"user","content":"hello"}],"stream":true}`)
	wire := strings.Join([]string{
		`data: {"id":"chatcmpl_1","object":"chat.completion.chunk","model":"deploy","vendor":42,"choices":[{"index":0,"delta":{"content":"ok"}}]}`,
		"",
		`data: {"id":"chatcmpl_1","object":"chat.completion.chunk","model":"deploy","choices":[],"usage":{"prompt_tokens":9,"completion_tokens":4,"total_tokens":13,"prompt_tokens_details":{"cached_tokens":3}}}`,
		"", "data: [DONE]", "", "",
	}, "\n")
	for _, mode := range []string{"force_responses", "auto", "force_chat_completions"} {
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(body))
		p := map[string]any{"requestBody": true, "responseBody": true}
		a := &Account{ID: 3, Name: "AT-CHANNEL-x", Platform: PlatformOpenAI, Type: AccountTypeAPIKey,
			Credentials: map[string]any{"base_url": "https://api.openai.com", "api_key": "managed-key", "model_mapping": map[string]any{"public": "deploy"}},
			Extra:       map[string]any{"openai_responses_mode": mode, "anytoken_forwarding": p}}
		up := &httpUpstreamRecorder{resp: &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(wire))}}
		svc := &OpenAIGatewayService{cfg: rawChatCompletionsTestConfig(), httpUpstream: up}
		result, err := svc.ForwardAsChatCompletions(context.Background(), c, a, body, "", "")
		if mode == "force_responses" {
			require.Error(t, err)
			require.Equal(t, 400, rec.Code)
			require.Nil(t, up.lastReq)
			continue
		}
		require.NoError(t, err)
		require.True(t, gjson.GetBytes(up.lastBody, "stream_options.include_usage").Bool())
		require.Equal(t, 9, result.Usage.InputTokens)
		require.Equal(t, 4, result.Usage.OutputTokens)
		require.Equal(t, 3, result.Usage.CacheReadInputTokens)
		require.Equal(t, wire, rec.Body.String())
	}
}

func TestManagedChannelBridge(t *testing.T) {
	p := map[string]any{"injectPrompt": true, "prompt": "extra", "requestHeaders": true, "headers": "X-Trace-Id"}
	a := &Account{ID: 3, Name: "AT-CHANNEL-x", Platform: PlatformOpenAI, Type: AccountTypeAPIKey,
		Credentials: map[string]any{"base_url": "https://api.openai.com", "api_key": "managed-key"},
		Extra:       map[string]any{"openai_responses_mode": "force_responses", "anytoken_forwarding": p}}
	require.Equal(t, OpenAIWSIngressModeOff, a.ResolveOpenAIResponsesWebSocketV2Mode("ctx_pool"))
	p["responsesWebSocket"] = true
	require.Equal(t, OpenAIWSIngressModeHTTPBridge, a.ResolveOpenAIResponsesWebSocketV2Mode("ctx_pool"))
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest("GET", "/v1/responses", nil)
	c.Request.Header.Set("X-Trace-Id", "custom")
	c.Request.Header.Set("OpenAI-Beta", "unapproved")
	svc := &OpenAIGatewayService{cfg: &config.Config{}}
	req, err := svc.buildUpstreamRequestOpenAIPassthrough(context.Background(), c, a, []byte(`{"model":"public","input":"hello","instructions":"client"}`), "managed-key")
	require.NoError(t, err)
	data, err := io.ReadAll(req.Body)
	require.NoError(t, err)
	require.Equal(t, "client\n\nextra", gjson.GetBytes(data, "instructions").String())
	require.Equal(t, "custom", req.Header.Get("X-Trace-Id"))
	require.Empty(t, req.Header.Get("OpenAI-Beta"))
	a.Extra["openai_responses_mode"] = "force_chat_completions"
	require.Equal(t, OpenAIWSIngressModeOff, a.ResolveOpenAIResponsesWebSocketV2Mode("ctx_pool"))
}

func TestManagedChannelErrorFrames(t *testing.T) {
	a := &Account{Credentials: map[string]any{"api_key": "private-value"}}
	for _, enabled := range []bool{false, true} {
		p := channelForwarding{"upstreamErrors": enabled}
		msg := p.streamError(a, "response.failed", []byte(`{"type":"response.failed","response":{"id":"resp_ok","usage":{"input_tokens":4},"error":{"code":"context_limit","message":"invalid private-value","debug":"private-value"}}}`))
		require.NotContains(t, string(msg), "private-value")
		require.Equal(t, enabled, gjson.GetBytes(msg, "response.error.code").Exists())
		require.EqualValues(t, 4, gjson.GetBytes(msg, "response.usage.input_tokens").Int())
		require.NotContains(t, string(p.streamError(a, "", []byte(`{"error":{"message":"token is private"}}`))), "private")
	}
}
