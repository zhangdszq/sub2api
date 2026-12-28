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
		msg := p.streamError(a, "response.failed", []byte(`{"type":"response.failed","response":{"id":"resp_ok","usage":{"input_tokens":4},"error":{"code":"context_limit","message":"invalid private-value","debug":"private-value"}}}`), "public")
		require.NotContains(t, string(msg), "private-value")
		require.Equal(t, enabled, gjson.GetBytes(msg, "response.error.code").Exists())
		require.EqualValues(t, 4, gjson.GetBytes(msg, "response.usage.input_tokens").Int())
		require.NotContains(t, string(p.streamError(a, "", []byte(`{"error":{"message":"token is private"}}`), "public")), "private")
	}
}

func TestManagedChannelErrorsTakePrecedence(t *testing.T) {
	a := &Account{ID: 1, Name: "AT-CHANNEL-fixture", Type: AccountTypeAPIKey, Platform: PlatformOpenAI,
		Credentials: map[string]any{"api_key": "private-value", "base_url": "https://api.openai.com"},
		Extra:       map[string]any{"openai_responses_mode": "force_responses", "anytoken_forwarding": map[string]any{"autoConvert": true}}}
	for _, compat := range []bool{false, true} {
		for _, code := range []string{"cyber_policy", "context_length_exceeded"} {
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Request = httptest.NewRequest("POST", "/v1/responses", nil)
			bindPassthroughRule(c, PlatformOpenAI, []string{code}, 418)
			resp := newJSONResponse(400, `{"error":{"code":"`+code+`","message":"private-value","debug":"raw detail"}}`)
			svc := &OpenAIGatewayService{cfg: &config.Config{}}
			if compat {
				_, _ = svc.handleCompatErrorResponse(resp, c, a, writeAnthropicError)
			} else {
				_, _ = svc.handleErrorResponse(context.Background(), resp, c, a, nil)
			}
			require.NotEqual(t, 418, rec.Code)
			require.Contains(t, rec.Body.String(), "Upstream request failed")
			require.NotContains(t, rec.Body.String(), "private-value")
			require.NotContains(t, rec.Body.String(), "raw detail")
			require.Equal(t, code == "cyber_policy", GetOpsCyberPolicy(c) != nil)
		}
	}
	for _, stream := range []string{"false", "true"} {
		for _, endpoint := range []string{"messages", "chat/completions"} {
			for _, wire := range []string{compatCyberUpstreamSSE(), buildContextLengthFailedSSE()} {
				rec := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(rec)
				body := []byte(`{"messages":[{"role":"user","content":"hello"}],"model":"gpt-5.5","max_tokens":256,"stream":` + stream + `}`)
				c.Request = httptest.NewRequest("POST", "/v1/"+endpoint, bytes.NewReader(body))
				bindPassthroughRule(c, PlatformOpenAI, []string{"context_length_exceeded"}, 418)
				up := compatCyberUpstreamRecorder()
				up.resp.Body = io.NopCloser(strings.NewReader(wire))
				svc := &OpenAIGatewayService{cfg: &config.Config{}, httpUpstream: up}
				if endpoint == "messages" {
					_, _ = svc.ForwardAsAnthropic(context.Background(), c, a, body, "cache", "gpt-5.5")
				} else {
					_, _ = svc.ForwardAsChatCompletions(context.Background(), c, a, body, "cache", "gpt-5.5")
				}
				require.NotNil(t, up.lastReq)
				require.Empty(t, up.lastReq.Header.Get("session_id"))
				require.NotEqual(t, 418, rec.Code)
				require.Contains(t, rec.Body.String(), "Upstream request failed", endpoint+" stream="+stream)
				require.NotContains(t, rec.Body.String(), "flagged for cyber policy")
				require.NotContains(t, rec.Body.String(), "exceeds the context")
			}
		}
	}
}

func TestManagedChannelErrorEnvelope(t *testing.T) {
	a := &Account{ID: 1, Name: "AT-CHANNEL-x", Type: AccountTypeAPIKey, Platform: PlatformOpenAI,
		Credentials: map[string]any{"api_key": "private-value", "base_url": "https://fixture.openai.azure.com/openai/v1"},
		Extra:       map[string]any{"anytoken_forwarding": map[string]any{"requestBody": true, "upstreamErrors": true}}}
	p := managedForwarding(a)
	wire, err := prepareOpenAIWSHTTPBridgeBody(a, []byte(`{"type":"response.create","reasoning":{"effort":"none"},"tools":[{"type":"custom","name":"x"}]}`))
	require.NoError(t, err)
	require.Equal(t, "none", gjson.GetBytes(wire, "reasoning.effort").String())
	require.Equal(t, "custom", gjson.GetBytes(wire, "tools.0.type").String())
	flat := p.streamError(a, "error", []byte(`{"type":"error","code":"bad_input","message":"wrong field","sequence_number":5}`), "public")
	require.Equal(t, "bad_input", gjson.GetBytes(flat, "code").String())
	require.Equal(t, "wrong field", gjson.GetBytes(flat, "message").String())
	failed := p.streamError(a, "response.failed", []byte(`{"type":"response.failed","sequence_number":44,"response":{"model":"secret部署","error":{"message":"wrong field"}}}`), "public")
	require.Equal(t, "public", gjson.GetBytes(failed, "response.model").String())
	require.EqualValues(t, 44, gjson.GetBytes(failed, "sequence_number").Int())
	require.Equal(t, "[]", gjson.GetBytes(failed, "response.output").Raw)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Header("WWW-Authenticate", "Bearer")
	c.Header("Retry-After", "123")
	require.Error(t, p.clientError(c, a, 401, nil))
	require.Equal(t, 502, rec.Code)
	require.Equal(t, "false", rec.Header().Get("X-Should-Retry"))
	require.Empty(t, rec.Header().Get("Retry-After"))
	require.Empty(t, rec.Header().Get("WWW-Authenticate"))
}

func TestManagedChannelWSDoesNotLowerCustomTools(t *testing.T) {
	const reply = `{"type":"response.completed","sequence_number":4,"response":{"id":"resp_123","status":"completed","output":[{"type":"custom_tool_call","call_id":"c2","name":"inspect","input":"data"}],"usage":{"input_tokens":11,"output_tokens":3}}}`
	upstream := &httpUpstreamRecorder{resp: &http.Response{
		StatusCode: 200, Header: http.Header{"Content-Type": []string{"text/event-stream"}},
		Body: io.NopCloser(strings.NewReader("data: " + reply + "\n\n")),
	}}
	svc := &OpenAIGatewayService{cfg: &config.Config{}, httpUpstream: upstream}
	a := &Account{ID: 1, Name: "AT-CHANNEL-fixture", Type: AccountTypeAPIKey, Platform: PlatformOpenAI,
		Credentials: map[string]any{"api_key": "managed-key", "base_url": "https://compatible.example/v1"},
		Extra:       map[string]any{"openai_responses_mode": "force_responses", "anytoken_forwarding": map[string]any{"requestBody": true, "responseBody": true, "responsesWebSocket": true}}}
	b := []byte(`{"type":"response.create","model":"gpt-5","reasoning":{"effort":"none"},"tools":[{"type":"custom","name":"inspect"}],"input":[{"type":"custom_tool_call","name":"inspect","call_id":"c1","input":"data"},{"type":"custom_tool_call_output","call_id":"c1","output":"ok"}]}`)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest("GET", "/v1/responses", nil)
	var frame []byte
	result, err := svc.proxyOpenAIWSHTTPBridgeTurn(context.Background(), c, a, "managed-key", b, len(b), "gpt-5", "", "", "", "", 2, func(message []byte) error {
		frame = append([]byte(nil), message...)
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, 11, result.Usage.InputTokens)
	require.Equal(t, "custom", gjson.GetBytes(upstream.lastBody, "tools.0.type").String())
	require.Equal(t, "custom_tool_call", gjson.GetBytes(upstream.lastBody, "input.0.type").String())
	require.Equal(t, "none", gjson.GetBytes(upstream.lastBody, "reasoning.effort").String())
	require.JSONEq(t, reply, string(frame))
}

func TestManagedChannelEmbeddedErrors(t *testing.T) {
	p := channelForwarding{"responseBody": true}
	a := &Account{Name: "AT-CHANNEL-api", Type: AccountTypeAPIKey, Platform: PlatformOpenAI}
	good := []byte(`{"object":"response","error":null,"extension":123}`)
	require.Equal(t, good, p.failureJSON(a, good, "public"))
	for _, body := range []string{
		`{"error":{"message":"private details","debug":"private"}}`,
		`{"object":"response","status":"failed","error":{"message":"private details"},"usage":{"output_tokens":2}}`,
	} {
		safe := p.failureJSON(a, []byte(body), "public")
		require.NotContains(t, string(safe), "private")
		require.Equal(t, "Upstream request failed", gjson.GetBytes(safe, "error.message").String())
		if strings.Contains(body, "usage") {
			require.EqualValues(t, 2, gjson.GetBytes(safe, "usage.output_tokens").Int())
		}
	}
}
