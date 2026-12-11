package service

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/pkg/tlsfingerprint"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

// All replies in this file are synthetic protocol fixtures, not provider
// inference, signature verification, or compaction implementation evidence.
type protocolFixtureUpstream struct {
	mu      sync.Mutex
	bodies  [][]byte
	respond func(*http.Request, []byte) (*http.Response, error)
}

func (u *protocolFixtureUpstream) Do(req *http.Request, _ string, _ int64, _ int) (*http.Response, error) {
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	_ = req.Body.Close()
	u.mu.Lock()
	u.bodies = append(u.bodies, bytes.Clone(body))
	u.mu.Unlock()
	return u.respond(req, body)
}

func (u *protocolFixtureUpstream) DoWithTLS(req *http.Request, proxy string, id int64, concurrency int, _ *tlsfingerprint.Profile) (*http.Response, error) {
	return u.Do(req, proxy, id, concurrency)
}

func protocolFixtureResponse(status int, contentType, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{
		"Content-Type": {contentType}, "Request-Id": {"req_synthetic_protocol_fixture"},
	}, Body: io.NopCloser(strings.NewReader(body))}
}

func newProtocolFixtureService(t *testing.T, upstream HTTPUpstream) (*GatewayService, *Account) {
	t.Helper()
	resetGatewayForwardingSettingsCacheForTest(t)
	t.Cleanup(func() { resetGatewayForwardingSettingsCacheForTest(t) })
	cfg := &config.Config{Gateway: config.GatewayConfig{MaxLineSize: defaultMaxLineSize}}
	settings := NewSettingService(&gatewayTTLSettingRepo{data: map[string]string{
		SettingKeyEnableClaudeOAuthSystemPromptInjection: "true",
		SettingKeyEnableClientDatelineNormalization:      "false",
		SettingKeyRewriteMessageCacheControl:             "false",
		SettingKeyRectifierSettings:                      `{"enabled":true,"thinking_signature_enabled":true,"thinking_budget_enabled":true}`,
	}}, cfg)
	service := &GatewayService{cfg: cfg, settingService: settings, httpUpstream: upstream,
		responseHeaderFilter: compileResponseHeaderFilter(cfg), rateLimitService: &RateLimitService{},
		deferredService: &DeferredService{}}
	account := &Account{ID: 721, Platform: PlatformAnthropic, Type: AccountTypeSetupToken,
		Status: StatusActive, Schedulable: true, Credentials: map[string]any{"access_token": "synthetic-fixture-token"}}
	return service, account
}

func protocolFixtureCall(t *testing.T, svc *GatewayService, account *Account, body, beta string) (*httptest.ResponseRecorder, error) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	ctx := context.WithValue(context.Background(), trustedClaudeInjectionModeContextKey{}, ClaudeInjectionModeMicro)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(body)).WithContext(ctx)
	c.Request.Header.Set("User-Agent", "protocol-fixture-test")
	c.Request.Header.Set("Anthropic-Version", "2023-06-01")
	if beta != "" {
		c.Request.Header.Set("Anthropic-Beta", beta)
	}
	parsed, err := ParseGatewayRequest(NewRequestBodyRef([]byte(body)), PlatformAnthropic)
	require.NoError(t, err)
	_, err = svc.Forward(ctx, c, account, parsed)
	return rec, err
}

func TestProtocolPreservationCompactionRoundTrip(t *testing.T) {
	const response = `{"id":"msg_compact_fixture","type":"message","role":"assistant","model":"claude-opus-5-5","content":[{"type":"compaction","content":"Synthetic summary; reference is AZURE-42"},{"type":"text","text":"Ready"}],"stop_reason":"end_turn","usage":{"input_tokens":31,"output_tokens":9},"future_field":{"retained":true}}`
	upstream := &protocolFixtureUpstream{respond: func(req *http.Request, body []byte) (*http.Response, error) {
		if !strings.Contains(getHeaderRaw(req.Header, "anthropic-beta"), "compact-2026-01-12") {
			return nil, fmt.Errorf("compact beta disappeared")
		}
		if gjson.GetBytes(body, "context_management.edits.0.type").String() != "compact_20260112" {
			return nil, fmt.Errorf("compaction edit disappeared")
		}
		return protocolFixtureResponse(200, "application/json", response), nil
	}}
	svc, account := newProtocolFixtureService(t, upstream)
	first := `{"model":"claude-opus-5-5","max_tokens":4096,"context_management":{"edits":[{"type":"compact_20260112","trigger":{"type":"input_tokens","value":50000}}]},"messages":[{"role":"user","content":"Synthetic context. Remember AZURE-42."}]}`
	rec, err := protocolFixtureCall(t, svc, account, first, "compact-2026-01-12")
	require.NoError(t, err)
	require.Equal(t, 200, rec.Code)
	require.JSONEq(t, response, rec.Body.String())

	var continuation map[string]any
	require.NoError(t, json.Unmarshal([]byte(first), &continuation))
	var answer map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &answer))
	continuation["messages"] = append(continuation["messages"].([]any),
		map[string]any{"role": "assistant", "content": answer["content"]},
		map[string]any{"role": "user", "content": "Return the remembered reference."})
	second, err := json.Marshal(continuation)
	require.NoError(t, err)
	_, err = protocolFixtureCall(t, svc, account, string(second), "compact-2026-01-12")
	require.NoError(t, err)
	require.Len(t, upstream.bodies, 2)
	require.JSONEq(t, gjson.GetBytes(second, "messages").Raw, gjson.GetBytes(upstream.bodies[1], "messages").Raw)
}

func TestProtocolPreservationSignatureModes(t *testing.T) {
	for _, mode := range []string{"error", "drop_block"} {
		t.Run(mode, func(t *testing.T) {
			const rejected = `{"type":"error","error":{"type":"invalid_request_error","message":"thinking signature prefix mismatch","details":{"index":0}},"request_id":"req_signature_fixture","future_error":"kept"}`
			const dropped = `{"id":"msg_drop_fixture","type":"message","role":"assistant","model":"claude-fable-5-2","content":[{"type":"text","text":"OK"}],"input_transformations":[{"type":"thinking_dropped","message_index":1,"content_block_index":0}],"stop_reason":"end_turn","usage":{"input_tokens":15,"output_tokens":1}}`
			upstream := &protocolFixtureUpstream{respond: func(_ *http.Request, _ []byte) (*http.Response, error) {
				if mode == "error" {
					return protocolFixtureResponse(400, "application/json", rejected), nil
				}
				return protocolFixtureResponse(200, "application/json", dropped), nil
			}}
			svc, account := newProtocolFixtureService(t, upstream)
			body := fmt.Sprintf(`{"model":"claude-fable-5-2","max_tokens":512,"thinking":{"type":"adaptive","block_binding":{"prefix_mismatch_behavior":%q}},"messages":[{"role":"user","content":"Original context"},{"role":"assistant","content":[{"type":"thinking","thinking":"","signature":"synthetic-tampered-signature"},{"type":"text","text":"OK"}]},{"role":"user","content":"Continue"}]}`, mode)
			rec, err := protocolFixtureCall(t, svc, account, body, "thinking-binding-controls-2026-08-01")
			if mode == "error" {
				require.Error(t, err)
				require.Equal(t, 400, rec.Code)
				require.JSONEq(t, rejected, rec.Body.String())
			} else {
				require.NoError(t, err)
				require.JSONEq(t, dropped, rec.Body.String())
			}
			require.Len(t, upstream.bodies, 1, "a signature error must not trigger a transformed retry")
			require.JSONEq(t, gjson.Get(body, "messages").Raw, gjson.GetBytes(upstream.bodies[0], "messages").Raw)
			require.JSONEq(t, gjson.Get(body, "thinking").Raw, gjson.GetBytes(upstream.bodies[0], "thinking").Raw)
		})
	}
}

func TestProtocolPreservationBudgetErrorNeverRaisesExplicitZero(t *testing.T) {
	const rejected = `{"type":"error","error":{"type":"invalid_request_error","message":"thinking budget_tokens must be >= 1024"},"request_id":"req_budget_fixture"}`
	upstream := &protocolFixtureUpstream{respond: func(_ *http.Request, _ []byte) (*http.Response, error) {
		return protocolFixtureResponse(400, "application/json", rejected), nil
	}}
	svc, account := newProtocolFixtureService(t, upstream)
	const body = `{"model":"claude-sonnet-4-6","max_tokens":0,"thinking":{"type":"enabled","budget_tokens":1},"messages":[{"role":"user","content":"hello"}]}`
	rec, err := protocolFixtureCall(t, svc, account, body, "")
	require.Error(t, err)
	require.Equal(t, 400, rec.Code)
	require.JSONEq(t, rejected, rec.Body.String())
	require.Len(t, upstream.bodies, 1, "an invalid explicit budget must not trigger a transformed retry")
	require.Equal(t, "0", gjson.GetBytes(upstream.bodies[0], "max_tokens").Raw)
	require.Equal(t, "1", gjson.GetBytes(upstream.bodies[0], "thinking.budget_tokens").Raw)
}

func TestProtocolPreservationMediaSchemaToolsAndRefusalFields(t *testing.T) {
	// Deliberately synthetic media: these bytes test transport, not recognition.
	const body = `{"model":"claude-opus-5-5","max_tokens":512,"metadata":{"user_id":"fixture-user"},"system":[{"type":"text","text":"First instruction","cache_control":{"type":"ephemeral","ttl":"5m"}},{"type":"text","text":"Second instruction"}],"output_config":{"format":{"type":"json_schema","schema":{"type":"object","properties":{"answer":{"type":"integer"}},"required":["answer"],"additionalProperties":false}}},"tools":[{"name":"alpha","description":"Return an integer","input_schema":{"type":"object","properties":{},"additionalProperties":false}}],"messages":[{"role":"user","content":[{"type":"image","source":{"type":"base64","media_type":"image/png","data":"c3ludGhldGljLWltYWdl"}},{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"c3ludGhldGljLXBkZg=="}},{"type":"text","text":"Return the answer"}]},{"role":"assistant","content":[{"type":"tool_use","id":"tool_fixture","name":"alpha","input":{}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"tool_fixture","content":"17"}]}]}`
	const response = `{"id":"msg_refusal_fixture","type":"message","role":"assistant","model":"claude-opus-5-5","content":[{"type":"text","text":"Synthetic refusal"}],"stop_reason":"refusal","stop_details":{"type":"refusal","category":"fixture","explanation":"Synthetic test only"},"usage":{"input_tokens":123,"output_tokens":3},"future_field":[1,{"untouched":true}]}`
	upstream := &protocolFixtureUpstream{respond: func(_ *http.Request, _ []byte) (*http.Response, error) {
		return protocolFixtureResponse(200, "application/json", response), nil
	}}
	svc, account := newProtocolFixtureService(t, upstream)
	rec, err := protocolFixtureCall(t, svc, account, body, "structured-outputs-2025-11-13")
	require.NoError(t, err)
	require.Len(t, upstream.bodies, 1)
	require.JSONEq(t, "{}", gjson.GetBytes(upstream.bodies[0], "metadata").Raw)
	for _, path := range []string{"messages", "tools", "output_config", "max_tokens"} {
		require.JSONEq(t, gjson.Get(body, path).Raw, gjson.GetBytes(upstream.bodies[0], path).Raw, path)
	}
	system := gjson.GetBytes(upstream.bodies[0], "system").Array()
	require.Len(t, system, 4, "MICRO retains its two blocks [billing, identity] and both client blocks")
	require.Contains(t, system[0].Get("text").String(), "x-anthropic-billing-header:")
	require.Equal(t, claudeCodeSystemPrompt, system[1].Get("text").String())
	require.JSONEq(t, gjson.Get(body, "system.0").Raw, system[2].Raw)
	require.JSONEq(t, gjson.Get(body, "system.1").Raw, system[3].Raw)
	require.JSONEq(t, response, rec.Body.String())
}

func TestProtocolPreservationToolUpdatesRoundTrip(t *testing.T) {
	const beta = "thinking-display-updates-2026-08-18"
	content := []string{
		`[{"type":"text","text":"Checking alpha"},{"type":"tool_use","id":"tool_alpha","name":"alpha","input":{}}]`,
		`[{"type":"text","text":"Checking beta"},{"type":"tool_use","id":"tool_beta","name":"beta","input":{}}]`,
		`[{"type":"text","text":"42"}]`,
	}
	step := 0
	upstream := &protocolFixtureUpstream{respond: func(req *http.Request, body []byte) (*http.Response, error) {
		if !strings.Contains(getHeaderRaw(req.Header, "anthropic-beta"), beta) || gjson.GetBytes(body, "thinking.display").String() != "updates" {
			return nil, fmt.Errorf("tool progress request lost its display or beta")
		}
		stop := "tool_use"
		if step == 2 {
			stop = "end_turn"
		}
		response := fmt.Sprintf(`{"id":"msg_tools_%d","type":"message","role":"assistant","model":"claude-opus-5-5","content":%s,"stop_reason":%q,"usage":{"input_tokens":40,"output_tokens":7}}`, step, content[step], stop)
		step++
		return protocolFixtureResponse(200, "application/json", response), nil
	}}
	svc, account := newProtocolFixtureService(t, upstream)
	var request map[string]any
	require.NoError(t, json.Unmarshal([]byte(`{"model":"claude-opus-5-5","max_tokens":512,"thinking":{"type":"adaptive","display":"updates"},"tools":[{"name":"alpha","input_schema":{"type":"object","properties":{}}},{"name":"beta","input_schema":{"type":"object","properties":{}}}],"messages":[{"role":"user","content":"Call alpha and beta and add their results."}]}`), &request))
	for i := 0; i < 3; i++ {
		body, err := json.Marshal(request)
		require.NoError(t, err)
		rec, err := protocolFixtureCall(t, svc, account, string(body), beta)
		require.NoError(t, err)
		require.JSONEq(t, content[i], gjson.GetBytes(rec.Body.Bytes(), "content").Raw)
		require.JSONEq(t, gjson.GetBytes(body, "messages").Raw, gjson.GetBytes(upstream.bodies[i], "messages").Raw)
		require.JSONEq(t, gjson.GetBytes(body, "tools").Raw, gjson.GetBytes(upstream.bodies[i], "tools").Raw)
		if i < 2 {
			var answer []any
			require.NoError(t, json.Unmarshal([]byte(content[i]), &answer))
			name, result := "alpha", "17"
			if i == 1 {
				name, result = "beta", "25"
			}
			request["messages"] = append(request["messages"].([]any),
				map[string]any{"role": "assistant", "content": answer},
				map[string]any{"role": "user", "content": []any{map[string]any{"type": "tool_result", "tool_use_id": "tool_" + name, "content": result}}})
		}
	}
	require.Equal(t, 3, step)
}

func protocolFixtureSSE(model, text string, includeThinking bool, usage map[string]any) string {
	var out strings.Builder
	write := func(event map[string]any) {
		encoded, _ := json.Marshal(event)
		fmt.Fprintf(&out, "event: %s\ndata: %s\n\n", event["type"], encoded)
	}
	write(map[string]any{"type": "message_start", "message": map[string]any{"id": "msg_sse_fixture", "type": "message", "role": "assistant", "model": model, "content": []any{}, "usage": usage}})
	index := 0
	if includeThinking {
		write(map[string]any{"type": "content_block_start", "index": 0, "content_block": map[string]any{"type": "thinking", "thinking": ""}})
		write(map[string]any{"type": "content_block_delta", "index": 0, "delta": map[string]any{"type": "thinking_delta", "thinking": "Synthetic progress"}})
		write(map[string]any{"type": "content_block_delta", "index": 0, "delta": map[string]any{"type": "signature_delta", "signature": "synthetic-signature"}})
		write(map[string]any{"type": "content_block_stop", "index": 0})
		index++
	}
	write(map[string]any{"type": "content_block_start", "index": index, "content_block": map[string]any{"type": "text", "text": ""}})
	write(map[string]any{"type": "content_block_delta", "index": index, "delta": map[string]any{"type": "text_delta", "text": text}})
	write(map[string]any{"type": "content_block_stop", "index": index})
	write(map[string]any{"type": "message_delta", "delta": map[string]any{"stop_reason": "end_turn", "stop_sequence": nil}, "usage": map[string]any{"output_tokens": 4}})
	write(map[string]any{"type": "message_stop"})
	return out.String()
}

func TestProtocolPreservationThinkingSSE(t *testing.T) {
	sse := protocolFixtureSSE("claude-fable-5-2", "Ready", true, map[string]any{"input_tokens": 23, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0})
	upstream := &protocolFixtureUpstream{respond: func(_ *http.Request, _ []byte) (*http.Response, error) {
		return protocolFixtureResponse(200, "text/event-stream", sse), nil
	}}
	svc, account := newProtocolFixtureService(t, upstream)
	rec, err := protocolFixtureCall(t, svc, account, `{"model":"claude-fable-5-2","max_tokens":512,"stream":true,"messages":[{"role":"user","content":"Hello"}]}`, "")
	require.NoError(t, err)
	// Compare every JSON event, rather than requiring the gateway's whitespace
	// or harmless heartbeat framing to match the fixture's serialization.
	data := func(raw string) []string {
		var events []string
		for _, line := range strings.Split(raw, "\n") {
			if strings.HasPrefix(line, "data: ") {
				events = append(events, strings.TrimPrefix(line, "data: "))
			}
		}
		return events
	}
	expected, actual := data(sse), data(rec.Body.String())
	require.Len(t, actual, len(expected))
	for i := range expected {
		require.JSONEq(t, expected[i], actual[i], "event %d", i)
	}
}
