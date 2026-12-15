package service

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

func TestEnterpriseShapeForward(t *testing.T) {
	const response = `{"type":"message","model":"claude-opus-5-5","content":[{"type":"thinking","thinking":"PRIVATE","signature":"PRIVATE"},{"type":"tool_use","id":"PRIVATE","name":"PRIVATE","input":{"q":"PRIVATE"}}],"stop_reason":"tool_use","usage":{"input_tokens":4,"output_tokens":705}}`
	const stream = `event: message_start
data: {"type":"message_start","message":{"type":"message","content":[],"usage":{"input_tokens":4}}}

event: content_block_start
data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","name":"PRIVATE","input":{}}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"PRIVATE"}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"PRIVATE"}}

event: content_block_stop
data: {"type":"content_block_stop","index":0}

event: content_block_start
data: {"type":"content_block_start","index":1,"content_block":{"type":"text","text":"中"}}

event: content_block_delta
data: {"type":"content_block_delta","index":1,
data: "delta":{"type":"text_delta","text":"\u6587😊"}}

event: content_block_stop
data: {"type":"content_block_stop","index":1}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":705}}

event: message_stop
data: {"type":"message_stop"}

`
	for _, tc := range []struct {
		name                string
		stream, relay, skip bool
	}{
		{"json", false, false, false}, {"jsonRelay", false, true, false}, {"stream", true, false, false}, {"streamRelay", true, true, false}, {"other", false, false, true}, {"otherStream", true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, typ := response, "application/json"
			body := `{"model":"claude-opus-5-5","max_tokens":1000,"messages":[{"role":"user","content":"PRIVATE"}]}`
			if tc.stream {
				raw, typ = stream, "text/event-stream"
				body = `{"stream":true,` + body[1:]
			}
			u := &protocolFixtureUpstream{respond: func(_ *http.Request, _ []byte) (*http.Response, error) {
				return protocolFixtureResponse(200, typ, raw), nil
			}}
			svc, account := newProtocolFixtureService(t, u)
			if tc.relay {
				t.Setenv(anyTokenBridgeTokenEnv, "test-only")
				account.Type = AccountTypeAPIKey
				account.Credentials = map[string]any{"api_key": "PRIVATE", "base_url": "https://relay.example.test"}
				account.Extra = map[string]any{"anthropic_passthrough": true, "anytoken_relay_node_code": "test"}
			}
			core, logs := observer.New(zap.InfoLevel)
			ctx := context.WithValue(context.Background(), trustedClaudeInjectionModeContextKey{}, ClaudeInjectionModeMicro)
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(body)).WithContext(logger.IntoContext(ctx, zap.New(core)))
			c.Request.Header.Set("Anthropic-Version", "2023-06-01")
			trace, _ := BeginAnyTokenRequestTrace(c)
			finish := func() {}
			if !tc.skip {
				finish = ObserveEnterpriseMessages(c, 11, []byte(body))
			}
			parsed, err := ParseGatewayRequest(NewRequestBodyRef([]byte(body)), PlatformAnthropic)
			require.NoError(t, err)
			res, err := svc.Forward(c.Request.Context(), c, account, parsed)
			require.NoError(t, err)
			finish()
			require.Equal(t, 705, res.Usage.OutputTokens)
			require.Equal(t, 200, rec.Code)
			require.Equal(t, raw, rec.Body.String())
			require.Len(t, u.bodies, 1)
			require.Empty(t, logs.FilterMessage("gateway.messages_zero_output").All())
			events := logs.FilterMessage("gateway.messages_response_shape").All()
			if tc.skip {
				require.Empty(t, events)
				return
			}
			require.Len(t, events, 1)
			fields := events[0].ContextMap()
			require.Equal(t, trace, fields["trace_id"])
			require.Equal(t, tc.stream, fields["stream"])
			require.Equal(t, tc.relay, fields["relay"])
			require.Equal(t, "tool_use", fields["stop_reason"])
			require.EqualValues(t, 1, fields["tool_calls"])
			require.EqualValues(t, 705, fields["output_tokens"])
			require.EqualValues(t, 2, fields["block_count"])
			require.Equal(t, false, fields["shape_invalid"])
			require.Equal(t, tc.stream, fields["has_visible_text"])
			data, err := json.Marshal(fields)
			require.NoError(t, err)
			require.NotContains(t, string(data), "PRIVATE")
			require.NotContains(t, string(data), "中")
			if tc.stream {
				require.EqualValues(t, 3, fields["text_chars"])
				require.EqualValues(t, 10, fields["text_bytes"])
				require.JSONEq(t, `["tool_use","text"]`, gjson.GetBytes(data, "block_types").Raw)
			} else {
				require.EqualValues(t, 0, fields["text_chars"])
				require.EqualValues(t, 1, fields["thinking_blocks"])
				require.JSONEq(t, `["thinking","tool_use"]`, gjson.GetBytes(data, "block_types").Raw)
			}
		})
	}
}

func TestEnterpriseShapeBoundedAndPrivate(t *testing.T) {
	s := &messageResponseShape{}
	s.message(gjson.Parse(`{"type":"message","content":[` + strings.Repeat(`{"type":"PRIVATE","text":"PRIVATE"},`, 40) + `{"type":"server_tool_use","name":"PRIVATE"},{"type":"mcp_tool_use"},{"type":"redacted_thinking","data":"PRIVATE"},{"type":"text","text":" \n"}],"stop_reason":"PRIVATE"}`))
	require.Len(t, s.kinds, 32)
	require.Equal(t, 44, s.blocks)
	require.Equal(t, 2, s.toolCalls)
	require.Equal(t, 1, s.serverTools)
	require.Equal(t, 1, s.thinkingBlocks)
	require.Equal(t, 2, s.textChars)
	require.False(t, s.hasNonSpace)
	require.Equal(t, "other", s.stopReason)
	for _, kind := range s.kinds {
		require.Equal(t, "other", kind)
	}
	s.event(`{"type":"message_delta","delta":{"stop_reason":"max_tokens"}}`)
	require.Equal(t, "max_tokens", s.stopReason)
	s.event(`{"type":"message_delta","delta":{"stop_details":{"type":"refusal"}}}`)
	require.Equal(t, "refusal", s.stopReason)
	s.event(`{"type":`)
	require.True(t, s.invalid)
}

func TestEnterpriseShapeOnlyFinalAttempt(t *testing.T) {
	for _, tc := range []string{"completed", "interrupted", "disconnected", "downstream error", "upstream error"} {
		t.Run(tc, func(t *testing.T) {
			core, logs := observer.New(zap.InfoLevel)
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Request = httptest.NewRequest("POST", "/v1/messages", nil).WithContext(logger.IntoContext(context.Background(), zap.New(core)))
			finish := ObserveEnterpriseMessages(c, 11, nil)
			first := beginMessageShape(c, &Account{ID: 10}, &http.Response{StatusCode: 200}, true)
			first.event(`{"type":"content_block_start","content_block":{"type":"tool_use"}}`)
			status := 200
			if tc == "upstream error" {
				status = 500
			}
			second := beginMessageShape(c, &Account{ID: 20}, &http.Response{StatusCode: status}, true)
			second.event(`{"type":"message_delta","delta":{"stop_reason":"end_turn"}}`)
			if tc != "interrupted" {
				finishMessagesDiagnostics(c, nil, &ClaudeUsage{OutputTokens: 3}, tc == "disconnected")
			}
			if tc == "downstream error" {
				c.Writer.WriteHeader(502)
			}
			finish()
			events := logs.FilterMessage("gateway.messages_response_shape").All()
			if tc != "completed" {
				require.Empty(t, events)
				return
			}
			require.Len(t, events, 1)
			fields := events[0].ContextMap()
			require.EqualValues(t, 20, fields["account_id"])
			require.EqualValues(t, 0, fields["tool_calls"])
			require.Equal(t, "end_turn", fields["stop_reason"])
		})
	}
}
func BenchmarkEnterpriseShapeDelta(b *testing.B) {
	s := &messageResponseShape{}
	const raw = `{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"a中😊"}}`
	b.ReportAllocs()
	for b.Loop() {
		s.event(raw)
	}
}

func TestEnterpriseShapeNullAndTerminator(t *testing.T) {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	ObserveEnterpriseMessages(c, 7, nil)
	for _, tc := range []struct{ raw, reason string }{
		{`{"content":[]}`, "missing"},
		{`{"content":[],"stop_reason":null}`, "null"},
		{`{"content":[],"stop_reason":"end_turn"}`, "end_turn"},
	} {
		observeMessagesResponse(c, &Account{}, &http.Response{StatusCode: 200}, []byte(tc.raw), 0)
		d := messagesDiagnosticFor(c)
		require.Equal(t, tc.reason, d.shape.stopReason)
		require.Equal(t, tc.reason, d.response["stop_reason"])
	}
	s := beginMessageShape(c, &Account{}, &http.Response{StatusCode: 200}, true)
	s.event(`{"type":"message_start","message":{"content":[],"stop_reason":null}}`)
	require.Equal(t, "null", s.stopReason)
	s.event(`{"type":"message_delta","delta":{"stop_reason":"tool_use"}}`)
	s.event(`{"type":"message_delta","delta":{"stop_reason":null}}`)
	s.event("  [DONE] \t")
	s.event("\n")
	require.False(t, s.invalid)
	require.Equal(t, "tool_use", s.stopReason)
}

func TestEnterpriseShapeStreamBoundaries(t *testing.T) {
	const body = `event: message_start
data: {"type":"message_start","message":{"content":[],"stop_reason":null}}

event: content_block_start
data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,
data: "delta":{"type":"text_delta","text":"好"}}

event: content_block_stop
data: {"type":"content_block_stop","index":0}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":1}}

event: message_stop
data: {"type":"message_stop"}

`
	const stop = `event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"refusal"},"usage":{"output_tokens":3}}
`
	for _, tc := range []struct {
		name, raw, reason          string
		passthrough, native, reset bool
		chars                      int
	}{
		{"full_passthrough", body + "data: [DONE] \n\ndata:\ndata:\n\n", "end_turn", true, false, false, 1},
		{"full_normal", body, "end_turn", false, false, false, 1},
		{"native_whitespace", body + "data: [DONE] \n\ndata:\ndata:\n\n", "end_turn", true, true, false, 1},
		{"native_unterminated", stop, "refusal", true, true, false, 0},
		{"native_terminal_reset", stop, "refusal", true, true, true, 0},
		{"full_terminal_reset", stop, "refusal", true, false, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, account := newProtocolFixtureService(t, &protocolFixtureUpstream{})
			ctx := context.WithValue(context.Background(), trustedClaudeInjectionModeContextKey{}, ClaudeInjectionModeFull)
			if tc.native {
				ctx = withAnthropicProtocolPreservation(ctx)
			}
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil).WithContext(ctx)
			ObserveEnterpriseMessages(c, 9, nil)
			resp := protocolFixtureResponse(200, "text/event-stream", tc.raw)
			if tc.reset {
				resp.Body = io.NopCloser(io.MultiReader(strings.NewReader(tc.raw), shapeResetReader{}))
			}
			var err error
			if tc.passthrough {
				_, err = svc.handleStreamingResponseAnthropicAPIKeyPassthrough(ctx, resp, c, account, time.Now(), "claude-opus-5-5")
				require.Equal(t, tc.raw, rec.Body.String())
			} else {
				_, err = svc.handleStreamingResponse(ctx, resp, c, account, time.Now(), "claude-opus-5-5", "claude-opus-5-5", false)
			}
			require.NoError(t, err)
			s := messagesDiagnosticFor(c).shape
			require.NotNil(t, s)
			require.Equal(t, tc.reason, s.stopReason)
			require.Equal(t, tc.chars, s.textChars)
			require.False(t, s.invalid)
		})
	}
}

type shapeResetReader struct{}

func (shapeResetReader) Read([]byte) (int, error) { return 0, errors.New("synthetic connection reset") }
