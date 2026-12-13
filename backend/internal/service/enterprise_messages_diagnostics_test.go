package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

func TestEnterpriseZeroOutputForward(t *testing.T) {
	const original = `{"model":"claude-opus-5-5","max_tokens":32000,"shared_space_id":"PRIVATE","messages":[{"role":"user","content":"PRIVATE"}],"system":"PRIVATE","stop_sequences":["PRIVATE"],"tool_choice":{"type":"auto"},"tools":[{"name":"PRIVATE","input_schema":{"type":"object"}}]}`
	const zero = `{"type":"message","model":"claude-opus-5-5","stop_reason":"end_turn","content":[],"usage":{"input_tokens":4,"output_tokens":0,"cache_read_input_tokens":9355}}`
	for _, tc := range []struct {
		name, response, reason, output string
		relay, skip                    bool
	}{
		{"zero", zero, "end_turn", "0", false, false},
		{"relay", zero, "end_turn", "0", true, false},
		{"missing", `{"type":"message","content":[{"type":"tool_use","name":"PRIVATE","input":{"key":"PRIVATE"}}],"stop_reason":"tool_use","usage":{"input_tokens":4}}`, "tool_use", "missing", true, false},
		{"null", `{"type":"message","stop_reason":"refusal","stop_details":{"type":"refusal","explanation":"PRIVATE"},"content":[{"type":"text","text":"PRIVATE"}],"usage":{"output_tokens":null}}`, "refusal", "null", false, false},
		{"unknown", `{"type":"PRIVATE","stop_reason":"PRIVATE","content":[{"type":"PRIVATE","text":"PRIVATE"},{"type":"thinking","thinking":"PRIVATE"}]}`, "other", "missing", false, false},
		{"positive", strings.Replace(zero, `"output_tokens":0`, `"output_tokens":12`, 1), "", "", false, true},
		{"iterations", `{"type":"message","usage":{"output_tokens":0,"iterations":[{"type":"compaction","input_tokens":4,"output_tokens":2}]}}`, "", "", false, true},
		{"not enabled", zero, "", "", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u := &protocolFixtureUpstream{respond: func(_ *http.Request, _ []byte) (*http.Response, error) {
				r := protocolFixtureResponse(200, "application/json", tc.response)
				r.Header.Set(AnyTokenRelaySourceMetaHeader, base64.RawURLEncoding.EncodeToString([]byte(`{"account_id":17,"account_email":"PRIVATE"}`)))
				return r, nil
			}}
			svc, account := newProtocolFixtureService(t, u)
			account.Extra = map[string]any{"anytoken_account_id": 13}
			if tc.relay {
				t.Setenv(anyTokenBridgeTokenEnv, "test-relay-shared-secret")
				account.Type = AccountTypeAPIKey
				account.Credentials = map[string]any{"api_key": "PRIVATE", "base_url": "https://relay.example.test"}
				account.Extra = map[string]any{"anthropic_passthrough": true, "anytoken_relay_node_code": "test"}
			}
			core, logs := observer.New(zap.InfoLevel)
			ctx := context.WithValue(context.Background(), trustedClaudeInjectionModeContextKey{}, ClaudeInjectionModeMicro)
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			clean := StripEnterpriseMessagesMetadata([]byte(original))
			require.NotEmpty(t, clean)
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(string(clean))).WithContext(logger.IntoContext(ctx, zap.New(core)))
			c.Request.Header.Set("Anthropic-Version", "2023-06-01")
			trace, _ := BeginAnyTokenRequestTrace(c)
			finish := func() {}
			if tc.name != "not enabled" {
				finish = ObserveEnterpriseMessages(c, 11, []byte(original))
			}
			parsed, err := ParseGatewayRequest(NewRequestBodyRef(clean), PlatformAnthropic)
			require.NoError(t, err)
			result, err := svc.Forward(c.Request.Context(), c, account, parsed)
			require.NoError(t, err)
			finish()
			require.Len(t, u.bodies, 1)
			require.Equal(t, 200, rec.Code)
			require.JSONEq(t, tc.response, rec.Body.String())
			events := logs.FilterMessage("gateway.messages_zero_output").All()
			if tc.skip {
				require.Empty(t, events)
				return
			}
			require.Zero(t, result.Usage.OutputTokens)
			require.Len(t, events, 1)
			raw, err := json.Marshal(events[0].ContextMap())
			require.NoError(t, err)
			require.NotContains(t, string(raw), "PRIVATE")
			doc := gjson.ParseBytes(raw)
			require.Equal(t, trace, doc.Get("trace_id").String())
			require.Equal(t, tc.reason, doc.Get("upstream.stop_reason").String())
			require.Equal(t, tc.output, doc.Get("upstream.output_tokens").String())
			require.Equal(t, "string", doc.Get("client.shared_space_id").String())
			require.False(t, doc.Get("forwarded.shared_space_id").Exists())
			require.EqualValues(t, 32000, doc.Get("forwarded.max_tokens").Int())
			require.EqualValues(t, len(u.bodies[0]), doc.Get("forwarded.bytes").Int())
			if tc.relay {
				require.EqualValues(t, 17, doc.Get("pool_account_id").Int())
			} else {
				require.EqualValues(t, 13, doc.Get("pool_account_id").Int())
			}
			if tc.name == "null" {
				require.EqualValues(t, 7, doc.Get("upstream.text_bytes").Int())
			}
			if tc.name == "missing" {
				require.Equal(t, "tool_use", doc.Get("upstream.block_types.0").String())
			}
		})
	}
}

func TestEnterpriseZeroOutputBounds(t *testing.T) {
	req := messagesRequestShape([]byte(`{"model":"PRIVATE","messages":[{"role":"PRIVATE","content":"PRIVATE"}],"PRIVATE":"PRIVATE","tool_choice":"PRIVATE","max_tokens":"PRIVATE","thinking":{"type":"PRIVATE","budget_tokens":"PRIVATE"},"output_config":{"effort":"PRIVATE"}}`))
	out, err := json.Marshal(req)
	require.NoError(t, err)
	require.NotContains(t, string(out), "PRIVATE")
	require.Equal(t, true, messagesRequestShape(make([]byte, (8<<20)+1))["size_limit"])
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	ObserveEnterpriseMessages(c, 1, nil)
	body := []byte(`{"content":[` + strings.Repeat(`{"type":"text","text":"PRIVATE"},`, 32) + `{"type":"PRIVATE"}]}`)
	observeMessagesResponse(c, &Account{}, &http.Response{StatusCode: 400}, body, 0)
	require.Nil(t, messagesDiagnosticFor(c).response)
	observeMessagesResponse(c, &Account{}, &http.Response{StatusCode: 200}, body, 0)
	f := messagesDiagnosticFor(c).response
	require.Len(t, f["block_types"], 32)
	require.Equal(t, true, f["blocks_truncated"])
	require.Equal(t, "missing", f["usage_kind"])
}
