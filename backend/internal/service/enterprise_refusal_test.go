package service

import (
	"context"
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

func TestEnterpriseRefusalOnce(t *testing.T) {
	const stop = `"stop_reason":"refusal","stop_details":{"type":"refusal","category":"cyber","explanation":"PRIVATE token XYZ user@example.org"}`
	for _, tc := range []struct {
		name, raw     string
		stream, relay bool
	}{
		{"oauth", `{ "type":"message", ` + stop + `,"content":[],"usage":{"output_tokens":0},"future":"keep" }`, false, false},
		{"api", `{"type":"message",` + stop + `,"usage":{"output_tokens":3},"content":[{"type":"text","text":"PRIVATE"}]}`, false, true},
		{"future usage", `{"type":"message",` + stop + `,"content":[],"usage":{"input_tokens":"future"}}`, false, false},
		{"sse", "event: message_delta\ndata: { \"type\":\"message_delta\",\"delta\":{" + stop + "},\"usage\":{\"output_tokens\":2}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n", true, false},
		{"relay end at delta", "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{" + stop + "},\"usage\":{\"output_tokens\":0}}\n\n", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			contentType := "application/json"
			reqBody := `{"model":"claude-opus-5-5","max_tokens":32000,"messages":[{"role":"user","content":"PRIVATE"}]}`
			if tc.stream {
				contentType = "text/event-stream"
				reqBody = `{"stream":true,` + reqBody[1:]
			}
			u := &protocolFixtureUpstream{respond: func(_ *http.Request, _ []byte) (*http.Response, error) {
				return protocolFixtureResponse(200, contentType, tc.raw), nil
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
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(reqBody)).WithContext(logger.IntoContext(ctx, zap.New(core)))
			c.Request.Header.Set("Anthropic-Version", "2023-06-01")
			BeginAnyTokenRequestTrace(c)
			finish := ObserveEnterpriseMessages(c, 11, []byte(reqBody))
			parsed, err := ParseGatewayRequest(NewRequestBodyRef([]byte(reqBody)), PlatformAnthropic)
			require.NoError(t, err)
			_, err = svc.Forward(c.Request.Context(), c, account, parsed)
			require.NoError(t, err)
			finish()
			require.Len(t, u.bodies, 1)
			require.Equal(t, 200, rec.Code)
			require.Equal(t, tc.raw, rec.Body.String())
			if !tc.stream {
				require.Equal(t, "false", rec.Header().Get("X-Should-Retry"))
			}
			events := logs.FilterMessage("gateway.messages_refusal").All()
			require.Len(t, events, 1)
			fields := events[0].ContextMap()
			require.Equal(t, "cyber", fields["refusal_category"])
			require.Equal(t, "Potential cyber harm", fields["refusal_reason"])
			require.Equal(t, "redacted", fields["explanation_state"])
			require.Equal(t, tc.stream, fields["stream"])
			raw, err := json.Marshal(fields)
			require.NoError(t, err)
			require.NotContains(t, string(raw), "PRIVATE")
			require.NotContains(t, string(raw), "example.org")
		})
	}
}
func TestEnterpriseRefusalPrivacy(t *testing.T) {
	cat, summary, state := refusalSummary(gjson.Parse(`{"category":"PRIVATE","explanation":"PRIVATE"}`))
	require.Equal(t, "other", cat)
	require.Equal(t, "Category unavailable", summary)
	require.Equal(t, "redacted", state)
	cat, _, state = refusalSummary(gjson.Parse(`{"category":null,"explanation":null}`))
	require.Equal(t, "null", cat)
	require.Equal(t, "null", state)
}
