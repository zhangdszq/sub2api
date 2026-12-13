package service

import (
	"bytes"
	"net/http"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/pkg/apicompat"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

// Exercise the real forwarding path against an in-memory upstream. Both the
// signature and budget rectifiers are enabled in the fixture.
func TestMessageAliasesNativeWire(t *testing.T) {
	for _, tc := range []struct {
		name, model, response string
		status                int
	}{
		{"forced success", "claude-opus-5-5", `{"id":"msg_fixture","type":"message","role":"assistant","content":[{"type":"text","text":"ok"}],"model":"claude-opus-5-5","stop_reason":"end_turn","usage":{"input_tokens":9,"output_tokens":1}}`, 200},
		{"success", "claude-opus-5-5", `{"id":"msg_fixture","type":"message","role":"assistant","content":[{"type":"text","text":"ok"}],"model":"claude-opus-5-5","stop_reason":"end_turn","usage":{"input_tokens":9,"output_tokens":1}}`, 200},
		{"budget", "claude-sonnet-5-5", `{"type":"error","error":{"type":"invalid_request_error","message":"thinking budget_tokens must be >= 1024"}}`, 400},
		{"signature", "claude-opus-5-5", `{"type":"error","error":{"type":"invalid_request_error","message":"Invalid signature in thinking block"}}`, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream := &protocolFixtureUpstream{respond: func(_ *http.Request, _ []byte) (*http.Response, error) {
				return protocolFixtureResponse(tc.status, "application/json", tc.response), nil
			}}
			svc, account := newProtocolFixtureService(t, upstream)
			raw := []byte(`{"model":"` + tc.model + `","max_completion_tokens":64,"system":[{"type":"text","text":"original","cache_control":{"type":"ephemeral"}}],"thinking":{"type":"adaptive"},"messages":[{"role":"user","content":"fixture"}],"tools":[{"name":"lookup","input_schema":{"type":"object","properties":{}}}],"tool_choice":"auto","stop":"END"}`)
			if tc.name != "success" {
				raw = bytes.Replace(raw, []byte(`"tool_choice":"auto"`), []byte(`"tool_choice":{"type":"tool","name":"lookup"}`), 1)
				require.ErrorContains(t, validateClaude55Request(raw, tc.model), "forced tool_choice")
			}
			clean, _, err := apicompat.RectifyAnthropicMessageAliases(raw, false)
			require.NoError(t, err)
			require.NoError(t, validateClaude55Request(clean, tc.model))
			canonical := `{"model":"` + tc.model + `","max_tokens":64,"system":[{"type":"text","text":"original","cache_control":{"type":"ephemeral"}}],"thinking":{"type":"adaptive"},"messages":[{"role":"user","content":"fixture"}],"tools":[{"name":"lookup","input_schema":{"type":"object","properties":{}}}],"tool_choice":{"type":"auto"},"stop_sequences":["END"]}`
			require.JSONEq(t, canonical, string(clean))
			// Compare to an ordinary request through the same MICRO account.
			// Its per-request billing attribution varies, its identity and the
			// customer's prompt must be unchanged.
			_, _ = protocolFixtureCall(t, svc, account, canonical, "")
			require.Len(t, upstream.bodies, 1)
			baseline := upstream.bodies[0]
			upstream.bodies = nil
			rec, err := protocolFixtureCall(t, svc, account, string(clean), "")
			if tc.status == 200 {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
			require.Equal(t, tc.status, rec.Code)
			require.Len(t, upstream.bodies, 1)
			sent := upstream.bodies[0]
			for _, field := range []string{"messages", "tools", "thinking", "output_config", "max_tokens", "stop_sequences", "tool_choice"} {
				require.Equal(t, gjson.GetBytes(baseline, field).Raw, gjson.GetBytes(sent, field).Raw, field)
				require.Equal(t, gjson.GetBytes(clean, field).Raw, gjson.GetBytes(sent, field).Raw, field)
			}
			prefix := gjson.GetBytes(sent, "system").Array()
			control := gjson.GetBytes(baseline, "system").Array()
			require.Len(t, control, 3)
			require.Len(t, prefix, len(control))
			require.Contains(t, prefix[0].Get("text").Str, "x-anthropic-billing-header:")
			require.Equal(t, control[1].Raw, prefix[1].Raw)
			require.Equal(t, control[2].Raw, prefix[2].Raw)
			require.Equal(t, gjson.GetBytes(raw, "system.0").Raw, prefix[2].Raw)
			require.Equal(t, "64", gjson.GetBytes(sent, "max_tokens").Raw)
			require.False(t, gjson.GetBytes(sent, "thinking.budget_tokens").Exists())
		})
	}
}

func TestMessageAliasesLargeNativeWire(t *testing.T) {
	for _, tc := range []struct {
		name, choice, want string
		size               int
	}{
		{"forced", `{"type":"any","disable_parallel_tool_use":false}`, `{"type":"auto","disable_parallel_tool_use":false}`, 600511},
		{"auto", `"auto"`, `{"type":"auto"}`, 2382829},
		{"none", `"none"`, `{"type":"none"}`, 2382829},
	} {
		t.Run(tc.name, func(t *testing.T) {
			template := `{"model":"claude-opus-5-5","max_tokens":32000,"system":[{"type":"text","text":"original"}],"thinking":{"type":"adaptive"},"messages":[{"role":"user","content":"fixture"}],"tools":[{"name":"lookup","input_schema":{"type":"object"}}],"tool_choice":` + tc.choice + `}`
			raw := bytes.Replace([]byte(template), []byte("fixture"), bytes.Repeat([]byte("x"), tc.size-len(template)+7), 1)
			if tc.name == "forced" {
				require.ErrorContains(t, validateClaude55Request(raw, "claude-opus-5-5"), "forced tool_choice")
			}
			clean, fields, err := apicompat.RectifyAnthropicToolChoice(raw)
			require.NoError(t, err)
			require.Equal(t, []string{"tool_choice"}, fields)
			upstream := &protocolFixtureUpstream{respond: func(_ *http.Request, _ []byte) (*http.Response, error) {
				return protocolFixtureResponse(200, "application/json", `{"id":"msg_fixture","type":"message","role":"assistant","content":[{"type":"text","text":"ok"}],"model":"claude-opus-5-5","stop_reason":"end_turn","usage":{"input_tokens":9,"output_tokens":1}}`), nil
			}}
			svc, account := newProtocolFixtureService(t, upstream)
			rec, err := protocolFixtureCall(t, svc, account, string(clean), "")
			require.NoError(t, err)
			require.Equal(t, 200, rec.Code)
			require.Len(t, upstream.bodies, 1)
			sent := upstream.bodies[0]
			require.JSONEq(t, tc.want, gjson.GetBytes(sent, "tool_choice").Raw)
			for _, field := range []string{"messages", "max_tokens", "thinking", "tools"} {
				require.Equal(t, gjson.GetBytes(raw, field).Raw, gjson.GetBytes(sent, field).Raw, field)
			}
			require.Equal(t, "original", gjson.GetBytes(sent, "system.2.text").Str)
		})
	}
}
