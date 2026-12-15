package handler

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

// Exercise the same parser, native route and alias gates as /v1/messages.
func TestEnterpriseConservativeAliases(t *testing.T) {
	const history = `[{"role":"assistant","content":[{"type":"thinking","thinking":"signed","signature":"opaque"}]},{"role":"user","content":"continue"}]`
	const schema = `{"type":"object", "properties":{"x":{"type":"integer","maximum":9007199254740993}}}`
	const base = `"model":"claude-opus-5-5","messages":` + history + `,"metadata":{"shared_space_id":"inner","max_tokens":999},`
	for _, tc := range []struct {
		name, fields string
		want         int
	}{
		{"native smaller", `"max_tokens":16,"max_completion_tokens":4096`, 16},
		{"native larger", `"max_tokens":64,"max_output_tokens":32`, 32},
		{"aliases only", `"max_output_tokens":16,"max_completion_tokens":32`, 16},
		{"all", `"max_output_tokens":64,"max_tokens":32000,"max_completion_tokens":1`, 1},
		{"escaped keys", `"max_ou\u0074put_tokens":16,"max_to\u006bens":64`, 16},
		{"equal", `"max_output_tokens":64,"max_tokens":64`, 64},
		{"metadata", `"max_completion_tokens":64,"uid":"","version":2,"shared_space_id":"client"`, 64},
		{"empty identity", `"max_tokens":64,"uid":null,"shared_space_id":"client"`, 64},
		{"flat", `"max_tokens":64,"tools":[{"type":"function","name":"x","strict":false,"parameters":` + schema + `}]`, 64},
		{"wrapped", `"max_tokens":64,"tools":[{"type":"function","function":{"name":"x","description":null,"parameters":` + schema + `,"strict":false}}]`, 64},
		{"native schema", `"max_tokens":64,"tools":[{"type":"function","name":"x","input_schema":` + schema + `}]`, 64},
		{"combined", `"max_output_tokens":64,"max_tokens":128,"shared_space_id":"client","uid":"","tools":[{"type":"function","name":"x","strict":false,"parameters":` + schema + `}]`, 64},
	} {
		for _, large := range []bool{false, true} {
			name := tc.name
			pad := ""
			if large {
				name += "/large"
				pad = strings.Repeat("x", 512<<10)
			}
			t.Run(name, func(t *testing.T) {
				h, key, _ := enterpriseAliasFixture()
				c, _ := nativeProtocolHandlerContext(t, true)
				body := "{" + base + `"system":"` + pad + `",` + tc.fields + "}"
				raw := []byte(body)
				parsed, err := service.ParseGatewayRequest(service.NewRequestBodyRef(raw), service.PlatformAnthropic)
				require.NoError(t, err)
				ensureCompositeTargetPlatform(c, key, parsed.Model)
				fields, err := h.rectifyEnterpriseMessageAliases(c, key, parsed)
				require.NoError(t, err)
				require.NotEmpty(t, fields)
				require.Equal(t, tc.want, parsed.MaxTokens)
				require.NoError(t, service.ValidateParsedAnthropicMessagesTopLevelFields(parsed))
				clean := parsed.Body.Bytes()
				require.Equal(t, tc.want, int(gjson.GetBytes(clean, "max_tokens").Int()))
				require.Equal(t, tc.want, tokenInflightEstimate(parsed.Model, clean).MaxTokens)
				require.True(t, bytes.Equal(raw, []byte(body)))
				for _, k := range []string{"max_output_tokens", "max_completion_tokens", "uid", "shared_space_id", "version"} {
					require.False(t, gjson.GetBytes(clean, k).Exists(), k)
				}
				for _, k := range []string{"system", "metadata", "messages", "thinking", "output_config"} {
					require.True(t, gjson.GetBytes(clean, k).Raw == gjson.GetBytes(raw, k).Raw, k)
				}
				if gjson.GetBytes(raw, "tools").Exists() {
					require.Equal(t, `[{"name":"x","input_schema":`+schema+`}]`, gjson.GetBytes(clean, "tools").Raw)
				}
				again, err := h.rectifyEnterpriseMessageAliases(c, key, parsed)
				require.NoError(t, err)
				require.Empty(t, again)
			})
		}
	}
}

func TestEnterpriseBetweenToolsDisplay(t *testing.T) {
	for _, tc := range []struct {
		display   string
		wantError bool
	}{{"null", false}, {`"omitted"`, true}, {`"summarized"`, true}, {`"updates"`, true}} {
		t.Run(tc.display, func(t *testing.T) {
			h, key, _ := enterpriseAliasFixture()
			c, _ := nativeProtocolHandlerContext(t, true)
			const signed = `[{"role":"assistant","content":[{"type":"thinking","signature":"signed","thinking":"opaque"}]}]`
			raw := []byte(`{"model":"claude-sonnet-5-5","max_tokens":7,"thinking":{"type":"between_tools","display":` + tc.display + `},"messages":` + signed + `}`)
			parsed, err := service.ParseGatewayRequest(service.NewRequestBodyRef(raw), service.PlatformAnthropic)
			require.NoError(t, err)
			fields, err := h.rectifyEnterpriseMessageAliases(c, key, parsed)
			if tc.wantError {
				require.ErrorContains(t, err, "omit thinking.display")
				require.Empty(t, fields)
				require.Equal(t, raw, parsed.Body.Bytes())
				return
			}
			require.NoError(t, err)
			require.Equal(t, []string{"thinking.display"}, fields)
			require.Equal(t, `{"type":"between_tools"}`, gjson.GetBytes(parsed.Body.Bytes(), "thinking").Raw)
			require.Equal(t, signed, gjson.GetBytes(parsed.Body.Bytes(), "messages").Raw)
			require.Equal(t, 7, parsed.MaxTokens)
		})
	}
}

func TestEnterpriseAliasesFailClosed(t *testing.T) {
	for _, tc := range []struct{ name, fields, reason string }{
		{"schema absent", `"tools":[{"type":"function","name":"private-tool"}]`, "explicit object schema"},
		{"strict", `"tools":[{"type":"function","name":"private-tool","parameters":{"type":"object"},"strict":true}]`, "strict"},
		{"identity", `"shared_space_id":"private-space","uid":"private-id"`, "uid"},
		{"unknown", `"shared_space_id":"private-space","uid":null,"unknown":1`, "shared_space_id"},
		{"thinking", `"thinking":{"type":"enabled","budget_tokens":12}`, "budget_tokens"},
		{"zero", `"max_completion_tokens":0`, "positive integer"},
	} {
		for _, pad := range []string{"", strings.Repeat("A", 512<<10)} {
			h, key, _ := enterpriseAliasFixture()
			c, _ := nativeProtocolHandlerContext(t, true)
			raw := []byte(`{"model":"claude-opus-5-5","max_tokens":64,"max_output_tokens":8,"system":"` + pad + `",` + tc.fields + `}`)
			original := bytes.Clone(raw)
			parsed, err := service.ParseGatewayRequest(service.NewRequestBodyRef(raw), service.PlatformAnthropic)
			require.NoError(t, err)
			fields, err := h.rectifyEnterpriseMessageAliases(c, key, parsed)
			require.ErrorContains(t, err, tc.reason, tc.name)
			require.NotContains(t, err.Error(), "private-")
			require.Empty(t, fields)
			require.True(t, bytes.Equal(original, parsed.Body.Bytes()))
			require.Equal(t, 64, parsed.MaxTokens)
		}
	}
}
