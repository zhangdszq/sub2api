//go:build unit

package service

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func metadataPrivacyTestSettings(t *testing.T, passthrough bool) *SettingService {
	t.Helper()
	resetGatewayForwardingSettingsCacheForTest(t)
	t.Cleanup(func() { resetGatewayForwardingSettingsCacheForTest(t) })
	return NewSettingService(&gatewayTTLSettingRepo{data: map[string]string{
		SettingKeyEnableMetadataPassthrough: strconv.FormatBool(passthrough),
	}}, rawChatCompletionsTestConfig())
}

func TestWithoutClientMetadataUserID(t *testing.T) {
	input := " \n" + `{"metadata":{"user_id":"","n":1.0,"user_id":"private"},"metadat\u0061":{"us\u0065r_id":"private","keep":{}},"messages":[{"content":"user_id"}]}`
	want := " \n" + `{"metadata":{"n":1.0},"metadat\u0061":{"keep":{}},"messages":[{"content":"user_id"}]}`
	out, changed := withoutClientMetadataUserID([]byte(input))
	require.True(t, changed)
	require.Equal(t, want, string(out))
	out, changed = withoutClientMetadataUserID(out)
	require.False(t, changed)
	require.Equal(t, want, string(out))
}

func TestAnthropicMetadataPreservesRoutingOnRetry(t *testing.T) {
	raw := []byte(`{"model":"requested","metadata":{"user_id":"private-device"},"messages":[{"role":"user","content":"hello"}]}`)
	original, err := ParseGatewayRequest(NewRequestBodyRef(raw), PlatformAnthropic)
	require.NoError(t, err)
	original.Model = "mapped-for-routing"
	accepted := false
	original.OnUpstreamAccepted = func() { accepted = true }
	svc := &GatewayService{}
	for _, accountID := range []int64{11, 12} {
		out, err := svc.anthropicForwardingRequest(context.Background(), &Account{ID: accountID, Platform: PlatformAnthropic}, original)
		require.NoError(t, err)
		require.NotSame(t, original, out)
		require.Equal(t, original.Model, out.Model)
		require.Equal(t, "private-device", original.MetadataUserID)
		require.Equal(t, raw, original.Body.Bytes())
		require.Empty(t, out.MetadataUserID)
		require.NotContains(t, string(out.Body.Bytes()), "private-device")
		require.NotNil(t, out.OnUpstreamAccepted)
		if accountID == 12 {
			out.OnUpstreamAccepted()
		}
	}
	require.True(t, accepted)
}

func TestAnthropicClientMetadataAtTransport(t *testing.T) {
	for _, entry := range []string{"messages", "count_tokens"} {
		for _, client := range []string{"SDK", "Claude Code", "API key", "API-key relay"} {
			for _, passthrough := range []bool{false, true} {
				t.Run(entry+"/"+client+"/passthrough="+strconv.FormatBool(passthrough), func(t *testing.T) {
					var captured []byte
					up := &protocolFixtureUpstream{respond: func(_ *http.Request, b []byte) (*http.Response, error) {
						captured = b
						if entry == "count_tokens" {
							return protocolFixtureResponse(200, "application/json", `{"input_tokens":1}`), nil
						}
						return protocolFixtureResponse(200, "application/json", `{"type":"message","model":"claude-sonnet-4-6","content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":1,"output_tokens":1}}`), nil
					}}
					svc, account := newProtocolFixtureService(t, up)
					svc.settingService = metadataPrivacyTestSettings(t, passthrough)
					svc.identityService = NewIdentityService(&stubIdentityCache{})
					account.Type = AccountTypeOAuth
					if client == "API key" || client == "API-key relay" {
						account.Type = AccountTypeAPIKey
						account.Credentials = map[string]any{"api_key": "fixture"}
						account.Extra = map[string]any{"anthropic_passthrough": client == "API-key relay"}
					}
					const uid = `{"device_id":"private-customer-device","session_id":"12345678-abcd-4000-8000-010203040507"}`
					raw := `{"model":"claude-sonnet-4-6","messages":[{"role":"user","content":"fixture"}],"metadata":{"user_id":` + strconv.Quote(uid) + `}}`
					path := "/v1/messages"
					if entry == "messages" {
						raw = strings.Replace(raw, `"messages"`, `"max_tokens":4,"messages"`, 1)
					} else {
						path += "/count_tokens"
					}
					c, _ := gin.CreateTestContext(httptest.NewRecorder())
					ctx := context.WithValue(context.Background(), trustedClaudeInjectionModeContextKey{}, ClaudeInjectionModeMicro)
					c.Request = httptest.NewRequest(http.MethodPost, path, strings.NewReader(raw)).WithContext(ctx)
					c.Request.Header.Set("X-Claude-Code-Session-Id", "12345678-abcd-4000-8000-010203040507")
					if client == "Claude Code" {
						c.Request.Header.Set("User-Agent", "claude-cli/2.1.337 (external, cli)")
					}
					p, err := ParseGatewayRequest(NewRequestBodyRef([]byte(raw)), PlatformAnthropic)
					require.NoError(t, err)
					if entry == "messages" {
						_, err = svc.Forward(ctx, c, account, p)
					} else {
						err = svc.ForwardCountTokens(ctx, c, account, p)
					}
					require.NoError(t, err)
					require.NotEmpty(t, captured)
					out := gjson.GetBytes(captured, "metadata.user_id").String()
					if passthrough {
						require.Equal(t, uid, out)
					} else {
						require.False(t, gjson.GetBytes(captured, "metadata.user_id").Exists())
						require.NotContains(t, string(captured), "private-customer-device")
						require.NotContains(t, string(captured), "12345678-abcd-4000-8000-010203040507")
						require.Equal(t, uid, p.MetadataUserID)
					}
				})
			}
		}
	}
}
