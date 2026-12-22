package service

import (
	"bytes"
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
	"github.com/tidwall/sjson"
)

func systemCacheBoundaryExample(t *testing.T, model string, keep bool) []byte {
	t.Helper()
	cc := map[string]string{"type": "ephemeral"}
	first := map[string]any{"type": "text", "text": strings.Repeat("First sentence. ", 64) + "End.\n"}
	if keep {
		first["cache_control"] = cc
	}
	second := map[string]any{"type": "text", "text": strings.Repeat("Second sentence. ", 64), "cache_control": cc}
	raw, err := json.Marshal(map[string]any{"model": model, "system": []any{first, second}, "messages": []any{map[string]any{"role": "user", "content": "Do not change this prompt."}}, "max_tokens": 197})
	require.NoError(t, err)
	return raw
}

func TestSystemCacheBoundaryPreservesText(t *testing.T) {
	for _, model := range []string{"claude-opus-5-6", "claude-sonnet-5-6", "claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5", "claude-fable-5-2", "claude-fable-5-1", "claude-opus-5"} {
		for _, keep := range []bool{true, false} {
			for _, lf := range []string{`\n`, `\u000A`, `\u000a`} {
				raw := strings.Replace(string(systemCacheBoundaryExample(t, model, keep)), `End.\n"`, `End.`+lf+`"`, 1)
				orig := []byte(raw)
				got := alignSystemCacheBoundary(orig)
				want := strings.Replace(strings.Replace(raw, `End.`+lf+`"`, `End."`, 1), `"Second`, `"`+lf+`Second`, 1)
				require.Equal(t, raw, string(orig))
				require.NotEqual(t, raw, want)
				require.Equal(t, want, string(got))
				require.Equal(t, got, alignSystemCacheBoundary(got))
				joined := func(input []byte) string {
					var sb strings.Builder
					for _, b := range gjson.GetBytes(input, "system").Array() {
						sb.WriteString(b.Get("text").String())
					}
					return sb.String()
				}
				anchored := experimentalDualAnchor(got)
				require.Equal(t, joined(orig), joined(anchored))
				require.Equal(t, 4, len(gjson.GetBytes(anchored, "system").Array()))
				require.Equal(t, gjson.GetBytes(orig, "messages").Raw, gjson.GetBytes(anchored, "messages").Raw)
				require.Equal(t, keep, gjson.GetBytes(anchored, "system.1.cache_control").Exists())
				require.True(t, gjson.GetBytes(anchored, "system.3.cache_control").Exists())
			}
		}
	}
}

func TestSystemCacheBoundaryOptIn(t *testing.T) {
	old := systemCacheBoundaryEnabled
	t.Cleanup(func() { systemCacheBoundaryEnabled = old })
	raw := systemCacheBoundaryExample(t, "claude-opus-5-5", true)
	systemCacheBoundaryEnabled = false
	require.Equal(t, experimentalDualAnchor(raw), nativeDualAnchor(raw))
	systemCacheBoundaryEnabled = true
	require.Equal(t, experimentalDualAnchor(alignSystemCacheBoundary(raw)), nativeDualAnchor(raw))
	require.NotEqual(t, experimentalDualAnchor(raw), nativeDualAnchor(raw))
	cold, err := sjson.DeleteBytes(raw, "system.1")
	require.NoError(t, err)
	require.Equal(t, experimentalDualAnchor(cold), nativeDualAnchor(cold))
	count, err := sjson.DeleteBytes(raw, "max_tokens")
	require.NoError(t, err)
	require.Equal(t, gjson.GetBytes(nativeDualAnchor(raw), "system").Raw, gjson.GetBytes(nativeDualAnchor(count), "system").Raw)
	withTTL, err := sjson.SetBytes(raw, "system.1.cache_control.ttl", "5m")
	require.NoError(t, err)
	require.NotEqual(t, withTTL, alignSystemCacheBoundary(withTTL))
	require.Equal(t, "5m", gjson.GetBytes(nativeDualAnchor(withTTL), "system.3.cache_control.ttl").String())
}

func TestSystemCacheBoundaryKeepsUncertainInputs(t *testing.T) {
	raw := systemCacheBoundaryExample(t, "claude-opus-5-5", true)
	left := gjson.GetBytes(raw, "system.0.text").String()
	right := gjson.GetBytes(raw, "system.1.text").String()
	for _, tc := range []struct {
		key   string
		value any
	}{
		{"model", "claude-fable-5"}, {"model", "claude-sonnet-5"}, {"model", "claude-opus-5-other"},
		{"system.0.text", left + "\n"}, {"system.0.text", strings.TrimSuffix(left, "\n") + "\r\n"},
		{"system.0.text", strings.TrimSuffix(left, "\n")}, {"system.0.text", "short.\n"},
		{"system.0.text", "~~~" + left}, {"system.1.text", "\n" + right}, {"system.1.text", "   " + right},
		{"system.1.text", "small"}, {"system.1.text", right + "```"}, {"system.1.text", nil},
		{"system.2", map[string]string{"type": "text", "text": "C"}}, {"system.0.type", "document"},
		{"system.1.citations", true}, {"system.0.cache_control.ttl", "1h"}, {"system.1.cache_control.ttl", "1h"},
		{"system.1.cache_control.scope", "foo"}, {"system.1.cache_control.type", "unknown"},
		{"system.1.cache_control", nil}, {"cache_control", map[string]string{"type": "ephemeral"}},
		{"tools", []any{}}, {"thinking", map[string]any{"type": "enabled"}},
		{"messages.0.role", "assistant"}, {"messages.0.content", []any{}}, {"messages.1.role", "assistant"},
	} {
		edited, err := sjson.SetBytes(raw, tc.key, tc.value)
		require.NoError(t, err)
		require.Equal(t, edited, alignSystemCacheBoundary(edited), tc.key)
	}
	for _, b := range [][]byte{
		bytes.Replace(raw, []byte(`"model":`), []byte(`"model":"other","model":`), 1),
		bytes.Replace(raw, []byte("First"), []byte(`\uD800`), 1),
		bytes.Replace(raw, []byte("First"), []byte{0xff}, 1),
		append(bytes.Clone(raw), '1'), append(bytes.Clone(raw), bytes.Repeat([]byte(" "), 256*1024)...),
	} {
		require.Equal(t, b, alignSystemCacheBoundary(b))
	}
}

// Exercise the actual final-hop paths, including body replacement and OAuth
// normalization. Only generation should have the existing attribution block.
func TestSystemCacheBoundaryNativeEgress(t *testing.T) {
	enableExperimentalDualAnchorForTest(t)
	old := systemCacheBoundaryEnabled
	t.Cleanup(func() { systemCacheBoundaryEnabled = old })
	systemCacheBoundaryEnabled = true
	for _, keep := range []bool{false, true} {
		raw := systemCacheBoundaryExample(t, "claude-opus-5-5", keep)
		want := gjson.GetBytes(nativeDualAnchor(raw), "system").Array()
		require.Len(t, want, 4)
		require.True(t, strings.HasPrefix(want[2].Get("text").String(), "\n"))
		for _, count := range []bool{false, true} {
			payload := raw
			resp := `{"id":"msg_test","type":"message","role":"assistant","model":"claude-opus-5-5","content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":12,"output_tokens":1}}`
			endpoint := "/v1/messages"
			if count {
				endpoint += "/count_tokens"
				resp = `{"input_tokens":12}`
				var err error
				payload, err = sjson.DeleteBytes(raw, "max_tokens")
				require.NoError(t, err)
			}
			up := &anthropicHTTPUpstreamRecorder{resp: &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(resp))}}
			cfg := &config.Config{Gateway: config.GatewayConfig{MaxLineSize: defaultMaxLineSize}}
			settings := NewSettingService(&gatewayTTLSettingRepo{data: map[string]string{claudeOAuthUserInjectionModeKey(2): ClaudeInjectionModeZero}}, cfg)
			svc := &GatewayService{cfg: cfg, responseHeaderFilter: compileResponseHeaderFilter(cfg), httpUpstream: up, settingService: settings, rateLimitService: &RateLimitService{}, deferredService: &DeferredService{}}
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest(http.MethodPost, endpoint, nil)
			c.Request.Header.Set("User-Agent", "test-client")
			group := int64(48)
			c.Set("api_key", &APIKey{ID: 36, UserID: 2, GroupID: &group, Status: StatusActive})
			ctx := context.WithValue(context.Background(), ctxkey.UserID, int64(2))
			parsed, err := ParseGatewayRequest(NewRequestBodyRef(payload), PlatformAnthropic)
			require.NoError(t, err)
			account := &Account{ID: 402, Platform: PlatformAnthropic, Type: AccountTypeSetupToken, Credentials: map[string]any{"access_token": "test-token"}, Status: StatusActive, Schedulable: true}
			if count {
				err = svc.ForwardCountTokens(ctx, c, account, parsed)
			} else {
				_, err = svc.Forward(ctx, c, account, parsed)
			}
			require.NoError(t, err)
			blocks := gjson.GetBytes(up.lastBody, "system").Array()
			if !count {
				require.Len(t, blocks, 5)
				require.True(t, systemHasBillingAttributionBlock(up.lastBody))
				require.Equal(t, int64(197), gjson.GetBytes(up.lastBody, "max_tokens").Int())
				blocks = blocks[1:]
			}
			require.Len(t, blocks, len(want))
			for i, b := range blocks {
				require.JSONEq(t, want[i].Raw, b.Raw)
			}
			require.JSONEq(t, gjson.GetBytes(raw, "messages").Raw, gjson.GetBytes(up.lastBody, "messages").Raw)
		}
	}
}
