package service

import (
	"bytes"
	"context"
	"fmt"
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

const directSearchRequest = `{"model":"claude-sonnet-5-5","messages":[{"role":"user","content":"保留原文，including \\n and tools."}],"system":[{"type":"text","text":"keep","cache_control":{"type":"ephemeral"}}],"tools":[{"type":"code_execution_20260120","name":"code_execution"},{"type":"web_search_20260209","name":"web_search","max_uses":1,"allowed_domains":["iana.org"]}]}`

func TestDirectSearchBody(t *testing.T) {
	for _, version := range []string{"web_search_20260209", "web_search_20260318"} {
		q := strings.Replace(directSearchRequest, "web_search_20260209", version, 1)
		raw := []byte(q)
		got, ok := directSearchBody(raw)
		require.True(t, ok)
		require.Equal(t, q, string(raw))
		require.Equal(t, strings.Replace(q, `"allowed_domains":["iana.org"]`, `"allowed_domains":["iana.org"],"allowed_callers":["direct"]`, 1), string(got))
		again, ok := directSearchBody(got)
		require.False(t, ok)
		require.Equal(t, got, again)
	}
	for _, tc := range []struct {
		field string
		value any
	}{
		{"tools.1.allowed_callers", []string{"direct"}},
		{"tools.1.allowed_callers", []string{"code_execution_20260120"}},
		{"tools.1.allowed_callers", nil},
		{"tools.1.response_inclusion", "always"},
		{"tools.1.name", "another"},
		{"tools.1.type", "custom"},
		{"tools.1.type", "web_search_20250305"},
		{"tools.1.type", "web_search_20990101"},
		{"tools.0.name", "web_search"},
		{"tools.0", nil},
		{"tools", []string{"bad"}},
		{"tools", nil},
		{"container", "cont_123"},
		{"messages.0.content", []any{map[string]any{"type": "server_tool_use", "name": "code_execution"}}},
		{"messages.0.content", []any{map[string]any{"type": "server_tool_use", "name": "bash_code_execution"}}},
		{"messages.0.content", []any{map[string]any{"type": "server_tool_use", "name": "text_editor_code_execution"}}},
		{"messages.0.content", []any{map[string]any{"type": "bash_code_execution_tool_result"}}},
		{"messages.0.content", []any{map[string]any{"type": "tool_use", "caller": map[string]string{"type": "code_execution_20260120"}}}},
	} {
		raw, err := sjson.SetBytes([]byte(directSearchRequest), tc.field, tc.value)
		require.NoError(t, err)
		next, ok := directSearchBody(raw)
		require.False(t, ok, "%s %v", tc.field, tc.value)
		require.Equal(t, raw, next)
	}
	for _, q := range []string{
		directSearchRequest + "{}",
		directSearchRequest + strings.Repeat(" ", 2<<20),
		strings.Replace(directSearchRequest, `"tools":`, `"to\u006fls":[],"tools":`, 1),
		strings.Replace(directSearchRequest, `"max_uses":`, `"max_uses":5,"max_uses":`, 1),
		strings.Replace(directSearchRequest, "keep", `\ud800`, 1),
		strings.Replace(directSearchRequest, "keep", "\xff", 1),
		`{"messages":[{"role":"user","content":"web_search"}]}`,
	} {
		next, ok := directSearchBody([]byte(q))
		require.False(t, ok)
		require.Equal(t, q, string(next))
	}
}

func enableDirectSearchTest(t *testing.T) {
	t.Helper()
	enableExperimentalDualAnchorForTest(t)
	original := directSearchScope
	t.Cleanup(func() { directSearchScope = original })
	directSearchScope = "2:48"
}

func TestDirectSearchScope(t *testing.T) {
	enableDirectSearchTest(t)
	id := dualAnchorIdentity{35, 2, 48}
	ctx := context.WithValue(context.Background(), authorizedDualAnchorKey{}, id)
	for _, scope := range []string{"", "*", "ALL", "all ", "9:48", "2:49", "02:48", "2:048", "2:48 ", "2:48,3:49"} {
		directSearchScope = scope
		require.False(t, directSearchAuthorized(ctx))
	}
	directSearchScope = "2:48"
	require.True(t, directSearchAuthorized(ctx))
	require.True(t, directSearchAuthorized(context.WithValue(ctx, authorizedDualAnchorKey{}, dualAnchorIdentity{99, 2, 48})))
	require.False(t, directSearchAuthorized(context.Background()))
	require.False(t, directSearchAuthorized(context.WithValue(ctx, trustedClaudeInjectionModeContextKey{}, ClaudeInjectionModeMicro)))
	require.False(t, directSearchAuthorized(context.WithValue(ctx, authorizedDualAnchorKey{}, dualAnchorIdentity{0, 2, 48})))
}

func captureDirectSearchEgress(t *testing.T, raw []byte, count bool, id dualAnchorIdentity) ([]byte, string) {
	t.Helper()
	endpoint := "/v1/messages"
	resp := `{"type":"message","id":"msg_test","model":"claude-sonnet-5-5","role":"assistant","content":[{"type":"text","text":"result"}],"usage":{"input_tokens":13,"output_tokens":4}}`
	if count {
		endpoint += "/count_tokens"
		resp = `{"input_tokens":13}`
	}
	up := &anthropicHTTPUpstreamRecorder{resp: &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(resp))}}
	cfg := &config.Config{Gateway: config.GatewayConfig{MaxLineSize: defaultMaxLineSize}}
	settings := NewSettingService(&gatewayTTLSettingRepo{data: map[string]string{claudeOAuthUserInjectionModeKey(id.user): ClaudeInjectionModeZero}}, cfg)
	svc := &GatewayService{cfg: cfg, responseHeaderFilter: compileResponseHeaderFilter(cfg), httpUpstream: up, settingService: settings, rateLimitService: &RateLimitService{}, deferredService: &DeferredService{}}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, endpoint, nil)
	c.Request.Header.Set("User-Agent", "ordinary-client")
	c.Request.Header.Set(directSearchHeader, "direct")
	c.Set("api_key", &APIKey{ID: id.key, UserID: id.user, GroupID: &id.group, Status: StatusActive})
	ctx := context.WithValue(context.Background(), ctxkey.UserID, id.user)
	parsed, err := ParseGatewayRequest(NewRequestBodyRef(bytes.Clone(raw)), PlatformAnthropic)
	require.NoError(t, err)
	account := &Account{ID: 402, Platform: PlatformAnthropic, Type: AccountTypeSetupToken, Credentials: map[string]any{"access_token": "test-token"}, Status: StatusActive, Schedulable: true}
	if count {
		err = svc.ForwardCountTokens(ctx, c, account, parsed)
	} else {
		_, err = svc.Forward(ctx, c, account, parsed)
	}
	require.NoError(t, err)
	require.JSONEq(t, resp, w.Body.String())
	require.JSONEq(t, gjson.GetBytes(raw, "messages").Raw, gjson.GetBytes(up.lastBody, "messages").Raw)
	require.Equal(t, !count, systemHasBillingAttributionBlock(up.lastBody))
	h := http.Header{}
	writeAnthropicPassthroughResponseHeaders(h, w.Result().Header, svc.responseHeaderFilter)
	require.Equal(t, w.Result().Header.Get(directSearchHeader), h.Get(directSearchHeader))
	return bytes.Clone(up.lastBody), h.Get(directSearchHeader)
}

func TestDirectSearchNativeEgress(t *testing.T) {
	enableDirectSearchTest(t)
	for _, count := range []bool{false, true} {
		for _, scope := range []string{"", "2:49", "2:48"} {
			t.Run(fmt.Sprintf("count=%v/scope=%s", count, scope), func(t *testing.T) {
				directSearchScope = scope
				raw := []byte(directSearchRequest)
				if !count {
					raw, _ = sjson.SetBytes(raw, "max_tokens", 211)
				}
				got, h := captureDirectSearchEgress(t, raw, count, dualAnchorIdentity{35, 2, 48})
				want := ""
				if scope == "2:48" {
					want = "direct"
				}
				require.Equal(t, want, h)
				require.Equal(t, want, gjson.GetBytes(got, "tools.1.allowed_callers.0").String())
				require.Equal(t, "code_execution_20260120", gjson.GetBytes(got, "tools.0.type").String())
				require.Equal(t, "iana.org", gjson.GetBytes(got, "tools.1.allowed_domains.0").String())
				require.Equal(t, int64(1), gjson.GetBytes(got, "tools.1.max_uses").Int())
				if !count {
					require.Equal(t, int64(211), gjson.GetBytes(got, "max_tokens").Int())
				}
			})
		}
	}
}

func TestDirectSearchEnterpriseDefault(t *testing.T) {
	enableDirectSearchTest(t)
	directSearchScope = "all"
	require.False(t, directSearchAuthorized(nil))
	require.False(t, directSearchAuthorized(context.Background()))
	ctx := context.WithValue(context.Background(), authorizedDualAnchorKey{}, dualAnchorIdentity{35, 2, 48})
	for _, mode := range []string{ClaudeInjectionModeFull, ClaudeInjectionModeMicro, ClaudeInjectionModeZero} {
		require.False(t, directSearchAuthorized(context.WithValue(ctx, trustedClaudeInjectionModeContextKey{}, mode)))
	}
	require.True(t, directSearchAuthorized(context.WithValue(ctx, trustedClaudeInjectionModeContextKey{}, ClaudeInjectionModeZeroDual)))
	for _, tc := range []struct {
		id   dualAnchorIdentity
		want string
	}{
		{dualAnchorIdentity{35, 2, 48}, "direct"},
		{dualAnchorIdentity{61, 3, 12}, "direct"},
		{dualAnchorIdentity{9991, 901, 902}, "direct"},
		{dualAnchorIdentity{9992, 901, 903}, "direct"},
		{dualAnchorIdentity{9993, 901, 0}, "direct"},
		{dualAnchorIdentity{9994, 10, 904}, ""}, // authority denies this user even with a ZERO setting
	} {
		for _, count := range []bool{false, true} {
			raw := []byte(directSearchRequest)
			if !count {
				raw, _ = sjson.SetBytes(raw, "max_tokens", 128)
			}
			got, header := captureDirectSearchEgress(t, raw, count, tc.id)
			require.Equal(t, tc.want, header)
			require.Equal(t, tc.want, gjson.GetBytes(got, "tools.1.allowed_callers.0").String())
			explicit, _ := sjson.SetBytes(raw, "tools.1.allowed_callers", []string{"code_execution_20260120"})
			got, header = captureDirectSearchEgress(t, explicit, count, tc.id)
			require.Empty(t, header)
			require.Equal(t, "code_execution_20260120", gjson.GetBytes(got, "tools.1.allowed_callers.0").String())
		}
	}
	experimentalDualAnchorConfig.allEnterprises = false
	require.False(t, directSearchAuthorized(ctx))
}
