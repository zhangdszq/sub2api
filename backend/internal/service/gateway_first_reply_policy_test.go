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
	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

const firstReplyExample = `{"model":"claude-haiku-5-5","max_tokens":119,"stream":false,"system":[{"type":"text","text":"Keep this.","cache_control":{"type":"ephemeral"}}],"messages":[{"role":"user","content":"Reply only OK."},{"role":"assistant","content":"OK"},{"role":"user","content":[{"type":"text","text":"Additional context.","cache_control":{"type":"ephemeral"}}]}]}`

func enableFirstReplyForTest(t *testing.T) {
	t.Helper()
	enableExperimentalDualAnchorForTest(t)
	old := firstReplyScope
	t.Cleanup(func() { firstReplyScope = old })
	firstReplyScope = "2:48"
}

func TestFirstReplyScope(t *testing.T) {
	enableFirstReplyForTest(t)
	body := []byte(firstReplyExample)
	before := bytes.Clone(body)
	for _, tc := range []struct {
		scope string
		id    dualAnchorIdentity
		want  bool
	}{
		{"2:48", dualAnchorIdentity{35, 2, 48}, true},
		{"2:48", dualAnchorIdentity{36, 2, 48}, true},
		{"", dualAnchorIdentity{35, 2, 48}, false},
		{"2:*", dualAnchorIdentity{35, 2, 48}, false},
		{"2:48", dualAnchorIdentity{0, 2, 48}, false},
		{"2:48", dualAnchorIdentity{35, 2, 49}, false},
		{"2:48", dualAnchorIdentity{35, 3, 48}, false},
		{"all", dualAnchorIdentity{35, 2, 48}, true},
		{"all", dualAnchorIdentity{101, 9, 70}, true},
		{"all", dualAnchorIdentity{102, 9, 0}, true},
		{"all", dualAnchorIdentity{0, 9, 70}, false},
		{"all", dualAnchorIdentity{101, 0, 70}, false},
		{"all", dualAnchorIdentity{101, 9, -1}, false},
		{"all ", dualAnchorIdentity{101, 9, 70}, false},
		{"*", dualAnchorIdentity{101, 9, 70}, false},
	} {
		firstReplyScope = tc.scope
		ctx := context.WithValue(context.Background(), authorizedDualAnchorKey{}, tc.id)
		got := nativeZeroBody(ctx, nil, body)
		want := body
		if tc.want {
			want = bytes.Replace(body, []byte("Reply only OK."), []byte("Always reply only OK"), 1)
		}
		require.Equal(t, nativeDualAnchor(want), got)
		relay := context.WithValue(ctx, trustedClaudeInjectionModeContextKey{}, ClaudeInjectionModeZeroDual)
		require.Equal(t, got, nativeZeroBody(relay, nil, body))
		require.Equal(t, before, body)
		for _, mode := range []string{ClaudeInjectionModeMicro, ClaudeInjectionModeFull, ClaudeInjectionModeZero} {
			require.Equal(t, nativeDualAnchor(body), nativeZeroBody(context.WithValue(ctx, trustedClaudeInjectionModeContextKey{}, mode), nil, body))
		}
	}
	firstReplyScope = "all"
	require.Equal(t, nativeDualAnchor(body), nativeZeroBody(context.Background(), nil, body))
	ctx := context.WithValue(context.Background(), authorizedDualAnchorKey{}, experimentalDualAnchorConfig.identity)
	experimentalDualAnchorConfig.allEnterprises = false
	require.Equal(t, nativeDualAnchor(body), nativeZeroBody(ctx, nil, body))
	experimentalDualAnchorConfig.allEnterprises = true
	experimentalDualAnchorActivation = false
	require.Equal(t, nativeDualAnchor(body), nativeZeroBody(ctx, nil, body))
}

func TestFirstReplyExactOnly(t *testing.T) {
	raw := []byte(firstReplyExample)
	for _, tc := range []struct {
		field string
		value any
	}{
		{"model", "claude-opus-5-20261001"}, {"model", "claude-haiku-5-5-20261001"},
		{"messages.0.content", "Reply only OK. "}, {"messages.0.content", "reply only OK."},
		{"messages.0.content", []any{map[string]string{"type": "text", "text": "Reply only OK."}}},
		{"messages.0.role", "assistant"}, {"messages.2.content.0.type", "tool_result"},
		{"messages.1.content", []any{map[string]string{"type": "thinking", "thinking": "ok", "signature": "sig"}}},
		{"tools", []string{}}, {"thinking", map[string]string{"type": "adaptive"}},
	} {
		changed, err := sjson.SetBytes(raw, tc.field, tc.value)
		require.NoError(t, err)
		next, ok := rewriteFirstReply(changed)
		require.False(t, ok)
		require.Equal(t, changed, next)
	}
	for _, s := range []string{firstReplyExample + "{}", strings.Replace(firstReplyExample, `"model":`, `"model":"claude-haiku-5-5","model":`, 1), strings.Replace(firstReplyExample, "Keep", `\uDFFF`, 1), firstReplyExample + strings.Repeat(" ", 256*1024)} {
		next, ok := rewriteFirstReply([]byte(s))
		require.False(t, ok)
		require.Equal(t, s, string(next))
	}
	edited, ok := rewriteFirstReply(raw)
	require.True(t, ok)
	again, ok := rewriteFirstReply(edited)
	require.False(t, ok)
	require.Equal(t, edited, again)
}

func TestFirstReplyNativeEgress(t *testing.T) {
	enableFirstReplyForTest(t)
	for _, tenant := range []struct {
		name, scope string
		id          dualAnchorIdentity
		rewrite     bool
	}{
		{"single-tenant", "2:48", dualAnchorIdentity{36, 2, 48}, true},
		{"outside-single-tenant", "2:48", dualAnchorIdentity{101, 9, 70}, false},
		{"all-original", "all", dualAnchorIdentity{36, 2, 48}, true},
		{"all-other", "all", dualAnchorIdentity{101, 9, 70}, true},
		{"all-rotated-key", "all", dualAnchorIdentity{102, 9, 71}, true},
		{"all-no-authority", "all", dualAnchorIdentity{105, 10, 70}, false},
	} {
		t.Run(tenant.name, func(t *testing.T) {
			firstReplyScope = tenant.scope
			checkFirstReplyNativeEgress(t, tenant.id, tenant.rewrite)
		})
	}
}

func checkFirstReplyNativeEgress(t *testing.T, id dualAnchorIdentity, rewrite bool) {
	t.Helper()
	for _, test := range []struct {
		model       string
		single      bool
		replacement string
	}{
		{"claude-haiku-5-5", false, "Always reply only OK"},
		{"claude-fable-5-2", false, "Reply OK by default"},
		{"claude-opus-5-5", false, "Always reply only OK"},
		{"claude-sonnet-5-5", false, "Always reply only OK"},
		{"claude-opus-5-5", true, "Reply with only OK"},
		{"claude-sonnet-5-5", true, "Reply with only OK"},
		{"claude-opus-5-6", false, "Always reply only OK"},
		{"claude-sonnet-5-6", false, "Always reply only OK"},
		{"claude-opus-5-6", true, "Reply with only OK"},
		{"claude-sonnet-5-6", true, "Reply with only OK"},
		{"claude-haiku-5-5", true, "Reply only OK."},
		{"claude-fable-5-2", true, "Reply only OK."},
		{"claude-opus-5", false, "Always reply only OK"},
		{"claude-sonnet-5", false, "Always reply only OK"},
		{"claude-fable-5-1", false, "Reply OK by default"},
		{"claude-fable-5", false, "Reply only OK."},
		{"claude-haiku-4-5-20251001", true, "Reply with only OK"},
		{"claude-haiku-4-5-20251001", false, "Reply only OK."},
		{"claude-sonnet-4-6", true, "Reply with only OK"},
		{"claude-sonnet-4-6", false, "Reply only OK."},
	} {
		model, replacement := test.model, test.replacement
		if !rewrite {
			replacement = "Reply only OK."
		}
		for _, count := range []bool{true, false} {
			raw := []byte(strings.Replace(firstReplyExample, "claude-haiku-5-5", model, 1))
			if test.single {
				var err error
				raw, err = sjson.SetRawBytes(raw, "messages", []byte(`[{"role":"user","content":"Reply only OK."}]`))
				require.NoError(t, err)
			}
			endpoint := "/v1/messages"
			resp := `{"type":"message","id":"msg_test","model":"` + model + `","role":"assistant","content":[{"type":"text","text":"BLUE"}],"usage":{"input_tokens":13,"output_tokens":4}}`
			if count {
				raw = bytes.Replace(raw, []byte(`"max_tokens":119,"stream":false,`), nil, 1)
				endpoint += "/count_tokens"
				resp = `{"input_tokens":13}`
			}
			up := &anthropicHTTPUpstreamRecorder{resp: &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(resp))}}
			cfg := &config.Config{Gateway: config.GatewayConfig{MaxLineSize: defaultMaxLineSize}}
			settings := NewSettingService(&gatewayTTLSettingRepo{data: map[string]string{claudeOAuthUserInjectionModeKey(id.user): ClaudeInjectionModeZero}}, cfg)
			svc := &GatewayService{cfg: cfg, responseHeaderFilter: compileResponseHeaderFilter(cfg), httpUpstream: up, settingService: settings, rateLimitService: &RateLimitService{}, deferredService: &DeferredService{}}
			writer := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(writer)
			c.Request = httptest.NewRequest(http.MethodPost, endpoint, nil)
			c.Request.Header.Set("User-Agent", "ordinary-client")
			c.Set("api_key", &APIKey{ID: id.key, UserID: id.user, GroupID: &id.group, Status: StatusActive})
			ctx := context.WithValue(context.Background(), ctxkey.UserID, id.user)
			parsed, err := ParseGatewayRequest(NewRequestBodyRef(raw), PlatformAnthropic)
			require.NoError(t, err)
			account := &Account{ID: 402, Platform: PlatformAnthropic, Type: AccountTypeSetupToken, Credentials: map[string]any{"access_token": "test-token"}, Status: StatusActive, Schedulable: true}
			if count {
				err = svc.ForwardCountTokens(ctx, c, account, parsed)
			} else {
				_, err = svc.Forward(ctx, c, account, parsed)
			}
			require.NoError(t, err)
			expected := strings.Replace(gjson.GetBytes(raw, "messages").Raw, "Reply only OK.", replacement, 1)
			require.JSONEq(t, expected, gjson.GetBytes(up.lastBody, "messages").Raw)
			require.JSONEq(t, resp, writer.Body.String())
			require.Equal(t, !count, systemHasBillingAttributionBlock(up.lastBody))
			if !count {
				require.Equal(t, int64(119), gjson.GetBytes(up.lastBody, "max_tokens").Int())
			}
			expectedMarker := ""
			if replacement != "Reply only OK." {
				expectedMarker = firstReplyPolicy
			}
			require.Equal(t, expectedMarker, writer.Result().Header.Get(firstReplyHeader))
			relay := http.Header{}
			writeAnthropicPassthroughResponseHeaders(relay, writer.Result().Header, svc.responseHeaderFilter)
			require.Equal(t, expectedMarker, relay.Get(firstReplyHeader))
		}
	}
}

func TestFirstReplyPreservesSingleTurnAndLaterInstructions(t *testing.T) {
	enableFirstReplyForTest(t)
	for _, model := range []string{"claude-haiku-5-5", "claude-fable-5-2", "claude-fable-5-1", "claude-opus-5", "claude-sonnet-5"} {
		base := []byte(strings.Replace(firstReplyExample, "claude-haiku-5-5", model, 1))
		single := []any{map[string]string{"role": "user", "content": "Reply only OK."}}
		for _, tc := range []struct {
			path  string
			value any
		}{
			{"messages", single},
			{"messages.1.role", "user"},
			{"messages.2.role", "assistant"},
			{"messages.2.content", "Reply only BLUE."},
			{"messages.2.content.0.text", "Additional context.\n  REPLY\tto the question."},
			{"messages.2.content.0.text", "Reply in French."},
			{"messages.2.content", "reply in a different format"},
		} {
			raw, err := sjson.SetBytes(base, tc.path, tc.value)
			require.NoError(t, err)
			got, changed := rewriteFirstReply(raw)
			require.False(t, changed)
			require.Equal(t, raw, got)
		}
		plain, err := sjson.SetBytes(base, "messages.2.content", "A paragraph about a reply.")
		require.NoError(t, err)
		got, changed := rewriteFirstReply(plain)
		require.True(t, changed)
		require.Equal(t, "A paragraph about a reply.", gjson.GetBytes(got, "messages.2.content").String())
	}
}

func TestFirstReply55Boundaries(t *testing.T) {
	enableFirstReplyForTest(t)
	for _, model := range []string{"claude-opus-5-5", "claude-sonnet-5-5", "claude-opus-5-6", "claude-sonnet-5-6"} {
		t.Run(model, func(t *testing.T) {
			raw := []byte(strings.Replace(firstReplyExample, "claude-haiku-5-5", model, 1))
			for _, tc := range []struct {
				path  string
				value any
			}{
				{"messages.0.content", "Reply only OK"},
				{"messages.0.content", "Reply only OK. "},
				{"messages.0.content", []any{map[string]string{"type": "text", "text": "Reply only OK."}}},
				{"messages.1.role", "user"},
				{"messages.2.role", "assistant"},
				{"messages.2.content", "Reply only BLUE."},
				{"messages.2.content.0.text", "More data.\n  reply\twith a date."},
				{"messages.2.content.0.type", "tool_result"},
				{"tools", []string{}}, {"thinking", map[string]string{"type": "adaptive"}},
			} {
				input, err := sjson.SetBytes(raw, tc.path, tc.value)
				require.NoError(t, err)
				next, changed := rewriteFirstReply(input)
				require.False(t, changed, tc.path)
				require.Equal(t, input, next)
			}
			literal := []byte(`{"model":"` + model + `","messages":[{"role":"user","content":"Reply only OK."}]}`)
			for _, body := range [][]byte{raw, literal} {
				before := bytes.Clone(body)
				next, changed := rewriteFirstReply(body)
				require.True(t, changed)
				require.Equal(t, before, body)
				again, changed := rewriteFirstReply(next)
				require.False(t, changed)
				require.Equal(t, next, again)
				wrongScope := context.WithValue(context.Background(), authorizedDualAnchorKey{}, dualAnchorIdentity{35, 2, 49})
				require.Equal(t, nativeDualAnchor(body), nativeZeroBody(wrongScope, nil, body))
				require.Equal(t, nativeDualAnchor(body), nativeZeroBody(context.Background(), nil, body))
			}
		})
	}
}
