package service

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/pkg/claude"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestAnthropicProtocolValidation(t *testing.T) {
	for _, tc := range []struct {
		name, fields, beta, version, wantError string
		countOnly                              bool
	}{
		{name: "missing budget", wantError: "max_tokens"},
		{name: "count needs no budget", countOnly: true},
		{name: "explicit zero", fields: `"max_tokens":0`},
		{name: "positive budget", fields: `"max_tokens":64`},
		{name: "negative budget", fields: `"max_tokens":-1`, wantError: "max_tokens"},
		{name: "fractional budget", fields: `"max_tokens":1.5`, wantError: "max_tokens"},
		{name: "string budget", fields: `"max_tokens":"64"`, wantError: "max_tokens"},
		{name: "null budget", fields: `"max_tokens":null`, wantError: "max_tokens"},
		{name: "infinite budget", fields: `"max_tokens":1e999`, wantError: "max_tokens"},
		{name: "bad temperature", fields: `"max_tokens":64,"temperature":-1`, wantError: "temperature"},
		{name: "string temperature", fields: `"max_tokens":64,"temperature":"1"`, wantError: "temperature"},
		{name: "new API temperature removed", fields: `"max_tokens":64,"temperature":1`, version: "2026-10-21", wantError: "temperature"},
		{name: "future version delegated", fields: `"max_tokens":64,"temperature":0.5`, version: "2099-01-01"},
		{name: "object user ID", fields: `"max_tokens":64,"metadata":{"user_id":{"wrong":"object"}}`, wantError: "metadata.user_id"},
		{name: "numeric user ID", fields: `"max_tokens":64,"metadata":{"user_id":123}`, wantError: "metadata.user_id"},
		{name: "null user ID", fields: `"max_tokens":64,"metadata":{"user_id":null}`},
		{name: "string user ID", fields: `"max_tokens":64,"metadata":{"user_id":"customer-session"}`},
		{name: "long user ID", fields: `"max_tokens":64,"metadata":{"user_id":"` + strings.Repeat("a", 513) + `"}`, wantError: "512"},
		{name: "Unicode user ID length", fields: `"max_tokens":64,"metadata":{"user_id":"` + strings.Repeat("界", 512) + `"}`},
		{name: "array metadata", fields: `"max_tokens":64,"metadata":[]`, wantError: "metadata"},
		{name: "binding needs beta", fields: `"max_tokens":64,"thinking":{"type":"adaptive","block_binding":{"prefix_mismatch_behavior":"error"}}`, wantError: claude.BetaThinkingBindingControls},
		{name: "binding with beta", fields: `"max_tokens":64,"thinking":{"type":"adaptive","block_binding":{"prefix_mismatch_behavior":"error"}}`, beta: claude.BetaThinkingBindingControls},
		{name: "updates needs beta", fields: `"max_tokens":64,"thinking":{"type":"adaptive","display":"updates"}`, wantError: anthropicBetaThinkingDisplayUpdates},
		{name: "updates with beta", fields: `"max_tokens":64,"thinking":{"type":"adaptive","display":"updates"}`, beta: anthropicBetaThinkingDisplayUpdates},
		{name: "compact needs beta", fields: `"max_tokens":64,"context_management":{"edits":[{"type":"compact_20260112"}]}`, wantError: claude.BetaCompact},
		{name: "compact only beta", fields: `"max_tokens":64,"context_management":{"edits":[{"type":"compact_20260112","trigger":{"type":"input_tokens","value":50000}}]}`, beta: claude.BetaCompact},
		{name: "context edit needs beta", fields: `"max_tokens":64,"context_management":{"edits":[{"type":"clear_thinking_20251015"}]}`, wantError: claude.BetaContextManagement},
		{name: "unknown beta delegated", fields: `"max_tokens":64,"future_field":true`, beta: "invalid-acceptance-beta-2099-01-01"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := []byte(`{"model":"claude-opus-5-5","messages":[{"role":"user","content":"OK"}]`)
			if tc.fields != "" {
				body = append(body, []byte(","+tc.fields)...)
			}
			body = append(body, '}')
			headers := http.Header{"Anthropic-Version": {tc.version}, "Anthropic-Beta": {tc.beta}}
			original := string(body)
			err := anthropicRequestPolicy{}.validateAnthropicClientRequest(body, headers, tc.countOnly)
			if tc.wantError == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tc.wantError)
			}
			require.Equal(t, original, string(body), "validation must never rewrite the request")
		})
	}
}

func TestAnthropicProtocolPreservedBuilder(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const body = `{"model":"claude-opus-5-5","max_tokens":0,"metadata":{"user_id":"customer-id"},"thinking":{"type":"adaptive","block_binding":{"prefix_mismatch_behavior":"error"}},"context_management":{"edits":[{"type":"compact_20260112","trigger":{"type":"input_tokens","value":50000}}]},"tools":[{"name":"lookup","defer_loading":true,"cache_control":{"type":"ephemeral","ttl":"5m"},"input_schema":{"type":"object"}}],"messages":[{"role":"user","content":"OK"}]}`
	for _, tokenType := range []string{"oauth", "apikey"} {
		for _, strict := range []bool{false, true} {
			t.Run(tokenType+map[bool]string{false: "/legacy", true: "/preserved"}[strict], func(t *testing.T) {
				ctx := context.Background()
				if strict {
					ctx = withAnthropicProtocolPreservation(ctx)
				}
				c, _ := gin.CreateTestContext(httptest.NewRecorder())
				c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil).WithContext(ctx)
				c.Request.Header = http.Header{"Anthropic-Version": {"2026-10-21"}, "Anthropic-Beta": {claude.BetaCompact, claude.BetaThinkingBindingControls}, "anthropic-beta": {"invalid-acceptance-beta-2099-01-01"}}
				accountType := AccountTypeOAuth
				if tokenType == "apikey" {
					accountType = AccountTypeAPIKey
				}
				account := &Account{ID: 1, Platform: PlatformAnthropic, Type: accountType, Credentials: map[string]any{"access_token": "test-token"}}
				svc := &GatewayService{cfg: &config.Config{}}
				req, wire, err := svc.buildUpstreamRequest(ctx, c, account, []byte(body), "test-token", tokenType, "claude-opus-5-5", false, tokenType == "oauth")
				require.NoError(t, err)
				sent, err := io.ReadAll(req.Body)
				require.NoError(t, err)
				require.Equal(t, wire, sent)
				beta := getHeaderRaw(req.Header, "anthropic-beta")
				if strict {
					require.JSONEq(t, body, string(sent))
					for _, requested := range []string{claude.BetaCompact, claude.BetaThinkingBindingControls, "invalid-acceptance-beta-2099-01-01"} {
						require.True(t, containsBetaToken(beta, requested), requested)
					}
					require.Equal(t, "2026-10-21", getHeaderRaw(req.Header, "anthropic-version"))
				} else {
					require.False(t, gjson.GetBytes(sent, "tools.0.cache_control").Exists(), "legacy cleanup remains unchanged")
					if tokenType == "oauth" {
						// FULL mimic now merges client betas consistently with MICRO (subject to BetaPolicy drops).
						require.True(t, containsBetaToken(beta, "invalid-acceptance-beta-2099-01-01"))
					}
				}
			})
		}
	}
}

func TestAnthropicProtocolPreservedBetaRejectsPolicyConflict(t *testing.T) {
	headers := http.Header{"Anthropic-Beta": {"allowed", "blocked"}}
	_, _, err := preservedAnthropicBeta(nil, "", headers, "allowed", true, map[string]struct{}{"blocked": {}})
	var blocked *BetaBlockedError
	require.ErrorAs(t, err, &blocked)
	require.Contains(t, blocked.Message, "blocked")
}

func TestAnthropicProtocolPreservedBetaRejectsHeaderOverrideConflict(t *testing.T) {
	for _, tc := range []struct{ name, key, value string }{
		{"beta replacement", "anthropic-beta", "different-beta"},
		{"beta variable", "anthropic-beta", "{{user_id}}"},
		{"version replacement", "anthropic-version", "2026-10-21"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			account := &Account{Platform: PlatformAnthropic, Type: AccountTypeAPIKey, Credentials: map[string]any{credKeyHeaderOverrideEnabled: true, credKeyHeaderOverrides: map[string]string{tc.key: tc.value}}}
			_, _, err := preservedAnthropicBeta(account, "", http.Header{"Anthropic-Beta": {"client-beta"}, "Anthropic-Version": {"2023-06-01"}}, "client-beta", true, nil)
			var blocked *BetaBlockedError
			require.ErrorAs(t, err, &blocked)
		})
	}
}

func TestAnthropicProtocolCompactOnlySanitizerKeepsField(t *testing.T) {
	body := []byte(`{"context_management":{"edits":[{"type":"compact_20260112","trigger":{"type":"input_tokens","value":50000}}]}}`)
	out, changed := sanitizeAnthropicBodyForBetaTokens(body, claude.BetaCompact)
	require.False(t, changed)
	require.Equal(t, body, out)
}

func TestAnthropicProtocolMetadataIdentityIsPreserved(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const userID = "user_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa_account_22222222-2222-4222-8222-222222222222_session_11111111-1111-4111-8111-111111111111"
	body := []byte(`{"model":"claude-opus-5-5","max_tokens":64,"metadata":{"user_id":"` + userID + `"},"messages":[{"role":"user","content":"OK"}]}`)
	for _, strict := range []bool{false, true} {
		t.Run(map[bool]string{false: "legacy-rewrite", true: "preserved"}[strict], func(t *testing.T) {
			ctx := context.Background()
			if strict {
				ctx = withAnthropicProtocolPreservation(ctx)
			}
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil).WithContext(ctx)
			svc := &GatewayService{cfg: &config.Config{}, identityService: NewIdentityService(&stubIdentityCache{fingerprint: &Fingerprint{UserAgent: claude.DefaultUserAgent(), ClientID: "upstream-client"}})}
			account := &Account{ID: 9, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Extra: map[string]any{"account_uuid": "upstream-account"}}
			_, wire, err := svc.buildUpstreamRequest(ctx, c, account, body, "test-token", "oauth", "claude-opus-5-5", false, true)
			require.NoError(t, err)
			if strict {
				require.Equal(t, userID, gjson.GetBytes(wire, "metadata.user_id").String())
			} else {
				require.NotEqual(t, userID, gjson.GetBytes(wire, "metadata.user_id").String())
			}
		})
	}
}

func TestAnthropicProtocolValidationUsesEveryBetaHeader(t *testing.T) {
	body := []byte(`{"max_tokens":64,"thinking":{"type":"adaptive","block_binding":{"prefix_mismatch_behavior":"error"},"display":"updates"}}`)
	headers := http.Header{"Anthropic-Beta": {"other", claude.BetaThinkingBindingControls}, "anthropic-beta": {anthropicBetaThinkingDisplayUpdates}}
	require.NoError(t, anthropicRequestPolicy{}.validateAnthropicClientRequest(body, headers, false))
}

func TestAnthropicProtocolBillingSyncDoesNotRewriteCustomerBlocks(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tc := range []struct {
		name                     string
		strict, mimic, injection bool
	}{
		{"micro injected", true, true, true},
		{"micro injection disabled", true, true, false},
		{"micro native client", true, false, true},
		{"full legacy", false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetGatewayForwardingSettingsCacheForTest(t)
			t.Cleanup(func() { resetGatewayForwardingSettingsCacheForTest(t) })
			ctx := context.Background()
			if tc.strict {
				ctx = withAnthropicProtocolPreservation(ctx)
			}
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil).WithContext(ctx)
			enabled := "false"
			if tc.injection {
				enabled = "true"
			}
			cfg := &config.Config{}
			svc := &GatewayService{cfg: cfg, settingService: NewSettingService(&gatewayTTLSettingRepo{data: map[string]string{SettingKeyEnableClaudeOAuthSystemPromptInjection: enabled}}, cfg), identityService: NewIdentityService(&stubIdentityCache{fingerprint: &Fingerprint{UserAgent: claude.DefaultUserAgent(), ClientID: "upstream-client"}})}
			body := []byte(`{"model":"claude-opus-5-5","max_tokens":64,"system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=1.0.0.abc; cc_entrypoint=cli;"},{"type":"text","text":"x-anthropic-billing-header: cc_version=1.2.3.def; customer content"}],"messages":[{"role":"user","content":"OK"}]}`)
			account := &Account{ID: 10, Platform: PlatformAnthropic, Type: AccountTypeOAuth}
			req, wire, err := svc.buildUpstreamRequest(ctx, c, account, body, "test-token", "oauth", "claude-opus-5-5", false, tc.mimic)
			require.NoError(t, err)
			if tc.strict {
				require.Equal(t, gjson.GetBytes(body, "system.1").Raw, gjson.GetBytes(wire, "system.1").Raw)
				if tc.mimic && tc.injection {
					require.NotEqual(t, gjson.GetBytes(body, "system.0.text").Str, gjson.GetBytes(wire, "system.0.text").Str)
					require.Contains(t, gjson.GetBytes(wire, "system.0.text").Str, "cc_version="+ExtractCLIVersion(getHeaderRaw(req.Header, "user-agent")))
				} else {
					require.Equal(t, body, wire)
				}
			} else {
				require.NotEqual(t, gjson.GetBytes(body, "system.1.text").Str, gjson.GetBytes(wire, "system.1.text").Str)
			}
		})
	}
}

func TestValidateAnthropicMessagesTopLevelFields(t *testing.T) {
	validBody := []byte(`{
		"model":"claude-opus-5-5",
		"messages":[{"role":"user","content":"hi"}],
		"max_tokens":1024,
		"system":"sys",
		"stream":false,
		"temperature":0.5,
		"top_p":0.9,
		"top_k":40,
		"stop_sequences":["END"],
		"metadata":{"user_id":"u1"},
		"tools":[],
		"tool_choice":{"type":"auto"},
		"thinking":{"type":"adaptive"},
		"service_tier":"auto",
		"cache_control":{"type":"ephemeral"},
		"inference_geo":"us",
		"interface_geo":"us",
		"output_config":{"effort":"low"},
		"output_format":{"type":"json_schema"},
		"context_management":{"edits":[]},
		"mcp_servers":[],
		"container":"cnt_1",
		"speed":"standard",
		"betas":["interleaved-thinking-2025-05-14"],
		"fallbacks":"default",
		"fallback_credit_token":"tok",
		"thread":"thr_1",
		"diagnostics":{},
		"user_profile_id":"prof_1",
		"task_budget":{},
		"anthropic_version":"2023-06-01",
		"anthropic_beta":["a"],
		"provider":"anthropic"
	}`)
	require.NoError(t, ValidateAnthropicMessagesTopLevelFields(validBody))

	err := ValidateAnthropicMessagesTopLevelFields([]byte(`{"model":"claude-opus-5-5","max_tokens":64,"shared_space_id":"sp-123","messages":[{"role":"user","content":"hi"}]}`))
	require.EqualError(t, err, "shared_space_id: Extra inputs are not permitted")

	err = ValidateAnthropicMessagesTopLevelFields([]byte(`{"model":"claude-opus-5-5","max_tokens":64,"reasoning_effort":"high","messages":[{"role":"user","content":"hi"}]}`))
	require.EqualError(t, err, "reasoning_effort: Extra inputs are not permitted")

	// Empty top-level key must never bypass validation or short-circuit subsequent unknown keys.
	err = ValidateAnthropicMessagesTopLevelFields([]byte(`{"":"x","shared_space_id":"bad","model":"claude-opus-5-5","messages":[{"role":"user","content":"hi"}]}`))
	require.EqualError(t, err, ": Extra inputs are not permitted")

	err = ValidateAnthropicMessagesTopLevelFields([]byte(`{"model":"claude-opus-5-5" garbage`))
	require.ErrorContains(t, err, "valid JSON")

	err = ValidateAnthropicMessagesTopLevelFields([]byte(`[]`))
	require.ErrorContains(t, err, "JSON object")

	// Guard against panic when gin.Context has nil Request.
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	require.NotPanics(t, func() {
		EmitAnyTokenLocalValidationError(c, nil, "claude-opus-5-5", AnyTokenRequestMessages)
	})
}
