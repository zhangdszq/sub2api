package service

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/pkg/claude"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestMergeAnthropicBeta_DatedStemGiveWay(t *testing.T) {
	t.Run("baseline gives way in place to client date of same stem", func(t *testing.T) {
		got := mergeAnthropicBeta(
			[]string{
				claude.BetaClaudeCode,
				claude.BetaOAuth,
				claude.BetaMessageThreads,
				claude.BetaExtendedCacheTTL,
			},
			"message-threads-2026-12-01,dangerous-tool-use-2026-09-03",
		)
		require.Equal(t,
			"claude-code-20250219,oauth-2025-04-20,message-threads-2026-12-01,extended-cache-ttl-2025-04-11,dangerous-tool-use-2026-09-03",
			got,
		)
		require.False(t, containsBetaToken(got, claude.BetaMessageThreads))
	})

	t.Run("oauth beta never gives way", func(t *testing.T) {
		got := mergeAnthropicBeta(
			[]string{claude.BetaClaudeCode, claude.BetaOAuth},
			"oauth-2099-01-01",
		)
		require.Equal(t, "claude-code-20250219,oauth-2025-04-20,oauth-2099-01-01", got)
	})

	t.Run("client multiple dates of same stem are both preserved", func(t *testing.T) {
		got := mergeAnthropicBeta(
			[]string{claude.BetaOAuth, claude.BetaServerSideFallback},
			"server-side-fallback-2026-06-01,server-side-fallback-2026-07-01",
		)
		require.Equal(t, "oauth-2025-04-20,server-side-fallback-2026-07-01,server-side-fallback-2026-06-01", got)
	})

	t.Run("dropped client beta cannot displace baseline stem", func(t *testing.T) {
		got := mergeAnthropicBetaDropping(
			[]string{claude.BetaOAuth, claude.BetaMessageThreads},
			"message-threads-2026-12-01,fast-mode-2026-09-01,fallback-credit-2026-07-01",
			map[string]struct{}{
				"message-threads-2026-12-01": {},
				"fast-mode-*":                {},
				"fallback-credit-*":          {},
			},
		)
		require.Equal(t, "oauth-2025-04-20,message-threads-2026-08-12", got)
	})
}

func TestDefaultBetaPolicy_PrefixBlocksBillingBetasAndStripsSpeed(t *testing.T) {
	gin.SetMode(gin.TestMode)
	resetGatewayForwardingSettingsCacheForTest(t)
	t.Cleanup(func() { resetGatewayForwardingSettingsCacheForTest(t) })

	cfg := &config.Config{Gateway: config.GatewayConfig{MaxLineSize: defaultMaxLineSize}}
	settings := NewSettingService(&gatewayTTLSettingRepo{data: map[string]string{}}, cfg)
	account := &Account{
		ID:          501,
		Name:        "oauth-billing-guard",
		Platform:    PlatformAnthropic,
		Type:        AccountTypeOAuth,
		Credentials: map[string]any{"access_token": "oauth-token"},
		Status:      StatusActive,
		Schedulable: true,
	}

	for _, mode := range []string{ClaudeInjectionModeMicro, ClaudeInjectionModeFull} {
		t.Run(mode+"/smooth downgrade fast-mode and fallback-credit", func(t *testing.T) {
			upstream := &anthropicHTTPUpstreamRecorder{
				resp: &http.Response{
					StatusCode: 200,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"id":"msg_1","type":"message","role":"assistant","model":"claude-opus-5","content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":10,"output_tokens":2}}`)),
				},
			}
			svc := &GatewayService{
				cfg:                  cfg,
				responseHeaderFilter: compileResponseHeaderFilter(cfg),
				httpUpstream:         upstream,
				settingService:       settings,
				rateLimitService:     &RateLimitService{},
				deferredService:      &DeferredService{},
			}
			ctx := context.WithValue(context.Background(), trustedClaudeInjectionModeContextKey{}, mode)
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			body := `{"model":"claude-opus-5","max_tokens":64,"speed":"fast","messages":[{"role":"user","content":"hello"}]}`
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(body)).WithContext(ctx)
			// Send billing betas across multiple header lines to verify full multi-line reading.
			c.Request.Header.Add("Anthropic-Beta", "fast-mode-2026-09-01")
			c.Request.Header.Add("Anthropic-Beta", "fallback-credit-2026-07-01,dangerous-tool-use-2026-09-03")
			parsed, err := ParseGatewayRequest(NewRequestBodyRef([]byte(body)), PlatformAnthropic)
			require.NoError(t, err)

			result, err := svc.Forward(ctx, c, account, parsed)
			require.NoError(t, err)
			require.NotNil(t, result)
			require.Nil(t, result.ServiceTier, "downgraded fast request must not bill 2x fast tier")

			sentBeta := getHeaderRaw(upstream.lastReq.Header, "anthropic-beta")
			require.False(t, containsBetaPattern(sentBeta, "fast-mode-*"))
			require.False(t, containsBetaPattern(sentBeta, "fallback-credit-*"))
			require.True(t, containsBetaToken(sentBeta, "dangerous-tool-use-2026-09-03"))
			require.False(t, gjson.GetBytes(upstream.lastBody, "speed").Exists(), "non-standard speed must be stripped")
		})
	}

	t.Run("standard speed is preserved without fast-mode beta", func(t *testing.T) {
		body := []byte(`{"model":"claude-opus-5","speed":"standard","messages":[{"role":"user","content":"hi"}]}`)
		out, changed := stripDisallowedAnthropicSpeed(body, claude.BetaOAuth)
		require.False(t, changed)
		require.Equal(t, "standard", gjson.GetBytes(out, "speed").String())
	})

	t.Run("fast speed is preserved when fast-mode beta is authorized", func(t *testing.T) {
		body := []byte(`{"model":"claude-opus-5","speed":"fast","messages":[{"role":"user","content":"hi"}]}`)
		out, changed := stripDisallowedAnthropicSpeed(body, claude.BetaOAuth+",fast-mode-2026-02-01")
		require.False(t, changed)
		require.Equal(t, "fast", gjson.GetBytes(out, "speed").String())
	})

	t.Run("multi-line anthropic-beta cannot bypass block policy in FULL mode", func(t *testing.T) {
		blockSettings := NewSettingService(&gatewayTTLSettingRepo{data: map[string]string{
			SettingKeyBetaPolicySettings: `{"rules":[{"beta_token":"fallback-credit-*","action":"block","scope":"all","error_message":"credit fallback disabled"}]}`,
		}}, cfg)
		svc := &GatewayService{cfg: cfg, settingService: blockSettings}
		ctx := context.WithValue(context.Background(), trustedClaudeInjectionModeContextKey{}, ClaudeInjectionModeFull)
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		body := `{"model":"claude-opus-5","max_tokens":64,"messages":[{"role":"user","content":"hello"}]}`
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(body)).WithContext(ctx)
		c.Request.Header.Add("Anthropic-Beta", "interleaved-thinking-2025-05-14")
		c.Request.Header.Add("Anthropic-Beta", "fallback-credit-2026-07-01")
		parsed, err := ParseGatewayRequest(NewRequestBodyRef([]byte(body)), PlatformAnthropic)
		require.NoError(t, err)

		_, err = svc.Forward(ctx, c, account, parsed)
		var blocked *BetaBlockedError
		require.ErrorAs(t, err, &blocked)
		require.Contains(t, blocked.Message, "credit fallback disabled")
	})
}

func TestOAuthMimicHeadersAndRealCCPassthroughHeaders(t *testing.T) {
	gin.SetMode(gin.TestMode)
	resetGatewayForwardingSettingsCacheForTest(t)
	t.Cleanup(func() { resetGatewayForwardingSettingsCacheForTest(t) })

	cfg := &config.Config{Gateway: config.GatewayConfig{MaxLineSize: defaultMaxLineSize}}
	settings := NewSettingService(&gatewayTTLSettingRepo{data: map[string]string{}}, cfg)
	fpCache := &stubIdentityCache{
		fingerprint: &Fingerprint{
			ClientID:                "client-fp-1234",
			UserAgent:               claude.DefaultUserAgent(),
			StainlessLang:           "js",
			StainlessPackageVersion: "0.128.0",
			StainlessOS:             "Linux",
			StainlessArch:           "arm64",
			StainlessRuntime:        "node",
			StainlessRuntimeVersion: "v26.12.1",
		},
	}
	account := &Account{
		ID:          502,
		Name:        "oauth-headers",
		Platform:    PlatformAnthropic,
		Type:        AccountTypeOAuth,
		Credentials: map[string]any{"access_token": "oauth-token"},
		Extra:       map[string]any{"account_uuid": "11111111-2222-4333-8444-555555555555"},
		Status:      StatusActive,
		Schedulable: true,
	}

	t.Run("OAuth mimic emits consistent session_id, prompt_id, request-class, diagnostics", func(t *testing.T) {
		upstream := &anthropicHTTPUpstreamRecorder{
			resp: &http.Response{
				StatusCode: 200,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"id":"msg_1","type":"message","role":"assistant","model":"claude-sonnet-4-6","content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":10,"output_tokens":2}}`)),
			},
		}
		svc := &GatewayService{
			cfg:                  cfg,
			responseHeaderFilter: compileResponseHeaderFilter(cfg),
			httpUpstream:         upstream,
			settingService:       settings,
			identityService:      NewIdentityService(fpCache),
			rateLimitService:     &RateLimitService{},
			deferredService:      &DeferredService{},
		}
		ctx := context.WithValue(context.Background(), trustedClaudeInjectionModeContextKey{}, ClaudeInjectionModeMicro)
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		body := `{"model":"claude-sonnet-4-6","max_tokens":64,"system":"You are a pirate.","messages":[{"role":"user","content":"hello world"}]}`
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(body)).WithContext(ctx)
		c.Request.Header.Set("User-Agent", "my-custom-sdk/1.0")
		parsed, err := ParseGatewayRequest(NewRequestBodyRef([]byte(body)), PlatformAnthropic)
		require.NoError(t, err)

		_, err = svc.Forward(ctx, c, account, parsed)
		require.NoError(t, err)

		reqHeaders := upstream.lastReq.Header
		require.Equal(t, "0.128.0", getHeaderRaw(reqHeaders, "X-Stainless-Package-Version"))
		require.Equal(t, "v26.12.1", getHeaderRaw(reqHeaders, "X-Stainless-Runtime-Version"))
		require.Equal(t, "main", getHeaderRaw(reqHeaders, "x-claude-code-request-class"))
		require.Equal(t, "main", getHeaderRaw(reqHeaders, "x-claude-1p-request-class"))

		uid := gjson.GetBytes(upstream.lastBody, "metadata.user_id").String()
		parsedUID := ParseMetadataUserID(uid)
		require.NotNil(t, parsedUID)
		require.Equal(t, parsedUID.SessionID, getHeaderRaw(reqHeaders, "X-Claude-Code-Session-Id"))

		billingPromptID := extractBillingPromptID(upstream.lastBody)
		require.NotEmpty(t, billingPromptID)
		require.Equal(t, billingPromptID, getHeaderRaw(reqHeaders, "x-claude-code-prompt-id"))
		require.True(t, gjson.GetBytes(upstream.lastBody, "diagnostics").Exists())
		require.Equal(t, gjson.Null, gjson.GetBytes(upstream.lastBody, "diagnostics.previous_message_id").Type)
	})

	t.Run("real Claude Code passthrough preserves prompt-id and request-class headers", func(t *testing.T) {
		upstream := &anthropicHTTPUpstreamRecorder{
			resp: &http.Response{
				StatusCode: 200,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"id":"msg_2","type":"message","role":"assistant","model":"claude-sonnet-4-6","content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":10,"output_tokens":2}}`)),
			},
		}
		svc := &GatewayService{
			cfg:                  cfg,
			responseHeaderFilter: compileResponseHeaderFilter(cfg),
			httpUpstream:         upstream,
			settingService:       settings,
			rateLimitService:     &RateLimitService{},
			deferredService:      &DeferredService{},
		}
		ctx := context.Background()
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		body := `{"model":"claude-sonnet-4-6","max_tokens":64,"metadata":{"user_id":"user_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa_account_22222222-2222-4222-8222-222222222222_session_11111111-1111-4111-8111-111111111111"},"messages":[{"role":"user","content":"hi"}]}`
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(body)).WithContext(ctx)
		c.Request.Header.Set("User-Agent", "claude-cli/2.1.333 (external, cli)")
		c.Request.Header.Set("x-claude-code-prompt-id", "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")
		c.Request.Header.Set("x-claude-code-request-class", "main")
		c.Request.Header.Set("x-claude-1p-request-class", "main")
		parsed, err := ParseGatewayRequest(NewRequestBodyRef([]byte(body)), PlatformAnthropic)
		require.NoError(t, err)

		_, err = svc.Forward(ctx, c, account, parsed)
		require.NoError(t, err)

		require.Equal(t, "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", getHeaderRaw(upstream.lastReq.Header, "x-claude-code-prompt-id"))
		require.Equal(t, "main", getHeaderRaw(upstream.lastReq.Header, "x-claude-code-request-class"))
		require.Equal(t, "main", getHeaderRaw(upstream.lastReq.Header, "x-claude-1p-request-class"))
	})

	t.Run("non-UUID cc_prompt_id in client billing block is repeated verbatim in header", func(t *testing.T) {
		body := []byte(`{"system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=2.1.333.abc; cc_entrypoint=cli; cc_prompt_id=custom-non-uuid-id-42;"}],"messages":[{"role":"user","content":"hi"}]}`)
		require.Equal(t, "custom-non-uuid-id-42", resolveClaudePromptID(body, "sess-1", ""))
	})
}

func TestMicroSystemIdempotencyAndAgentSDKPrefixes(t *testing.T) {
	t.Run("idempotent for real billing + Agent SDK identity", func(t *testing.T) {
		body := []byte(`{"system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=2.1.337.abc; cc_entrypoint=sdk-ts;"},{"type":"text","text":"You are a Claude agent, built on Anthropic's Claude Agent SDK."},{"type":"text","text":"custom harness"}],"messages":[{"role":"user","content":"hi"}]}`)
		out := rewriteMinimalClaudeOAuthSystem(body, nil, "claude-sonnet-4-6")
		require.Equal(t, string(body), string(out))
	})

	t.Run("billing without identity inserts identity at system[1] keeping billing at system[0]", func(t *testing.T) {
		clientBilling := "x-anthropic-billing-header: cc_version=2.1.333.abc; cc_entrypoint=cli;"
		body := []byte(`{"system":[{"type":"text","text":"` + clientBilling + `"},{"type":"text","text":"custom harness"}],"messages":[{"role":"user","content":"hi"}]}`)
		out := rewriteMinimalClaudeOAuthSystem(body, nil, "claude-sonnet-4-6")
		blocks := gjson.GetBytes(out, "system").Array()
		require.Len(t, blocks, 3)
		require.Equal(t, clientBilling, blocks[0].Get("text").String())
		require.Equal(t, claudeCodeSystemPrompt, blocks[1].Get("text").String())
		require.Equal(t, "custom harness", blocks[2].Get("text").String())
	})

	t.Run("whitespace-only system string does not emit empty text block", func(t *testing.T) {
		body := []byte(`{"system":"   \t\n  ","messages":[{"role":"user","content":"hi"}]}`)
		out := rewriteMinimalClaudeOAuthSystem(body, nil, "claude-sonnet-4-6")
		blocks := gjson.GetBytes(out, "system").Array()
		require.Len(t, blocks, 2)
		require.True(t, strings.HasPrefix(blocks[0].Get("text").String(), "x-anthropic-billing-header:"))
		require.Equal(t, claudeCodeSystemPrompt, blocks[1].Get("text").String())
	})
}

func TestExtractFirstUserText_SkipsLeadingSystemReminder(t *testing.T) {
	withReminder := []byte(`{"messages":[{"role":"user","content":[{"type":"text","text":"<system-reminder>\nContext here\n</system-reminder>"},{"type":"text","text":"abcdefghijklmnopqrstuvwxyz"}]}]}`)
	plain := []byte(`{"messages":[{"role":"user","content":"abcdefghijklmnopqrstuvwxyz"}]}`)

	require.Equal(t, "abcdefghijklmnopqrstuvwxyz", extractFirstUserText(withReminder))
	require.Equal(t, computeClaudeCodeFingerprint(plain, "2.1.333"), computeClaudeCodeFingerprint(withReminder, "2.1.333"))
}

func TestMessageThreadsContinuationBehavior(t *testing.T) {
	t.Run("continue omits identity block and turn indices", func(t *testing.T) {
		body := []byte(`{"model":"claude-sonnet-4-6","thread":{"type":"continue","previous_message_id":"msg_prev_1"},"system":"client sys","messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"ok"}]}]}`)
		out := rewriteMinimalClaudeOAuthSystem(body, nil, "claude-sonnet-4-6")
		blocks := gjson.GetBytes(out, "system").Array()
		require.Len(t, blocks, 2)
		billing := blocks[0].Get("text").String()
		require.True(t, strings.HasPrefix(billing, "x-anthropic-billing-header:"))
		require.Contains(t, billing, "cc_prompt_id=")
		require.Contains(t, billing, "cc_turn_origin=human;")
		require.NotContains(t, billing, "cc_prompt_index=")
		require.NotContains(t, billing, "cc_turn_index=")
		require.Equal(t, "client sys", blocks[1].Get("text").String())
	})

	t.Run("continue derives session from previous_message_id and distinguishes repeated prompts", func(t *testing.T) {
		body1 := []byte(`{"thread":{"type":"continue","previous_message_id":"msg_prev_1"},"messages":[{"role":"user","content":"continue"}]}`)
		body2 := []byte(`{"thread":{"type":"continue","previous_message_id":"msg_prev_2"},"messages":[{"role":"user","content":"continue"}]}`)
		bodyNoPrev := []byte(`{"thread":{"type":"continue"},"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"ok"}]}]}`)

		s1 := deriveClaudeSessionIDForBody(1, "disc", body1, "")
		s1Again := deriveClaudeSessionIDForBody(1, "disc", body1, "")
		s2 := deriveClaudeSessionIDForBody(1, "disc", body2, "")
		require.Equal(t, s1, s1Again)
		require.NotEqual(t, s1, s2)

		sFresh1 := deriveClaudeSessionIDForBody(1, "disc", bodyNoPrev, "")
		sFresh2 := deriveClaudeSessionIDForBody(1, "disc", bodyNoPrev, "")
		require.NotEqual(t, sFresh1, sFresh2)

		// Even within the same client-provided session, repeated identical prompts on different
		// continuations must get distinct cc_prompt_ids.
		p1 := resolveClaudePromptID(body1, "fixed-session", "")
		p2 := resolveClaudePromptID(body2, "fixed-session", "")
		require.NotEqual(t, p1, p2)
	})

	t.Run("count_tokens does not inject diagnostics", func(t *testing.T) {
		body := []byte(`{"model":"claude-sonnet-4-6","messages":[{"role":"user","content":"hello"}]}`)
		out, _ := normalizeClaudeOAuthRequestBody(body, "claude-sonnet-4-6", claudeOAuthNormalizeOptions{
			preserveSystem:       true,
			preserveClientFields: true,
			injectDiagnostics:    false,
		})
		require.False(t, gjson.GetBytes(out, "diagnostics").Exists())
	})
}

func TestMessageThreads_ResponseMessageIDCaptureAndStickyKeys(t *testing.T) {
	gin.SetMode(gin.TestMode)

	t.Run("observer captures message id from non-stream and stream payloads", func(t *testing.T) {
		c1, _ := gin.CreateTestContext(httptest.NewRecorder())
		obs1 := beginUpstreamResponseModelObservation(c1)
		obs1.ObserveAnthropic([]byte(`{"id":"msg_nonstream_123","type":"message","model":"claude-opus-5-5","usage":{"input_tokens":10,"output_tokens":2}}`))
		require.Equal(t, "msg_nonstream_123", observedUpstreamResponseMessageID(c1))

		c2, _ := gin.CreateTestContext(httptest.NewRecorder())
		obs2 := beginUpstreamResponseModelObservation(c2)
		obs2.ObserveAnthropic([]byte(`{"type":"message_start","message":{"id":"msg_stream_456","type":"message","model":"claude-opus-5-5","usage":{"input_tokens":10,"output_tokens":1}}}`))
		obs2.ObserveAnthropic([]byte(`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hi"}}`))
		require.Equal(t, "msg_stream_456", observedUpstreamResponseMessageID(c2))
	})

	t.Run("Forward populates UpstreamResponseMessageID for OAuth and API key passthrough", func(t *testing.T) {
		cfg := &config.Config{Gateway: config.GatewayConfig{MaxLineSize: defaultMaxLineSize}}
		settings := NewSettingService(&gatewayTTLSettingRepo{data: map[string]string{}}, cfg)

		cases := []struct {
			name    string
			account *Account
			stream  bool
			resp    *http.Response
			wantID  string
		}{
			{
				name: "oauth non-stream",
				account: &Account{
					ID: 601, Name: "oauth-thread", Platform: PlatformAnthropic, Type: AccountTypeOAuth,
					Credentials: map[string]any{"access_token": "oauth-token"}, Status: StatusActive, Schedulable: true,
				},
				resp: &http.Response{
					StatusCode: 200,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"id":"msg_oauth_ns_1","type":"message","role":"assistant","model":"claude-opus-5-5","content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":10,"output_tokens":2}}`)),
				},
				wantID: "msg_oauth_ns_1",
			},
			{
				name: "oauth stream micro",
				account: &Account{
					ID: 602, Name: "oauth-thread-stream", Platform: PlatformAnthropic, Type: AccountTypeOAuth,
					Credentials: map[string]any{"access_token": "oauth-token"}, Status: StatusActive, Schedulable: true,
				},
				stream: true,
				resp: &http.Response{
					StatusCode: 200,
					Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
					Body: io.NopCloser(strings.NewReader(
						"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_oauth_sse_2\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-opus-5-5\",\"content\":[],\"usage\":{\"input_tokens\":10,\"output_tokens\":1}}}\n\n" +
							"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
					)),
				},
				wantID: "msg_oauth_sse_2",
			},
			{
				name: "apikey passthrough non-stream",
				account: &Account{
					ID: 603, Name: "apikey-relay", Platform: PlatformAnthropic, Type: AccountTypeAPIKey,
					Credentials: map[string]any{"api_key": "sk-ant-relay", "base_url": "https://api.anthropic.com"},
					Extra:       map[string]any{"anthropic_passthrough": true},
					Status:      StatusActive, Schedulable: true,
				},
				resp: &http.Response{
					StatusCode: 200,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(`{"id":"msg_relay_ns_3","type":"message","role":"assistant","model":"claude-opus-5-5","content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":10,"output_tokens":2}}`)),
				},
				wantID: "msg_relay_ns_3",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				upstream := &anthropicHTTPUpstreamRecorder{resp: tc.resp}
				svc := &GatewayService{
					cfg:                  cfg,
					responseHeaderFilter: compileResponseHeaderFilter(cfg),
					httpUpstream:         upstream,
					settingService:       settings,
					rateLimitService:     &RateLimitService{},
					deferredService:      &DeferredService{},
				}
				ctx := context.WithValue(context.Background(), trustedClaudeInjectionModeContextKey{}, ClaudeInjectionModeMicro)
				c, _ := gin.CreateTestContext(httptest.NewRecorder())
				body := `{"model":"claude-opus-5-5","max_tokens":64,"thread":{"type":"create"},"messages":[{"role":"user","content":"hi"}]}`
				if tc.stream {
					body = `{"model":"claude-opus-5-5","max_tokens":64,"stream":true,"thread":{"type":"create"},"messages":[{"role":"user","content":"hi"}]}`
				}
				c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(body)).WithContext(ctx)
				c.Request.Header.Set("Anthropic-Beta", claude.BetaMessageThreads)
				parsed, err := ParseGatewayRequest(NewRequestBodyRef([]byte(body)), PlatformAnthropic)
				require.NoError(t, err)

				res, err := svc.Forward(ctx, c, tc.account, parsed)
				require.NoError(t, err)
				require.NotNil(t, res)
				require.Equal(t, tc.wantID, res.UpstreamResponseMessageID)
			})
		}
	})

	t.Run("thread sticky keys isolate by apiKeyID and match create response to continue request", func(t *testing.T) {
		createReq, err := ParseGatewayRequest(NewRequestBodyRef([]byte(`{"model":"claude-opus-5-5","thread":{"type":"create"},"messages":[{"role":"user","content":"hi"}]}`)), PlatformAnthropic)
		require.NoError(t, err)
		createReq.SessionContext = &SessionContext{APIKeyID: 7}
		require.True(t, HasAnthropicThread(createReq))
		require.Empty(t, AnthropicThreadContinueStickyKey(createReq))

		contReq, err := ParseGatewayRequest(NewRequestBodyRef([]byte(`{"model":"claude-opus-5-5","thread":{"type":"continue","previous_message_id":"msg_abc_1"},"messages":[{"role":"user","content":"follow up"}]}`)), PlatformAnthropic)
		require.NoError(t, err)
		contReq.SessionContext = &SessionContext{APIKeyID: 7}
		require.True(t, HasAnthropicThread(contReq))

		keyFromCreateResp := AnthropicThreadMessageStickyKey(7, "msg_abc_1")
		keyFromContinueReq := AnthropicThreadContinueStickyKey(contReq)
		require.NotEmpty(t, keyFromCreateResp)
		require.Equal(t, keyFromCreateResp, keyFromContinueReq)

		// Different API key must never collide with another tenant's message id.
		require.NotEqual(t, keyFromCreateResp, AnthropicThreadMessageStickyKey(8, "msg_abc_1"))

		// Non-thread request returns false / empty.
		plainReq, err := ParseGatewayRequest(NewRequestBodyRef([]byte(`{"model":"claude-opus-5-5","messages":[{"role":"user","content":"hi"}]}`)), PlatformAnthropic)
		require.NoError(t, err)
		require.False(t, HasAnthropicThread(plainReq))
		require.Empty(t, AnthropicThreadContinueStickyKey(plainReq))
	})
}

func TestPostLaunchHardening_SessionUUIDNormalizationAndFullPassthroughSpendGuard(t *testing.T) {
	gin.SetMode(gin.TestMode)
	resetGatewayForwardingSettingsCacheForTest(t)
	t.Cleanup(func() { resetGatewayForwardingSettingsCacheForTest(t) })

	t.Run("deriveClaudeSessionIDForBody preserves UUID and hashes non-UUID headers to valid UUID", func(t *testing.T) {
		body := []byte(`{"messages":[{"role":"user","content":"hello"}]}`)
		validUUID := "550e8400-e29b-41d4-a716-446655440000"
		require.Equal(t, validUUID, deriveClaudeSessionIDForBody(1, "disc", body, validUUID))

		derived1 := deriveClaudeSessionIDForBody(1, "disc", body, "relay-pair-abc123")
		derived2 := deriveClaudeSessionIDForBody(1, "disc", body, "relay-pair-abc123")
		derivedOther := deriveClaudeSessionIDForBody(1, "disc", body, "relay-pair-def456")
		require.True(t, isValidHyphenatedUUID(derived1), "non-UUID header must normalize to valid hyphenated UUID")
		require.Equal(t, derived1, derived2)
		require.NotEqual(t, derived1, derivedOther)
	})

	t.Run("FULL mode APIKey passthrough enforces default BetaPolicy and strips fast speed", func(t *testing.T) {
		cfg := &config.Config{Gateway: config.GatewayConfig{MaxLineSize: defaultMaxLineSize}}
		settings := NewSettingService(&gatewayTTLSettingRepo{data: map[string]string{}}, cfg)
		upstream := &anthropicHTTPUpstreamRecorder{
			resp: &http.Response{
				StatusCode: 200,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"id":"msg_full_pt","type":"message","role":"assistant","model":"claude-opus-5-5","content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":10,"output_tokens":2}}`)),
			},
		}
		svc := &GatewayService{
			cfg:                  cfg,
			responseHeaderFilter: compileResponseHeaderFilter(cfg),
			httpUpstream:         upstream,
			settingService:       settings,
			rateLimitService:     &RateLimitService{},
			deferredService:      &DeferredService{},
		}
		account := &Account{
			ID: 701, Name: "apikey-full-pt", Platform: PlatformAnthropic, Type: AccountTypeAPIKey,
			Credentials: map[string]any{"api_key": "sk-ant-pt", "base_url": "https://api.anthropic.com"},
			Extra:       map[string]any{"anthropic_passthrough": true},
			Status:      StatusActive, Schedulable: true,
		}
		ctx := context.WithValue(context.Background(), trustedClaudeInjectionModeContextKey{}, ClaudeInjectionModeFull)
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		body := `{"model":"claude-opus-5-5","max_tokens":64,"speed":"fast","messages":[{"role":"user","content":"hi"}]}`
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(body)).WithContext(ctx)
		c.Request.Header.Add("Anthropic-Beta", "fast-mode-2026-09-01")
		c.Request.Header.Add("Anthropic-Beta", "fallback-credit-2026-07-01,interleaved-thinking-2025-05-14")
		parsed, err := ParseGatewayRequest(NewRequestBodyRef([]byte(body)), PlatformAnthropic)
		require.NoError(t, err)

		res, err := svc.Forward(ctx, c, account, parsed)
		require.NoError(t, err)
		require.NotNil(t, res)
		require.Nil(t, res.ServiceTier, "downgraded passthrough request must not bill fast tier")
		sentBeta := getHeaderRaw(upstream.lastReq.Header, "anthropic-beta")
		require.False(t, containsBetaPattern(sentBeta, "fast-mode-*"))
		require.False(t, containsBetaPattern(sentBeta, "fallback-credit-*"))
		require.True(t, containsBetaToken(sentBeta, "interleaved-thinking-2025-05-14"))
		require.False(t, gjson.GetBytes(upstream.lastBody, "speed").Exists())
	})
}

type stubClaudePrevReqCache struct {
	GatewayCache
	store map[string]string
}

func (c *stubClaudePrevReqCache) key(accountID int64, sessionID string) string {
	return strconv.FormatInt(accountID, 10) + ":" + sessionID
}

func (c *stubClaudePrevReqCache) GetClaudePrevRequestID(_ context.Context, accountID int64, sessionID string) (string, error) {
	return c.store[c.key(accountID, sessionID)], nil
}

func (c *stubClaudePrevReqCache) SetClaudePrevRequestID(_ context.Context, accountID int64, sessionID, requestID string, _ time.Duration) error {
	if c.store == nil {
		c.store = map[string]string{}
	}
	c.store[c.key(accountID, sessionID)] = requestID
	return nil
}

func (c *stubClaudePrevReqCache) DeleteClaudePrevRequestID(_ context.Context, accountID int64, sessionID string) error {
	delete(c.store, c.key(accountID, sessionID))
	return nil
}

func TestFloorClaudeCLIStainlessVersions(t *testing.T) {
	t.Run("stale cached package and runtime versions are floored even when UA already at floor", func(t *testing.T) {
		cache := &stubIdentityCache{fingerprint: &Fingerprint{
			UserAgent:               claude.DefaultUserAgent(),
			ClientID:                "cid-1",
			StainlessPackageVersion: "0.94.0",
			StainlessRuntime:        "node",
			StainlessRuntimeVersion: "v24.3.0",
			UpdatedAt:               time.Now().Unix(),
		}}
		svc := NewIdentityService(cache)
		fp, err := svc.GetOrCreateFingerprint(context.Background(), &Account{ID: 101}, http.Header{})
		require.NoError(t, err)
		require.Equal(t, defaultStainlessPackageVersionFloor, fp.StainlessPackageVersion)
		require.Equal(t, defaultStainlessRuntimeVersionFloor, fp.StainlessRuntimeVersion)
		require.Equal(t, 1, cache.setCalls)
	})

	t.Run("newer stainless versions and non-claude-cli products are preserved", func(t *testing.T) {
		newer := &Fingerprint{
			UserAgent:               claude.DefaultUserAgent(),
			StainlessPackageVersion: "0.140.2",
			StainlessRuntime:        "node",
			StainlessRuntimeVersion: "v27.1.0",
		}
		require.False(t, floorClaudeCLIStainlessVersions(newer))
		require.Equal(t, "0.140.2", newer.StainlessPackageVersion)
		require.Equal(t, "v27.1.0", newer.StainlessRuntimeVersion)

		other := &Fingerprint{
			UserAgent:               "opencode/1.0.0 (external, cli)",
			StainlessPackageVersion: "0.50.0",
			StainlessRuntime:        "node",
			StainlessRuntimeVersion: "v20.0.0",
		}
		require.False(t, floorClaudeCLIStainlessVersions(other))
		require.Equal(t, "0.50.0", other.StainlessPackageVersion)
		require.Equal(t, "v20.0.0", other.StainlessRuntimeVersion)
	})

	t.Run("first create floors old incoming stainless headers", func(t *testing.T) {
		cache := &stubIdentityCache{}
		svc := NewIdentityService(cache)
		h := http.Header{}
		h.Set("User-Agent", "claude-cli/2.1.100 (external, cli)")
		h.Set("X-Stainless-Package-Version", "0.70.0")
		h.Set("X-Stainless-Runtime", "node")
		h.Set("X-Stainless-Runtime-Version", "v22.11.0")
		fp, err := svc.GetOrCreateFingerprint(context.Background(), &Account{ID: 102}, h)
		require.NoError(t, err)
		require.Equal(t, defaultStainlessPackageVersionFloor, fp.StainlessPackageVersion)
		require.Equal(t, defaultStainlessRuntimeVersionFloor, fp.StainlessRuntimeVersion)
	})
}

func TestCountTokensMimicHeaderIsolationAndAllowlist(t *testing.T) {
	gin.SetMode(gin.TestMode)

	t.Run("count_tokens OAuth mimic skips third-party client headers", func(t *testing.T) {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages/count_tokens", nil)
		c.Request.Header.Set("x-stainless-helper-method", "stream")
		c.Request.Header.Set("x-stainless-lang", "python")
		c.Request.Header.Set("user-agent", "anthropic-python/0.40.0")

		account := &Account{ID: 801, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Status: StatusActive, Schedulable: true}
		svc := &GatewayService{cfg: &config.Config{}}
		body := []byte(`{"model":"claude-opus-5-5","messages":[{"role":"user","content":"hi"}]}`)
		req, _, err := svc.buildCountTokensRequest(context.Background(), c, account, body, "tok", "oauth", "claude-opus-5-5", true)
		require.NoError(t, err)
		require.Empty(t, getHeaderRaw(req.Header, "x-stainless-helper-method"))
		require.Equal(t, "js", getHeaderRaw(req.Header, "x-stainless-lang"))
		require.Contains(t, getHeaderRaw(req.Header, "user-agent"), "claude-cli/2.1.333")
	})

	t.Run("sanitizeCountTokensRequestBody applies strict allowlist including dotted unknown keys", func(t *testing.T) {
		raw := []byte(`{"model":"claude-opus-5-5","messages":[{"role":"user","content":"hi"}],"system":"sys","tools":[],"tool_choice":{"type":"auto"},"thinking":{"type":"adaptive"},"mcp_servers":[],"context_management":{"edits":[]},"cache_control":{"type":"ephemeral"},"output_config":{"effort":"low"},"max_tokens":1024,"stream":true,"temperature":0.5,"metadata":{"user_id":"u"},"diagnostics":{"previous_message_id":null},"fallbacks":"default","thread":{"type":"create"},"service_tier":"standard","bad.dotted":123}`)
		out := sanitizeCountTokensRequestBody(raw)
		for _, kept := range []string{"model", "messages", "system", "tools", "tool_choice", "thinking", "mcp_servers", "context_management", "cache_control", "output_config"} {
			require.True(t, gjson.GetBytes(out, kept).Exists(), "expected allowed field %s to be kept", kept)
		}
		for _, dropped := range []string{"max_tokens", "stream", "temperature", "metadata", "diagnostics", "fallbacks", "thread", "service_tier"} {
			require.False(t, gjson.GetBytes(out, dropped).Exists(), "expected disallowed field %s to be stripped", dropped)
		}
		require.NotContains(t, string(out), "bad.dotted")
	})
}

func TestMetadataUserIDEdgeCases(t *testing.T) {
	t.Run("MICRO injects user_id into empty metadata object but preserves explicit metadata fields", func(t *testing.T) {
		opts := claudeOAuthNormalizeOptions{
			preserveSystem:       true,
			preserveClientFields: true,
			injectMetadata:       true,
			metadataUserID:       `{"device_id":"abc","session_id":"11111111-1111-4111-8111-111111111111"}`,
		}
		outEmpty, _ := normalizeClaudeOAuthRequestBody(
			[]byte(`{"model":"claude-opus-5-5","max_tokens":64,"metadata":{},"messages":[{"role":"user","content":"hi"}]}`),
			"claude-opus-5-5", opts,
		)
		require.Equal(t, opts.metadataUserID, gjson.GetBytes(outEmpty, "metadata.user_id").String())

		outExplicit, _ := normalizeClaudeOAuthRequestBody(
			[]byte(`{"model":"claude-opus-5-5","max_tokens":64,"metadata":{"user_id":null,"custom":"retain"},"messages":[{"role":"user","content":"hi"}]}`),
			"claude-opus-5-5", opts,
		)
		require.Equal(t, gjson.Null, gjson.GetBytes(outExplicit, "metadata.user_id").Type)
		require.Equal(t, "retain", gjson.GetBytes(outExplicit, "metadata.custom").String())
	})

	t.Run("nil fingerprint fallback still formats modern JSON metadata.user_id without empty account_uuid", func(t *testing.T) {
		svc := &GatewayService{}
		account := &Account{ID: 802, Platform: PlatformAnthropic, Type: AccountTypeOAuth}
		parsed, err := ParseGatewayRequest(NewRequestBodyRef([]byte(`{"model":"claude-opus-5-5","messages":[{"role":"user","content":"hello"}]}`)), PlatformAnthropic)
		require.NoError(t, err)

		uid := svc.buildOAuthMetadataUserIDWithSessionHeader(parsed, account, nil, "")
		require.True(t, strings.HasPrefix(uid, "{"))
		require.NotContains(t, uid, `"account_uuid"`)
		parsedUID := ParseMetadataUserID(uid)
		require.NotNil(t, parsedUID)
		require.True(t, parsedUID.IsNewFormat)
		require.NotEmpty(t, parsedUID.DeviceID)
		require.True(t, isValidHyphenatedUUID(parsedUID.SessionID))
	})
}

func TestClaudePrevReqChainingEndToEnd(t *testing.T) {
	gin.SetMode(gin.TestMode)
	resetGatewayForwardingSettingsCacheForTest(t)
	t.Cleanup(func() { resetGatewayForwardingSettingsCacheForTest(t) })

	prevCache := &stubClaudePrevReqCache{store: map[string]string{}}
	cfg := &config.Config{Gateway: config.GatewayConfig{MaxLineSize: defaultMaxLineSize}}
	settings := NewSettingService(&gatewayTTLSettingRepo{data: map[string]string{}}, cfg)
	account := &Account{
		ID: 803, Platform: PlatformAnthropic, Type: AccountTypeOAuth,
		Credentials: map[string]any{"access_token": "tok"},
		Status:      StatusActive, Schedulable: true,
	}
	ctx := context.WithValue(context.Background(), trustedClaudeInjectionModeContextKey{}, ClaudeInjectionModeMicro)
	const sessUUID = "44444444-4444-4444-8444-444444444444"
	const okResp = `{"id":"msg_1","type":"message","role":"assistant","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":10,"output_tokens":2}}`

	callTurn := func(respReqID string) string {
		hdr := http.Header{"Content-Type": []string{"application/json"}}
		if respReqID != "" {
			hdr.Set("request-id", respReqID)
		}
		upstream := &anthropicHTTPUpstreamRecorder{resp: &http.Response{
			StatusCode: http.StatusOK,
			Header:     hdr,
			Body:       io.NopCloser(strings.NewReader(okResp)),
		}}
		svc := &GatewayService{
			cfg:              cfg,
			cache:            prevCache,
			httpUpstream:     upstream,
			settingService:   settings,
			rateLimitService: &RateLimitService{},
			deferredService:  &DeferredService{},
		}
		body := `{"model":"claude-opus-5-5","max_tokens":64,"messages":[{"role":"user","content":"hello world"}]}`
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(body)).WithContext(ctx)
		c.Request.Header.Set("X-Claude-Code-Session-Id", sessUUID)
		parsed, err := ParseGatewayRequest(NewRequestBodyRef([]byte(body)), PlatformAnthropic)
		require.NoError(t, err)
		_, err = svc.Forward(ctx, c, account, parsed)
		require.NoError(t, err)
		return gjson.GetBytes(upstream.lastBody, "system.0.text").String()
	}

	// Turn 1: fresh session has no cc_prev_req; response records req_turn1.
	b1 := callTurn("req_turn1")
	require.NotContains(t, b1, "cc_prev_req=")

	// count_tokens with different request-id must NOT overwrite req_turn1.
	ctUpstream := &anthropicHTTPUpstreamRecorder{resp: &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}, "request-id": []string{"req_count_should_not_chain"}},
		Body:       io.NopCloser(strings.NewReader(`{"input_tokens":10}`)),
	}}
	ctSvc := &GatewayService{cfg: cfg, cache: prevCache, httpUpstream: ctUpstream, settingService: settings, rateLimitService: &RateLimitService{}}
	ctC, _ := gin.CreateTestContext(httptest.NewRecorder())
	ctBody := `{"model":"claude-opus-5-5","messages":[{"role":"user","content":"hello world"}]}`
	ctC.Request = httptest.NewRequest(http.MethodPost, "/v1/messages/count_tokens", strings.NewReader(ctBody)).WithContext(ctx)
	ctC.Request.Header.Set("X-Claude-Code-Session-Id", sessUUID)
	ctParsed, err := ParseGatewayRequest(NewRequestBodyRef([]byte(ctBody)), PlatformAnthropic)
	require.NoError(t, err)
	require.NoError(t, ctSvc.ForwardCountTokens(ctx, ctC, account, ctParsed))

	// Turn 2: chains cc_prev_req=req_turn1; between cc_entrypoint and cc_prompt_id; response without request-id clears cache.
	b2 := callTurn("")
	require.Contains(t, b2, "cc_entrypoint=cli; cc_prev_req=req_turn1; cc_prompt_id=")

	// Turn 3: cache was cleared when Turn 2 had no request-id, so cc_prev_req is omitted rather than faked.
	b3 := callTurn("req_turn3; cc_entrypoint=evil")
	require.NotContains(t, b3, "cc_prev_req=")

	// Turn 4: Turn 3's malformed semicolon request-id must have been rejected/cleared and never injected.
	b4 := callTurn("req_turn4")
	require.NotContains(t, b4, "cc_prev_req=")
	require.NotContains(t, b4, "evil")
}

func TestFullModeThreadContinuationOmitsExpansionAndIdentity(t *testing.T) {
	body := []byte(`{"model":"claude-opus-5-5","thread":{"type":"continue","previous_message_id":"msg_prev_999"},"messages":[{"role":"user","content":"next step"}]}`)
	out := rewriteSystemForNonClaudeCodeWithPromptBlocksAndOptions(body, nil, "claude-opus-5-5", "", "", "55555555-5555-4555-8555-555555555555", "req_prev_999")
	sys := gjson.GetBytes(out, "system").Array()
	require.Len(t, sys, 1, "FULL mode thread continuation must emit billing block only")
	billing := sys[0].Get("text").String()
	require.Contains(t, billing, "cc_prev_req=req_prev_999;")
	require.Contains(t, billing, "cc_prompt_id=55555555-5555-4555-8555-555555555555;")
	require.NotContains(t, billing, "cc_prompt_index=")
	require.NotContains(t, string(out), claudeCodeSystemPrompt)
	require.NotContains(t, string(out), claudeCodeSystemPromptExpansion)
}
