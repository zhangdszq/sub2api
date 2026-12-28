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
	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestNativeAnthropicProtocolOwnership(t *testing.T) {
	gin.SetMode(gin.TestMode)
	svc := &GatewayService{}
	account := &Account{Platform: PlatformAnthropic, Type: AccountTypeOAuth}
	for _, tc := range []struct {
		name    string
		ctx     context.Context
		enabled bool
	}{
		{"unauthenticated", context.Background(), false},
		{"authenticated default micro", context.WithValue(context.Background(), ctxkey.UserID, int64(42)), true},
		{"trusted full", context.WithValue(context.Background(), trustedClaudeInjectionModeContextKey{}, ClaudeInjectionModeFull), false},
		{"trusted micro", context.WithValue(context.Background(), trustedClaudeInjectionModeContextKey{}, ClaudeInjectionModeMicro), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
			c.Request.Header.Set(AnyTokenClaudeInjectionModeHeader, ClaudeInjectionModeMicro)
			ctx := svc.nativeAnthropicProtocolContext(tc.ctx, c, account)
			require.Equal(t, tc.enabled, IsAnthropicProtocolPreserved(ctx))
			require.Equal(t, tc.enabled, IsAnthropicProtocolPreserved(c.Request.Context()))
		})
	}
	for _, typ := range []string{AccountTypeServiceAccount, AccountTypeBedrock} {
		ctx := context.WithValue(context.Background(), ctxkey.UserID, int64(42))
		require.False(t, IsAnthropicProtocolPreserved(svc.nativeAnthropicProtocolContext(ctx, nil, &Account{Platform: PlatformAnthropic, Type: typ})))
	}
}

func TestNativeAnthropicProtocolGenerationAndCount(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tc := range []struct {
		name, mode, body string
		count            bool
		status           int
		forwarded        bool
	}{
		{"micro missing generation budget", ClaudeInjectionModeMicro, `{"model":"claude-sonnet-4-6","messages":[{"role":"user","content":"hi"}]}`, false, 400, false},
		{"full compatibility budget", ClaudeInjectionModeFull, `{"model":"claude-sonnet-4-6","messages":[{"role":"user","content":"hi"}]}`, false, 200, true},
		{"micro counting needs no budget", ClaudeInjectionModeMicro, `{"model":"claude-sonnet-4-6","messages":[{"role":"user","content":"hi"}]}`, true, 200, true},
		{"micro explicit zero", ClaudeInjectionModeMicro, `{"model":"claude-sonnet-4-6","max_tokens":0,"messages":[{"role":"user","content":"hi"}]}`, false, 200, true},
		{"micro invalid temperature", ClaudeInjectionModeMicro, `{"model":"claude-opus-5-5","max_tokens":64,"temperature":-1,"messages":[{"role":"user","content":"hi"}]}`, false, 400, false},
		{"micro invalid metadata", ClaudeInjectionModeMicro, `{"model":"claude-opus-5-5","max_tokens":64,"metadata":{"user_id":{"wrong":"object"}},"messages":[{"role":"user","content":"hi"}]}`, false, 400, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetGatewayForwardingSettingsCacheForTest(t)
			t.Cleanup(func() { resetGatewayForwardingSettingsCacheForTest(t) })
			cfg := &config.Config{Gateway: config.GatewayConfig{MaxLineSize: defaultMaxLineSize}}
			response := `{"id":"msg_fixture","type":"message","role":"assistant","content":[],"stop_reason":"max_tokens","usage":{"input_tokens":50,"output_tokens":0}}`
			if tc.count {
				response = `{"input_tokens":50}`
			}
			upstream := &anthropicHTTPUpstreamRecorder{resp: &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(response))}}
			svc := &GatewayService{cfg: cfg, httpUpstream: upstream, settingService: NewSettingService(&gatewayTTLSettingRepo{data: map[string]string{}}, cfg), rateLimitService: &RateLimitService{}, deferredService: &DeferredService{}}
			account := &Account{ID: 42, Platform: PlatformAnthropic, Type: AccountTypeSetupToken, Credentials: map[string]any{"access_token": "fixture-only-token"}}
			ctx := context.WithValue(context.Background(), trustedClaudeInjectionModeContextKey{}, tc.mode)
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			path := "/v1/messages"
			if tc.count {
				path += "/count_tokens"
			}
			c.Request = httptest.NewRequest(http.MethodPost, path, strings.NewReader(tc.body)).WithContext(ctx)
			c.Request.Header.Set("anthropic-version", "2023-06-01")
			parsed, err := ParseGatewayRequest(NewRequestBodyRef([]byte(tc.body)), PlatformAnthropic)
			require.NoError(t, err)
			if tc.count {
				err = svc.ForwardCountTokens(ctx, c, account, parsed)
			} else {
				_, err = svc.Forward(ctx, c, account, parsed)
			}
			require.Equal(t, tc.status, w.Code, w.Body.String())
			if tc.status == 400 {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			require.Equal(t, tc.forwarded, upstream.lastReq != nil)
			if !tc.forwarded {
				return
			}
			budget := gjson.GetBytes(upstream.lastBody, "max_tokens")
			if tc.count {
				require.False(t, budget.Exists())
			} else if tc.mode == ClaudeInjectionModeFull {
				require.Equal(t, int64(128000), budget.Int())
			} else {
				require.True(t, budget.Exists())
				require.Zero(t, budget.Int())
			}
		})
	}
}

func TestNativeAnthropicProtocolKeepsClientCacheAndMetadata(t *testing.T) {
	gin.SetMode(gin.TestMode)
	resetGatewayForwardingSettingsCacheForTest(t)
	t.Cleanup(func() { resetGatewayForwardingSettingsCacheForTest(t) })
	cfg := &config.Config{Gateway: config.GatewayConfig{MaxLineSize: defaultMaxLineSize}}
	settings := NewSettingService(&gatewayTTLSettingRepo{data: map[string]string{
		SettingKeyEnableMetadataPassthrough:          "true",
		SettingKeyEnableAnthropicCacheTTL1hInjection: "true",
		SettingKeyRewriteMessageCacheControl:         "true",
		SettingKeyEnableClientDatelineNormalization:  "true",
	}}, cfg)
	response := `{"id":"msg_fixture","type":"message","role":"assistant","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":5,"output_tokens":1}}`
	body := `{"model":"claude-opus-5-5","max_tokens":64,"metadata":{"user_id":null,"custom":"retain"},"system":[{"type":"text","text":"Today’s date is 2026/12/07","cache_control":{"type":"ephemeral","ttl":"5m"}}],"tools":[{"name":"my_tool","description":"keep tool","input_schema":{"type":"object"}}],"messages":[{"role":"user","content":[{"type":"text","text":"hello","cache_control":{"type":"ephemeral","ttl":"5m"}}]}]}`
	upstream := &anthropicHTTPUpstreamRecorder{resp: &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(response))}}
	svc := &GatewayService{cfg: cfg, httpUpstream: upstream, settingService: settings, rateLimitService: &RateLimitService{}, deferredService: &DeferredService{}}
	account := &Account{ID: 42, Platform: PlatformAnthropic, Type: AccountTypeSetupToken, Credentials: map[string]any{"access_token": "fixture-only-token"}}
	ctx := context.WithValue(context.Background(), trustedClaudeInjectionModeContextKey{}, ClaudeInjectionModeMicro)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(body)).WithContext(ctx)
	parsed, err := ParseGatewayRequest(NewRequestBodyRef([]byte(body)), PlatformAnthropic)
	require.NoError(t, err)
	_, err = svc.Forward(ctx, c, account, parsed)
	require.NoError(t, err)
	for _, field := range []string{"metadata", "messages", "tools", "max_tokens"} {
		require.JSONEq(t, gjson.Get(body, field).Raw, gjson.GetBytes(upstream.lastBody, field).Raw, field)
	}
	sys := gjson.GetBytes(upstream.lastBody, "system").Array()
	require.Len(t, sys, 3)
	require.Contains(t, sys[0].Get("text").String(), "x-anthropic-billing-header")
	require.Contains(t, sys[1].Get("text").String(), "Claude Code")
	require.JSONEq(t, gjson.Get(body, "system.0").Raw, sys[2].Raw)
}

func TestContext1MNativeWindowAndBetaPolicy(t *testing.T) {
	for _, model := range []string{"claude-opus-5-5", "claude-haiku-5-5", "claude-sonnet-5-5"} {
		t.Run(model, func(t *testing.T) {
			upstream := &protocolFixtureUpstream{respond: func(r *http.Request, _ []byte) (*http.Response, error) {
				require.Equal(t, model == "claude-sonnet-5-5", containsBetaToken(anthropicClientBetaHeader(r.Header), claude.BetaContext1M))
				return protocolFixtureResponse(200, "application/json", `{"type":"message","content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":1,"output_tokens":1}}`), nil
			}}
			svc, account := newProtocolFixtureService(t, upstream)
			account.Type = AccountTypeOAuth
			content := "short"
			if model == "claude-haiku-5-5" {
				content = strings.Repeat("long prompt ", 100000) + "end-marker"
			}
			body := `{"model":"` + model + `","messages":[{"role":"user","content":"` + content + `"}],"max_tokens":64}`
			rec, err := protocolFixtureCall(t, svc, account, body, claude.BetaContext1M)
			if model == "claude-sonnet-5-5" || model == "claude-haiku-5-5" {
				require.NoError(t, err)
				require.Equal(t, 200, rec.Code)
				require.Len(t, upstream.bodies, 1)
				require.Equal(t, content, gjson.GetBytes(upstream.bodies[0], "messages.0.content").String())
				return
			}
			require.ErrorContains(t, err, "disabled by this channel")
			require.True(t, IsGatewayRequestValidationError(err))
			require.Empty(t, upstream.bodies)
		})
	}
}

func TestNativeAnthropicProtocolCountChecksEveryBetaHeader(t *testing.T) {
	gin.SetMode(gin.TestMode)
	resetGatewayForwardingSettingsCacheForTest(t)
	t.Cleanup(func() { resetGatewayForwardingSettingsCacheForTest(t) })
	cfg := &config.Config{}
	settings := NewSettingService(&gatewayTTLSettingRepo{data: map[string]string{
		SettingKeyBetaPolicySettings: `{"rules":[{"beta_token":"blocked-fixture-2099-01-01","action":"block","scope":"all","error_message":"fixture beta blocked"}]}`,
	}}, cfg)
	svc := &GatewayService{cfg: cfg, settingService: settings}
	ctx := context.WithValue(context.Background(), trustedClaudeInjectionModeContextKey{}, ClaudeInjectionModeMicro)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages/count_tokens", nil).WithContext(ctx)
	c.Request.Header.Add("Anthropic-Beta", "allowed-fixture-2099-01-01")
	c.Request.Header.Add("Anthropic-Beta", "blocked-fixture-2099-01-01")
	parsed, err := ParseGatewayRequest(NewRequestBodyRef([]byte(`{"model":"claude-sonnet-4-6","messages":[{"role":"user","content":"hello"}]}`)), PlatformAnthropic)
	require.NoError(t, err)
	// No upstream is configured: reaching it would fail this rejection test.
	err = svc.ForwardCountTokens(ctx, c, &Account{Platform: PlatformAnthropic, Type: AccountTypeOAuth}, parsed)
	var blocked *BetaBlockedError
	require.ErrorAs(t, err, &blocked)
	require.True(t, IsGatewayRequestValidationError(err))
	require.Equal(t, "false", rec.Result().Header.Get("X-Should-Retry"))
	require.Equal(t, 400, rec.Code)
	require.Contains(t, rec.Body.String(), "fixture beta blocked")
}

func TestNativeAnthropicProtocolValidationAfterKeepaliveUsesSSE(t *testing.T) {
	gin.SetMode(gin.TestMode)
	svc := &GatewayService{}
	ctx := context.WithValue(context.Background(), trustedClaudeInjectionModeContextKey{}, ClaudeInjectionModeMicro)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil).WithContext(ctx)
	c.Header("Content-Type", "text/event-stream")
	_, err := io.WriteString(c.Writer, "event: ping\ndata: {}\n\n")
	require.NoError(t, err)
	c.Writer.Flush()
	parsed, err := ParseGatewayRequest(NewRequestBodyRef([]byte(`{"model":"claude-sonnet-4-6","stream":true,"messages":[{"role":"user","content":"hello"}]}`)), PlatformAnthropic)
	require.NoError(t, err)
	_, err = svc.Forward(ctx, c, &Account{Platform: PlatformAnthropic, Type: AccountTypeOAuth}, parsed)
	require.Error(t, err)
	require.Equal(t, 200, rec.Code, "the flushed keepalive has already fixed the HTTP status")
	errorEvents := 0
	for _, line := range strings.Split(rec.Body.String(), "\n") {
		if strings.HasPrefix(line, "event:") && strings.TrimSpace(strings.TrimPrefix(line, "event:")) == "error" {
			errorEvents++
		}
	}
	require.Equal(t, 1, errorEvents)
	require.Contains(t, rec.Body.String(), "max_tokens")
	require.True(t, IsResponseCommitted(c))
}
