package service

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

func TestEnterpriseZeroModePreservesMicroAndFull(t *testing.T) {
	resetGatewayForwardingSettingsCacheForTest(t)
	repo := &gatewayTTLSettingRepo{data: map[string]string{}}
	settings := NewSettingService(repo, nil)
	svc := &GatewayService{settingService: settings}
	ctx := context.WithValue(context.Background(), ctxkey.UserID, int64(101))
	other := context.WithValue(context.Background(), ctxkey.UserID, int64(102))
	require.NoError(t, settings.SetClaudeOAuthInjectionModeForUser(ctx, 101, ClaudeInjectionModeZero))
	require.Equal(t, ClaudeInjectionModeZero, svc.claudeOAuthInjectionMode(ctx))
	require.Equal(t, ClaudeInjectionModeMicro, svc.claudeOAuthInjectionMode(other))
	require.True(t, svc.claudeOAuthMinimalSystemEnabled(ctx))

	raw := []byte(`{"model":"claude-opus-5-5","system":[{"type":"text","text":"client system","cache_control":{"type":"ephemeral","ttl":"1h"}}],"messages":[{"role":"user","content":"OK"}]}`)
	generated := svc.rewriteClaudeOAuthSystemForModeWithOptions(ctx, raw, nil, "claude-opus-5-5", true, "", "")
	blocks := gjson.GetBytes(generated, "system").Array()
	require.Len(t, blocks, 2)
	require.Contains(t, blocks[0].Get("text").String(), "x-anthropic-billing-header:")
	require.JSONEq(t, gjson.GetBytes(raw, "system.0").Raw, blocks[1].Raw)
	require.Equal(t, gjson.GetBytes(raw, "messages").Raw, gjson.GetBytes(generated, "messages").Raw)

	counted := svc.rewriteClaudeOAuthSystemForCountMode(ctx, raw, nil, "claude-opus-5-5", true)
	require.JSONEq(t, string(raw), string(counted))

	clientIdentity := []byte(`{"system":[{"type":"text","text":"You are Claude Code, Anthropic's official CLI for Claude."}],"messages":[{"role":"user","content":"OK"}]}`)
	preserved := svc.rewriteClaudeOAuthSystemForModeWithOptions(ctx, clientIdentity, nil, "claude-opus-5-5", true, "", "")
	require.Equal(t, claudeCodeSystemPrompt, gjson.GetBytes(preserved, "system.1.text").String())

	micro := svc.rewriteClaudeOAuthSystemForModeWithOptions(other, raw, nil, "claude-opus-5-5", true, "", "")
	require.Equal(t, claudeCodeSystemPrompt, gjson.GetBytes(micro, "system.1.text").String())
	require.NoError(t, settings.SetClaudeOAuthInjectionModeForUser(ctx, 101, ClaudeInjectionModeFull))
	require.False(t, svc.claudeOAuthMinimalSystemEnabled(ctx))
}

func TestEnterpriseZeroForwardAndCountWire(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, relay := range []bool{false, true} {
		name := "user"
		if relay {
			name = "verified relay"
		}
		t.Run(name, func(t *testing.T) {
			resetGatewayForwardingSettingsCacheForTest(t)
			cfg := &config.Config{Gateway: config.GatewayConfig{MaxLineSize: defaultMaxLineSize}}
			settings := NewSettingService(&gatewayTTLSettingRepo{data: map[string]string{claudeOAuthUserInjectionModeKey(42): ClaudeInjectionModeZero}}, cfg)
			raw := []byte(`{"model":"claude-opus-5-5","max_tokens":128,"system":[{"type":"text","text":"caller","cache_control":{"type":"ephemeral","ttl":"1h"}}],"messages":[{"role":"user","content":"hello"}]}`)
			account := &Account{ID: 402, Platform: PlatformAnthropic, Type: AccountTypeSetupToken, Concurrency: 1, Credentials: map[string]any{"access_token": "test-token"}, Status: StatusActive, Schedulable: true}
			ctx := context.WithValue(context.Background(), ctxkey.UserID, int64(42))
			if relay {
				t.Setenv(anyTokenBridgeTokenEnv, "secret-for-enterprise-zero")
				headers := injectionRelayTestHeaders("secret-for-enterprise-zero", ClaudeInjectionModeZero, "/v1/messages", time.Now())
				ctx = WithVerifiedClaudeInjectionModeFromRelay(context.Background(), headers, "/v1/messages")
				mode, ok := TrustedClaudeInjectionModeFromContext(ctx)
				require.True(t, ok)
				require.Equal(t, ClaudeInjectionModeZero, mode)
			}
			require.True(t, (&GatewayService{settingService: settings}).NativeAnthropicProtocolForUser(ctx))
			for _, count := range []bool{false, true} {
				input := raw
				response := `{"id":"msg_test","type":"message","role":"assistant","model":"claude-opus-5-5","content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":12,"output_tokens":1}}`
				path := "/v1/messages"
				if count {
					var err error
					input, err = sjson.DeleteBytes(input, "max_tokens")
					require.NoError(t, err)
					path += "/count_tokens"
					response = `{"input_tokens":12}`
				}
				requestCtx := ctx
				if relay {
					headers := injectionRelayTestHeaders("secret-for-enterprise-zero", ClaudeInjectionModeZero, path, time.Now())
					requestCtx = WithVerifiedClaudeInjectionModeFromRelay(context.Background(), headers, path)
				}
				upstream := &anthropicHTTPUpstreamRecorder{resp: &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(response))}}
				svc := &GatewayService{cfg: cfg, responseHeaderFilter: compileResponseHeaderFilter(cfg), httpUpstream: upstream, rateLimitService: &RateLimitService{}, deferredService: &DeferredService{}, settingService: settings}
				c, _ := gin.CreateTestContext(httptest.NewRecorder())
				c.Request = httptest.NewRequest(http.MethodPost, path, nil)
				c.Request.Header.Set("User-Agent", "test-client")
				parsed, err := ParseGatewayRequest(NewRequestBodyRef(input), PlatformAnthropic)
				require.NoError(t, err)
				if count {
					require.NoError(t, svc.ForwardCountTokens(requestCtx, c, account, parsed))
				} else {
					_, err = svc.Forward(requestCtx, c, account, parsed)
					require.NoError(t, err)
				}
				blocks := gjson.GetBytes(upstream.lastBody, "system").Array()
				if count {
					require.Len(t, blocks, 1)
				} else {
					require.Len(t, blocks, 2)
					require.Contains(t, blocks[0].Get("text").String(), "x-anthropic-billing-header:")
				}
				require.JSONEq(t, gjson.GetBytes(raw, "system.0").Raw, blocks[len(blocks)-1].Raw)
				require.Equal(t, gjson.GetBytes(raw, "messages").Raw, gjson.GetBytes(upstream.lastBody, "messages").Raw)
			}
		})
	}
}

func TestEnterpriseZeroCompatibilityBodyAndCatalog(t *testing.T) {
	gin.SetMode(gin.TestMode)
	resetGatewayForwardingSettingsCacheForTest(t)
	cfg := &config.Config{}
	settings := NewSettingService(&gatewayTTLSettingRepo{data: map[string]string{
		claudeOAuthUserInjectionModeKey(42):              ClaudeInjectionModeZero,
		SettingKeyEnableClaudeOAuthSystemPromptInjection: "true",
		SettingKeyRewriteMessageCacheControl:             "false",
	}}, cfg)
	svc := &GatewayService{cfg: cfg, settingService: settings}
	ctx := context.WithValue(context.Background(), ctxkey.UserID, int64(42))
	body := []byte(`{"model":"claude-opus-5-5","system":[{"type":"text","text":"client","cache_control":{"type":"ephemeral","ttl":"1h"}}],"messages":[{"role":"user","content":"hello"}]}`)
	system := []any{map[string]any{"type": "text", "text": "client", "cache_control": map[string]string{"type": "ephemeral", "ttl": "1h"}}}
	out := svc.applyClaudeCodeOAuthMimicryToBody(ctx, nil, &Account{Type: AccountTypeOAuth}, body, system, "claude-opus-5-5")
	blocks := gjson.GetBytes(out, "system").Array()
	require.Len(t, blocks, 2)
	require.Contains(t, blocks[0].Get("text").String(), "x-anthropic-billing-header:")
	require.JSONEq(t, gjson.GetBytes(body, "system.0").Raw, blocks[1].Raw)
	require.Equal(t, gjson.GetBytes(body, "messages").Raw, gjson.GetBytes(out, "messages").Raw)
	models := []string{"claude-opus-4-5-20251101", "claude-sonnet-5-5", "claude-sonnet-4-5-20250929"}
	require.Equal(t, []string{"claude-sonnet-5-5"}, svc.FilterClaudeModelsForInjectionMode(ctx, models))
}

func TestEnterpriseZeroRelaySignsPersistedUserMode(t *testing.T) {
	t.Setenv(anyTokenBridgeTokenEnv, "secret-for-enterprise-zero")
	settings := NewSettingService(&gatewayTTLSettingRepo{data: map[string]string{claudeOAuthUserInjectionModeKey(42): ClaudeInjectionModeZero}}, nil)
	svc := &GatewayService{settingService: settings}
	ctx := context.WithValue(context.Background(), ctxkey.UserID, int64(42))
	account := &Account{Type: AccountTypeAPIKey, Credentials: map[string]any{"base_url": "https://relay.example"}, Extra: map[string]any{"anytoken_relay_node_code": "regional"}}
	for _, path := range []string{"/v1/messages", "/v1/messages/count_tokens"} {
		req := httptest.NewRequest(http.MethodPost, "https://relay.example"+path, nil)
		require.NoError(t, svc.applyClaudeInjectionModeRelayHeaders(ctx, account, req))
		verified := WithVerifiedClaudeInjectionModeFromRelay(context.Background(), req.Header, path)
		mode, ok := TrustedClaudeInjectionModeFromContext(verified)
		require.True(t, ok)
		require.Equal(t, ClaudeInjectionModeZero, mode)
	}
}

func TestEnterpriseZeroModeSnapshotSurvivesConcurrentChange(t *testing.T) {
	resetGatewayForwardingSettingsCacheForTest(t)
	settings := NewSettingService(&gatewayTTLSettingRepo{data: map[string]string{}}, nil)
	svc := &GatewayService{settingService: settings}
	ctx := context.WithValue(context.Background(), ctxkey.UserID, int64(42))
	require.NoError(t, settings.SetClaudeOAuthInjectionModeForUser(ctx, 42, ClaudeInjectionModeZero))
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	requestCtx := svc.withClaudeInjectionModeSnapshot(ctx, c)
	require.Equal(t, ClaudeInjectionModeZero, svc.claudeOAuthInjectionMode(requestCtx))
	require.NoError(t, settings.SetClaudeOAuthInjectionModeForUser(ctx, 42, ClaudeInjectionModeFull))
	require.Equal(t, ClaudeInjectionModeFull, svc.claudeOAuthInjectionMode(ctx))
	require.Equal(t, ClaudeInjectionModeZero, svc.claudeOAuthInjectionMode(requestCtx))
	require.Equal(t, ClaudeInjectionModeZero, svc.claudeOAuthInjectionMode(c.Request.Context()))
	require.True(t, svc.claudeOAuthMinimalSystemEnabled(requestCtx))
	body := []byte(`{"messages":[{"role":"user","content":"OK"}]}`)
	out := svc.rewriteClaudeOAuthSystemForModeWithOptions(requestCtx, body, nil, "claude-opus-5-5", true, "", "")
	require.Len(t, gjson.GetBytes(out, "system").Array(), 1)
	require.Contains(t, gjson.GetBytes(out, "system.0.text").String(), "x-anthropic-billing-header:")

	// A verified relay assertion keeps precedence over an existing local snapshot.
	t.Setenv(anyTokenBridgeTokenEnv, "secret-for-enterprise-zero")
	headers := injectionRelayTestHeaders("secret-for-enterprise-zero", ClaudeInjectionModeMicro, "/v1/messages", time.Now())
	verified := WithVerifiedClaudeInjectionModeFromRelay(requestCtx, headers, "/v1/messages")
	require.Equal(t, ClaudeInjectionModeMicro, svc.claudeOAuthInjectionMode(verified))
	verifiedOldContext := WithVerifiedClaudeInjectionModeFromRelay(ctx, headers, "/v1/messages")
	require.Equal(t, ClaudeInjectionModeMicro, svc.claudeOAuthInjectionMode(svc.withClaudeInjectionModeSnapshot(verifiedOldContext, c)))
}

func TestEnterpriseZeroOpenAICompatibilityForward(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, endpoint := range []string{"chat", "responses"} {
		for _, streaming := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/stream=%t", endpoint, streaming), func(t *testing.T) {
				resetGatewayForwardingSettingsCacheForTest(t)
				cfg := &config.Config{Gateway: config.GatewayConfig{MaxLineSize: defaultMaxLineSize}}
				settings := NewSettingService(&gatewayTTLSettingRepo{data: map[string]string{
					claudeOAuthUserInjectionModeKey(42):  ClaudeInjectionModeZero,
					SettingKeyRewriteMessageCacheControl: "false",
				}}, cfg)
				upstream := &anthropicHTTPUpstreamRecorder{resp: &http.Response{
					StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"text/event-stream"}},
					Body: io.NopCloser(strings.NewReader(enterpriseZeroAnthropicStream())),
				}}
				svc := &GatewayService{cfg: cfg, settingService: settings, httpUpstream: upstream, responseHeaderFilter: compileResponseHeaderFilter(cfg), rateLimitService: &RateLimitService{}, deferredService: &DeferredService{}}
				account := &Account{ID: 402, Platform: PlatformAnthropic, Type: AccountTypeSetupToken, Concurrency: 1, Credentials: map[string]any{"access_token": "test-token"}, Status: StatusActive, Schedulable: true}
				ctx := context.WithValue(context.Background(), ctxkey.UserID, int64(42))
				w := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(w)
				path := "/v1/chat/completions"
				body := fmt.Appendf(nil, `{"model":"claude-opus-5-5","stream":%t,"messages":[{"role":"system","content":"caller system"},{"role":"user","content":"hello"}]}`, streaming)
				if endpoint == "responses" {
					path = "/v1/responses"
					body = fmt.Appendf(nil, `{"model":"claude-opus-5-5","stream":%t,"instructions":"caller system","input":"hello"}`, streaming)
				}
				c.Request = httptest.NewRequest(http.MethodPost, path, nil)
				var err error
				if endpoint == "responses" {
					_, err = svc.ForwardAsResponses(ctx, c, account, body, nil)
				} else {
					_, err = svc.ForwardAsChatCompletions(ctx, c, account, body, nil)
				}
				require.NoError(t, err)
				blocks := gjson.GetBytes(upstream.lastBody, "system").Array()
				require.Len(t, blocks, 2)
				require.Contains(t, blocks[0].Get("text").String(), "x-anthropic-billing-header:")
				require.Equal(t, "caller system", blocks[1].Get("text").String())
				require.NotContains(t, string(upstream.lastBody), claudeCodeSystemPrompt)
				require.Contains(t, w.Body.String(), "first")
				require.Contains(t, w.Body.String(), "second")
			})
		}
	}
}

func enterpriseZeroAnthropicStream() string {
	return strings.Join([]string{
		`event: message_start`,
		`data: {"type":"message_start","message":{"id":"msg_disc","type":"message","role":"assistant","content":[],"model":"claude-sonnet-4-6","usage":{"input_tokens":20,"cache_read_input_tokens":11,"cache_creation_input_tokens":4,"output_tokens":1}}}`, "",
		`event: content_block_start`,
		`data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`, "",
		`event: content_block_delta`,
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"first"}}`, "",
		`event: content_block_delta`,
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"second"}}`, "",
		`event: content_block_stop`,
		`data: {"type":"content_block_stop","index":0}`, "",
		`event: message_delta`,
		`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":42}}`, "",
		`event: message_stop`,
		`data: {"type":"message_stop"}`, "", "",
	}, "\n")
}

func TestEnterpriseZeroResponsesRetryUsesOriginalSnapshot(t *testing.T) {
	gin.SetMode(gin.TestMode)
	resetGatewayForwardingSettingsCacheForTest(t)
	cfg := &config.Config{Gateway: config.GatewayConfig{MaxLineSize: defaultMaxLineSize}}
	settings := NewSettingService(&gatewayTTLSettingRepo{data: map[string]string{claudeOAuthUserInjectionModeKey(42): ClaudeInjectionModeZero}}, cfg)
	upstream := &anthropicHTTPUpstreamRecorder{resp: &http.Response{StatusCode: 503, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"error":{"message":"retry"}}`))}}
	svc := &GatewayService{cfg: cfg, settingService: settings, httpUpstream: upstream, responseHeaderFilter: compileResponseHeaderFilter(cfg), deferredService: &DeferredService{}}
	account := &Account{ID: 402, Platform: PlatformAnthropic, Type: AccountTypeSetupToken, Concurrency: 1, Credentials: map[string]any{"access_token": "test-token"}, Status: StatusActive, Schedulable: true}
	ctx, cancel := context.WithCancel(context.WithValue(context.Background(), ctxkey.UserID, int64(42)))
	defer cancel()
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil).WithContext(ctx)
	body := []byte(`{"model":"claude-opus-5-5","instructions":"caller","input":"hello"}`)
	_, err := svc.ForwardAsResponses(ctx, c, account, body, nil)
	require.Error(t, err)
	require.NotContains(t, string(upstream.lastBody), claudeCodeSystemPrompt)
	require.NoError(t, settings.SetClaudeOAuthInjectionModeForUser(ctx, 42, ClaudeInjectionModeMicro))
	upstream.resp = &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(enterpriseZeroAnthropicStream()))}
	_, err = svc.ForwardAsResponses(ctx, c, account, body, nil)
	require.NoError(t, err)
	require.NotContains(t, string(upstream.lastBody), claudeCodeSystemPrompt)
	cancel()
	require.ErrorIs(t, c.Request.Context().Err(), context.Canceled)
}

func TestEnterpriseZeroModeStaleCacheOnSettingFailure(t *testing.T) {
	ctx := context.Background()
	repo := &claudeModeRepo{values: map[string]string{claudeOAuthUserInjectionModeKey(1): ClaudeInjectionModeZero, claudeOAuthUserInjectionModeKey(2): ClaudeInjectionModeFull}}
	svc := NewSettingService(repo, nil)
	require.Equal(t, ClaudeInjectionModeZero, svc.ClaudeOAuthInjectionModeForUser(ctx, 1))
	require.Equal(t, ClaudeInjectionModeFull, svc.ClaudeOAuthInjectionModeForUser(ctx, 2))
	svc.claudeUserModeMu.Lock()
	for _, id := range []int64{1, 2} {
		entry := svc.claudeUserModeCache[id]
		entry.expiresAt = time.Now().Add(-time.Second)
		svc.claudeUserModeCache[id] = entry
	}
	svc.claudeUserModeMu.Unlock()
	repo.getErr = fmt.Errorf("settings unavailable")
	require.Equal(t, ClaudeInjectionModeZero, svc.ClaudeOAuthInjectionModeForUser(ctx, 1))
	require.Equal(t, ClaudeInjectionModeMicro, svc.ClaudeOAuthInjectionModeForUser(ctx, 2))
	require.Equal(t, ClaudeInjectionModeMicro, svc.ClaudeOAuthInjectionModeForUser(ctx, 3))
	svc.claudeUserModeMu.Lock()
	entry := svc.claudeUserModeCache[1]
	require.WithinDuration(t, time.Now().Add(claudeUserModeErrorTTL), entry.expiresAt, time.Second)
	entry.expiresAt = time.Now().Add(-time.Second)
	svc.claudeUserModeCache[1] = entry
	svc.claudeUserModeMu.Unlock()
	repo.getErr = nil
	repo.values[claudeOAuthUserInjectionModeKey(1)] = ClaudeInjectionModeFull
	require.Equal(t, ClaudeInjectionModeFull, svc.ClaudeOAuthInjectionModeForUser(ctx, 1))
}
