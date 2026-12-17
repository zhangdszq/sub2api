package service

import (
	"context"
	"encoding/hex"
	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func injectionRelayTestHeaders(secret, mode, path string, at time.Time) http.Header {
	ts := strconv.FormatInt(at.Unix(), 10)
	h := http.Header{}
	h.Set(AnyTokenClaudeInjectionModeHeader, mode)
	h.Set(AnyTokenClaudeInjectionTimestampHeader, ts)
	h.Set(AnyTokenClaudeInjectionSignatureHeader, hex.EncodeToString(claudeInjectionRelaySignature(secret, mode, ts, path)))
	return h
}

func TestClaudeInjectionRelayVerification(t *testing.T) {
	const secret = "test-relay-shared-secret"
	const path = "/v1/messages"
	t.Setenv(anyTokenBridgeTokenEnv, secret)
	now := time.Unix(1800000000, 0)
	for _, mode := range []string{"FULL", "MICRO", "ZERO"} {
		ctx := withVerifiedClaudeInjectionModeFromRelay(context.Background(), injectionRelayTestHeaders(secret, mode, path, now), path, now)
		got, ok := TrustedClaudeInjectionModeFromContext(ctx)
		require.True(t, ok)
		require.Equal(t, mode, got)
	}
	for _, tc := range []struct {
		name   string
		change func(http.Header)
		path   string
		at     time.Time
	}{
		{name: "forged", change: func(h http.Header) { h.Set(AnyTokenClaudeInjectionSignatureHeader, strings.Repeat("0", 64)) }},
		{name: "raw mode", change: func(h http.Header) { h.Del(AnyTokenClaudeInjectionSignatureHeader) }},
		{name: "tampered mode", change: func(h http.Header) { h.Set(AnyTokenClaudeInjectionModeHeader, "FULL") }},
		{name: "unsupported mode", change: func(h http.Header) { h.Set(AnyTokenClaudeInjectionModeHeader, "OFF") }},
		{name: "duplicate", change: func(h http.Header) { h.Add(AnyTokenClaudeInjectionModeHeader, "MICRO") }},
		{name: "duplicate case", change: func(h http.Header) { h[strings.ToLower(AnyTokenClaudeInjectionModeHeader)] = []string{"MICRO"} }},
		{name: "expired", at: now.Add(-3 * time.Minute)},
		{name: "future", at: now.Add(time.Minute)},
		{name: "wrong path", path: "/v1/messages/count_tokens"},
		{name: "noncanonical timestamp", change: func(h http.Header) { h.Set(AnyTokenClaudeInjectionTimestampHeader, "+1800000000") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			at := tc.at
			if at.IsZero() {
				at = now
			}
			checkPath := tc.path
			if checkPath == "" {
				checkPath = path
			}
			h := injectionRelayTestHeaders(secret, "MICRO", path, at)
			if tc.change != nil {
				tc.change(h)
			}
			ctx := withVerifiedClaudeInjectionModeFromRelay(context.Background(), h, checkPath, now)
			_, ok := TrustedClaudeInjectionModeFromContext(ctx)
			require.False(t, ok)
		})
	}
	t.Run("missing secret ignores assertion", func(t *testing.T) {
		t.Setenv(anyTokenBridgeTokenEnv, "")
		ctx := withVerifiedClaudeInjectionModeFromRelay(context.Background(), injectionRelayTestHeaders(secret, "MICRO", path, now), path, now)
		_, ok := TrustedClaudeInjectionModeFromContext(ctx)
		require.False(t, ok)
	})
}

func TestClaudeInjectionRelayHeaderScope(t *testing.T) {
	t.Setenv(anyTokenBridgeTokenEnv, "test-relay-shared-secret")
	svc := &GatewayService{}
	for _, a := range []*Account{nil, {Type: AccountTypeOAuth, Extra: map[string]any{"anytoken_relay_node_code": "relay"}}, {Type: AccountTypeAPIKey}} {
		req := httptest.NewRequest(http.MethodPost, "https://provider.example/v1/messages", nil)
		req.Header = injectionRelayTestHeaders("test-relay-shared-secret", "FULL", req.URL.Path, time.Now())
		req.Header[strings.ToLower(AnyTokenClaudeInjectionModeHeader)] = []string{"MICRO"}
		require.NoError(t, svc.applyClaudeInjectionModeRelayHeaders(context.Background(), a, req))
		for key := range req.Header {
			require.NotContains(t, strings.ToLower(key), "x-anytoken-claude-injection")
		}
	}
	t.Run("marked account cannot sign public upstream", func(t *testing.T) {
		a := &Account{Type: AccountTypeAPIKey, Credentials: map[string]any{"base_url": "https://api.anthropic.com"}, Extra: map[string]any{"anytoken_relay_node_code": "regional"}}
		req := httptest.NewRequest(http.MethodPost, "https://api.anthropic.com/v1/messages", nil)
		require.ErrorContains(t, svc.applyClaudeInjectionModeRelayHeaders(context.Background(), a, req), "public Anthropic")
		require.Empty(t, req.Header.Get(AnyTokenClaudeInjectionSignatureHeader))
		delete(a.Credentials, "base_url")
		require.ErrorContains(t, svc.applyClaudeInjectionModeRelayHeaders(context.Background(), a, req), "explicit relay base URL")
	})
	t.Run("missing relay secret fails closed", func(t *testing.T) {
		t.Setenv(anyTokenBridgeTokenEnv, "")
		req := httptest.NewRequest(http.MethodPost, "https://relay.example/v1/messages", nil)
		a := &Account{Type: AccountTypeAPIKey, Extra: map[string]any{"anytoken_relay_node_code": "regional"}}
		require.ErrorContains(t, svc.applyClaudeInjectionModeRelayHeaders(context.Background(), a, req), "ANYTOKEN_BRIDGE_TOKEN")
		require.Empty(t, req.Header.Get(AnyTokenClaudeInjectionSignatureHeader))
	})
}

func TestClaudeInjectionRelayRequestBuilders(t *testing.T) {
	t.Setenv(anyTokenBridgeTokenEnv, "test-relay-shared-secret")
	gin.SetMode(gin.TestMode)
	svc := &GatewayService{cfg: &config.Config{}}
	body := []byte(`{"model":"claude-sonnet-4-6","max_tokens":64,"messages":[{"role":"user","content":"hello"}]}`)
	builders := map[string]func(context.Context, *gin.Context, *Account) (*http.Request, error){
		"generation": func(ctx context.Context, c *gin.Context, a *Account) (*http.Request, error) {
			r, _, e := svc.buildUpstreamRequest(ctx, c, a, body, "test-key", "apikey", "claude-sonnet-4-6", false, false)
			return r, e
		},
		"generation passthrough": func(ctx context.Context, c *gin.Context, a *Account) (*http.Request, error) {
			r, _, e := svc.buildUpstreamRequestAnthropicAPIKeyPassthrough(ctx, c, a, body, "test-key")
			return r, e
		},
		"count": func(ctx context.Context, c *gin.Context, a *Account) (*http.Request, error) {
			r, _, e := svc.buildCountTokensRequest(ctx, c, a, body, "test-key", "apikey", "claude-sonnet-4-6", false)
			return r, e
		},
		"count passthrough": func(ctx context.Context, c *gin.Context, a *Account) (*http.Request, error) {
			return svc.buildCountTokensRequestAnthropicAPIKeyPassthrough(ctx, c, a, body, "test-key")
		},
	}
	for name, build := range builders {
		for _, mode := range []string{"FULL", "MICRO", "ZERO"} {
			t.Run(name+" "+mode, func(t *testing.T) {
				c, _ := gin.CreateTestContext(httptest.NewRecorder())
				c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
				c.Request.Header.Set(AnyTokenClaudeInjectionModeHeader, "forged")
				a := &Account{Platform: PlatformAnthropic, Type: AccountTypeAPIKey, Credentials: map[string]any{"base_url": "https://regional.example.com", "header_override_enabled": true, "header_overrides": map[string]any{AnyTokenClaudeInjectionModeHeader: "forged", AnyTokenClaudeInjectionSignatureHeader: "forged"}}, Extra: map[string]any{"anytoken_relay_node_code": "regional"}}
				ctx := context.WithValue(context.Background(), trustedClaudeInjectionModeContextKey{}, mode)
				req, err := build(ctx, c, a)
				require.NoError(t, err)
				verified := WithVerifiedClaudeInjectionModeFromRelay(context.Background(), req.Header, req.URL.Path)
				actual, ok := TrustedClaudeInjectionModeFromContext(verified)
				require.True(t, ok)
				require.Equal(t, mode, actual)
				delete(a.Extra, "anytoken_relay_node_code")
				req, err = build(ctx, c, a)
				require.NoError(t, err)
				require.Empty(t, getHeaderRaw(req.Header, AnyTokenClaudeInjectionModeHeader))
				require.Empty(t, getHeaderRaw(req.Header, AnyTokenClaudeInjectionSignatureHeader))
			})
		}
	}
}
