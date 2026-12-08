//go:build unit

package service

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestGenerateSessionHash_ResponsesPromptCacheKey(t *testing.T) {
	t.Parallel()

	svc := &GatewayService{}
	ctxA := &SessionContext{ClientIP: "1.2.3.4", UserAgent: "audit/1.0", APIKeyID: 13}
	ctxB := &SessionContext{ClientIP: "1.2.3.4", UserAgent: "audit/1.0", APIKeyID: 99}

	cold := mustParseResponsesSessionHashRequest(t, `{"model":"claude-sonnet-5-5","prompt_cache_key":"pck-1","input":"Reply CACHE_A"}`, ctxA)
	changed := mustParseResponsesSessionHashRequest(t, `{"model":"claude-sonnet-5-5","prompt_cache_key":"pck-1","input":"Reply CACHE_B"}`, ctxA)
	otherTenant := mustParseResponsesSessionHashRequest(t, `{"model":"claude-sonnet-5-5","prompt_cache_key":"pck-1","input":"Reply CACHE_A"}`, ctxB)

	hCold := svc.GenerateSessionHash(cold)
	hChanged := svc.GenerateSessionHash(changed)
	hOther := svc.GenerateSessionHash(otherTenant)

	require.NotEmpty(t, hCold)
	require.Equal(t, hCold, hChanged, "same prompt_cache_key must stay sticky across changed input")
	require.NotEqual(t, hCold, hOther, "prompt_cache_key must be isolated per API key")

	// Explicit X-Session-Id still outranks prompt_cache_key.
	ctxExplicit := &SessionContext{ClientIP: "1.2.3.4", UserAgent: "audit/1.0", APIKeyID: 13, ExplicitSessionID: "explicit-sid"}
	withExplicit := mustParseResponsesSessionHashRequest(t, `{"model":"claude-sonnet-5-5","prompt_cache_key":"pck-1","input":"Reply CACHE_A"}`, ctxExplicit)
	require.NotEqual(t, hCold, svc.GenerateSessionHash(withExplicit))
}

func TestGenerateSessionHash_ResponsesCacheableInstructionsPrefixStaysStickyOnChangedSuffix(t *testing.T) {
	t.Parallel()

	svc := &GatewayService{}
	ctx := &SessionContext{ClientIP: "101.47.155.44", UserAgent: "llm-relay-audit/1.0", APIKeyID: 13}
	longPrefix := strings.Repeat("Shared enterprise rubric paragraph for caching. ", 40) // > 1024 bytes

	makeReq := func(input any) *ParsedRequest {
		raw, err := json.Marshal(map[string]any{
			"model":        "claude-sonnet-5-5",
			"instructions": longPrefix,
			"input":        input,
		})
		require.NoError(t, err)
		return mustParseResponsesSessionHashRequest(t, string(raw), ctx)
	}

	hCold := svc.GenerateSessionHash(makeReq([]map[string]any{
		{"role": "user", "content": "Reply with CACHE_A"},
	}))
	hRepeat := svc.GenerateSessionHash(makeReq([]map[string]any{
		{"role": "user", "content": "Reply with CACHE_A"},
	}))
	hAppend := svc.GenerateSessionHash(makeReq([]map[string]any{
		{"role": "user", "content": "Reply with CACHE_A"},
		{"role": "assistant", "content": "CACHE_A"},
		{"role": "user", "content": "Reply with CACHE_B"},
	}))
	hChangedSuffix := svc.GenerateSessionHash(makeReq([]map[string]any{
		{"role": "user", "content": "Reply with CACHE_B"},
	}))

	require.NotEmpty(t, hCold)
	require.Equal(t, hCold, hRepeat)
	require.Equal(t, hCold, hAppend)
	require.Equal(t, hCold, hChangedSuffix, "changed suffix with same cacheable instructions prefix must stay on same account")

	// Different API key must not collide on the same shared prefix.
	otherCtx := &SessionContext{ClientIP: "101.47.155.44", UserAgent: "llm-relay-audit/1.0", APIKeyID: 99}
	raw, _ := json.Marshal(map[string]any{"model": "claude-sonnet-5-5", "instructions": longPrefix, "input": "Reply with CACHE_A"})
	hOtherKey := svc.GenerateSessionHash(mustParseResponsesSessionHashRequest(t, string(raw), otherCtx))
	require.NotEqual(t, hCold, hOtherKey)
}

func TestGenerateSessionHash_ResponsesCacheableMultiBlockUserPrefixStaysStickyOnChangedSuffix(t *testing.T) {
	t.Parallel()

	svc := &GatewayService{}
	ctx := &SessionContext{ClientIP: "101.47.155.44", UserAgent: "llm-relay-audit/1.0", APIKeyID: 13}
	longPrefix := strings.Repeat("Large shared context block inside user message. ", 35)

	makeReq := func(suffix string) *ParsedRequest {
		raw, err := json.Marshal(map[string]any{
			"model": "claude-sonnet-5-5",
			"input": []map[string]any{
				{
					"role": "user",
					"content": []map[string]any{
						{"type": "input_text", "text": longPrefix},
						{"type": "input_text", "text": suffix},
					},
				},
			},
		})
		require.NoError(t, err)
		return mustParseResponsesSessionHashRequest(t, string(raw), ctx)
	}

	hA := svc.GenerateSessionHash(makeReq("Reply CACHE_A"))
	hB := svc.GenerateSessionHash(makeReq("Reply CACHE_B"))
	require.NotEmpty(t, hA)
	require.Equal(t, hA, hB)
}

func TestApplyResponsesAutoCacheBreakpoints_SmallPromptSkippedUnlessForced(t *testing.T) {
	t.Parallel()

	small := []byte(`{"model":"claude-sonnet-5-5","max_tokens":64,"messages":[{"role":"user","content":"hello"}]}`)
	require.Equal(t, string(small), string(applyResponsesAutoCacheBreakpoints(small, false)))

	forced := applyResponsesAutoCacheBreakpoints(small, true)
	require.Equal(t, "ephemeral", gjson.GetBytes(forced, "messages.0.content.0.cache_control.type").String())
	require.Equal(t, "hello", gjson.GetBytes(forced, "messages.0.content.0.text").String())
}

func TestApplyResponsesAutoCacheBreakpoints_SystemAndMessages(t *testing.T) {
	t.Parallel()

	longSys := strings.Repeat("System context block for Anthropic prompt caching. ", 30)
	body, err := json.Marshal(map[string]any{
		"model":      "claude-sonnet-5-5",
		"max_tokens": 64,
		"system":     longSys,
		"messages": []map[string]any{
			{"role": "user", "content": "Reply with CACHE_A"},
		},
	})
	require.NoError(t, err)

	out := enforceCacheControlLimit(applyResponsesAutoCacheBreakpoints(body, false))
	require.Equal(t, "ephemeral", gjson.GetBytes(out, "system.0.cache_control.type").String())
	require.Equal(t, longSys, gjson.GetBytes(out, "system.0.text").String())
	require.Equal(t, "ephemeral", gjson.GetBytes(out, "messages.0.content.0.cache_control.type").String())
}

func TestApplyResponsesAutoCacheBreakpoints_SingleUserMultiBlock(t *testing.T) {
	t.Parallel()

	longBlock := strings.Repeat("Shared large prefix block for single user message. ", 30)
	body, err := json.Marshal(map[string]any{
		"model":      "claude-sonnet-5-5",
		"max_tokens": 64,
		"messages": []map[string]any{
			{
				"role": "user",
				"content": []map[string]any{
					{"type": "text", "text": longBlock},
					{"type": "text", "text": "Reply with CACHE_A"},
				},
			},
		},
	})
	require.NoError(t, err)

	out := enforceCacheControlLimit(applyResponsesAutoCacheBreakpoints(body, false))
	require.Equal(t, "ephemeral", gjson.GetBytes(out, "messages.0.content.0.cache_control.type").String())
	require.Equal(t, "ephemeral", gjson.GetBytes(out, "messages.0.content.1.cache_control.type").String())
}

func TestApplyResponsesAutoCacheBreakpoints_SkipsThinkingAndRespectsLimit(t *testing.T) {
	t.Parallel()

	longSys := strings.Repeat("System rubric ", 80)
	body, err := json.Marshal(map[string]any{
		"model":      "claude-sonnet-5-5",
		"max_tokens": 64,
		"system": []map[string]any{
			{"type": "text", "text": "x-anthropic-billing-header: cc_version=2.1.0;"},
			{"type": "text", "text": longSys},
			{"type": "text", "text": "You are Claude Code, Anthropic's official CLI for Claude."},
		},
		"tools": []map[string]any{
			{"name": "lookup", "input_schema": map[string]any{"type": "object"}, "cache_control": map[string]any{"type": "ephemeral"}},
		},
		"messages": []map[string]any{
			{"role": "user", "content": "Turn 1"},
			{
				"role": "assistant",
				"content": []map[string]any{
					{"type": "thinking", "thinking": "hmm", "signature": "sig1"},
					{"type": "text", "text": "Answer 1"},
				},
			},
			{"role": "user", "content": "Turn 2"},
		},
	})
	require.NoError(t, err)

	out := enforceCacheControlLimit(applyResponsesAutoCacheBreakpoints(body, false))
	require.Equal(t, "ephemeral", gjson.GetBytes(out, "tools.0.cache_control.type").String())
	require.Equal(t, "ephemeral", gjson.GetBytes(out, "system.2.cache_control.type").String())
	require.False(t, gjson.GetBytes(out, "messages.1.content.0.cache_control").Exists(), "must never put cache_control on thinking block")
	require.Equal(t, "ephemeral", gjson.GetBytes(out, "messages.1.content.1.cache_control.type").String())
	require.Equal(t, "ephemeral", gjson.GetBytes(out, "messages.2.content.0.cache_control.type").String())
}

func TestApplyAnyTokenRelaySessionHeader_FallsBackToResponsesPromptCacheKey(t *testing.T) {
	t.Parallel()

	gin.SetMode(gin.TestMode)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	c.Set("api_key", &APIKey{ID: 13})
	setResponsesPromptCacheKeyForRelay(c, "pck-shared-01")

	relayAccount := &Account{
		ID:       34,
		Platform: PlatformAnthropic,
		Type:     AccountTypeAPIKey,
		Credentials: map[string]any{
			"api_key":  "sk-relay",
			"base_url": "http://127.0.0.1:18880",
		},
		Extra: map[string]any{
			"anytoken_relay_node_code": "us-worker-01",
		},
	}
	relayReq, err := http.NewRequest(http.MethodPost, "http://127.0.0.1:18880/v1/messages", nil)
	require.NoError(t, err)
	applyAnyTokenRelaySessionHeader(c, relayAccount, relayReq)
	require.Equal(t, DeriveAnyTokenRelaySessionID(13, "prompt-cache-key:pck-shared-01"), relayReq.Header.Get(ClientSessionIDHeader))

	directAccount := &Account{Type: AccountTypeOAuth}
	directReq, err := http.NewRequest(http.MethodPost, "https://api.anthropic.com/v1/messages", nil)
	require.NoError(t, err)
	applyAnyTokenRelaySessionHeader(c, directAccount, directReq)
	require.Empty(t, directReq.Header.Get(ClientSessionIDHeader), "must never leak prompt_cache_key header to direct Anthropic")
}

func TestGenerateSessionHash_ChatCompletionsCacheablePrefixAndPromptCacheKey(t *testing.T) {
	t.Parallel()

	svc := &GatewayService{}
	ctx := &SessionContext{ClientIP: "101.47.155.44", UserAgent: "openai-sdk/1.0", APIKeyID: 13}
	longSys := strings.Repeat("Shared Chat Completions system prompt prefix. ", 35)

	parseCC := func(payload map[string]any, sessionCtx *SessionContext) *ParsedRequest {
		raw, err := json.Marshal(payload)
		require.NoError(t, err)
		parsed, err := ParseGatewayRequest(NewRequestBodyRef(raw), "chat_completions")
		require.NoError(t, err)
		parsed.SessionContext = sessionCtx
		return parsed
	}

	hCold := svc.GenerateSessionHash(parseCC(map[string]any{
		"model": "claude-sonnet-5-5",
		"messages": []map[string]any{
			{"role": "system", "content": longSys},
			{"role": "user", "content": "Reply CACHE_A"},
		},
	}, ctx))
	hChanged := svc.GenerateSessionHash(parseCC(map[string]any{
		"model": "claude-sonnet-5-5",
		"messages": []map[string]any{
			{"role": "system", "content": longSys},
			{"role": "user", "content": "Reply CACHE_B"},
		},
	}, ctx))
	require.NotEmpty(t, hCold)
	require.Equal(t, hCold, hChanged, "chat_completions changed suffix with same large system prefix must stay sticky")

	// prompt_cache_key takes precedence over changing short messages and is isolated per API key.
	hPCK1 := svc.GenerateSessionHash(parseCC(map[string]any{
		"model":            "claude-sonnet-5-5",
		"prompt_cache_key": "cc-pck-1",
		"messages":         []map[string]any{{"role": "user", "content": "A"}},
	}, ctx))
	hPCK2 := svc.GenerateSessionHash(parseCC(map[string]any{
		"model":            "claude-sonnet-5-5",
		"prompt_cache_key": "cc-pck-1",
		"messages":         []map[string]any{{"role": "user", "content": "B"}},
	}, ctx))
	hPCKOtherKey := svc.GenerateSessionHash(parseCC(map[string]any{
		"model":            "claude-sonnet-5-5",
		"prompt_cache_key": "cc-pck-1",
		"messages":         []map[string]any{{"role": "user", "content": "A"}},
	}, &SessionContext{ClientIP: "101.47.155.44", UserAgent: "openai-sdk/1.0", APIKeyID: 99}))
	require.NotEmpty(t, hPCK1)
	require.Equal(t, hPCK1, hPCK2)
	require.NotEqual(t, hPCK1, hPCKOtherKey)
}

func TestForwardAsCompat_OmitsDefaultThinkingAndInjectsAutoCache(t *testing.T) {
	t.Parallel()
	gin.SetMode(gin.TestMode)
	longSys := strings.Repeat("Long shared system context for auto caching. ", 40)

	for _, isChat := range []bool{false, true} {
		name := "responses"
		if isChat {
			name = "chat_completions"
		}
		t.Run(name, func(t *testing.T) {
			var payload map[string]any
			if isChat {
				payload = map[string]any{
					"model": "claude-sonnet-5-5",
					"messages": []map[string]any{
						{"role": "system", "content": longSys},
						{"role": "user", "content": "Reply PROBE_OK"},
					},
				}
			} else {
				payload = map[string]any{
					"model":        "claude-sonnet-5-5",
					"instructions": longSys,
					"input":        []map[string]any{{"role": "user", "content": "Reply PROBE_OK"}},
				}
			}
			body, err := json.Marshal(payload)
			require.NoError(t, err)

			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/"+name, strings.NewReader(string(body)))
			upstream := &anthropicHTTPUpstreamRecorder{resp: &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
				Body:       io.NopCloser(strings.NewReader(namespaceToolAnthropicStream())),
			}}
			svc := &GatewayService{
				cfg:                 &config.Config{},
				httpUpstream:        upstream,
				tlsFPProfileService: &TLSFingerprintProfileService{},
			}
			account := &Account{
				ID:       1,
				Platform: PlatformAnthropic,
				Type:     AccountTypeAPIKey,
				Credentials: map[string]any{
					"api_key": "fixture-key",
				},
			}
			if isChat {
				_, err = svc.ForwardAsChatCompletions(context.Background(), c, account, body, nil)
			} else {
				_, err = svc.ForwardAsResponses(context.Background(), c, account, body, nil)
			}
			require.NoError(t, err)
			require.NotNil(t, upstream.lastBody)
			require.False(t, gjson.GetBytes(upstream.lastBody, "thinking").Exists(), "must not force thinking when reasoning effort is omitted")
			require.False(t, gjson.GetBytes(upstream.lastBody, "output_config").Exists(), "must not force output_config.effort when reasoning effort is omitted")
			require.Equal(t, "ephemeral", gjson.GetBytes(upstream.lastBody, "system.0.cache_control.type").String())
			require.Equal(t, "ephemeral", gjson.GetBytes(upstream.lastBody, "messages.0.content.0.cache_control.type").String())
		})
	}
}
