//go:build unit

package service

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/pkg/claude"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestClaude55MessagesCompatibility(t *testing.T) {
	const (
		haiku    = "claude-haiku-5-5"
		opus     = "claude-opus-5-5"
		enabled  = `"thinking":{"type":"enabled","budget_tokens":4096,"display":"omitted"}`
		disabled = `"thinking":{"type":"disabled"}`
	)
	for _, count := range []bool{false, true} {
		for _, tc := range []struct {
			name, model, fields, want string
			beta, allow               bool
		}{
			{"haiku", haiku, enabled, "adaptive", false, false},
			{"opus", opus, enabled, "adaptive", false, false},
			{"no_budget", opus, `"thinking":{"type":"enabled"}`, "adaptive", false, false},
			{"adaptive", haiku, `"thinking":{"type":"adaptive"}`, "adaptive", false, false},
			{"haiku_off", haiku, disabled, "disabled", false, false},
			{"opus_off", opus, disabled, "", false, false},
			{"invalid_budget", haiku, `"thinking":{"type":"enabled","budget_tokens":-1}`, "", false, false},
			{"old", "claude-haiku-4-5", enabled, "enabled", false, false},
			{"haiku_native_window", haiku, enabled, "adaptive", true, false},
			{"haiku_explicit_block", haiku, enabled, "", true, false},
			{"haiku_beta_allowed", haiku, enabled, "adaptive", true, true},
			{"sonnet_beta", "claude-sonnet-5", disabled, "disabled", true, false},
			{"force_tool", opus, enabled + `,"tool_choice":{"type":"any"}`, "", false, false},
		} {
			t.Run(fmt.Sprintf("%s/count=%v", tc.name, count), func(t *testing.T) {
				upstream := &protocolFixtureUpstream{respond: func(req *http.Request, body []byte) (*http.Response, error) {
					if tc.beta {
						header := anthropicClientBetaHeader(req.Header)
						require.True(t, containsBetaToken(header, "compact-2026-01-12"), header)
						require.Equal(t, tc.allow || tc.model != haiku, containsBetaToken(header, claude.BetaContext1M), header)
					}
					if count {
						return protocolFixtureResponse(200, "application/json", `{"input_tokens":12}`), nil
					}
					return protocolFixtureResponse(200, "application/json", fmt.Sprintf(`{"id":"msg_compat","type":"message","role":"assistant","model":%q,"content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":12,"output_tokens":4}}`, tc.model)), nil
				}}
				svc, account := newProtocolFixtureService(t, upstream)
				account.Type = AccountTypeOAuth
				settings := map[string]string{}
				if tc.name == "haiku_explicit_block" {
					settings[SettingKeyBetaPolicySettings] = `{"rules":[{"beta_token":"context-1m-*","action":"block","scope":"oauth","error_message":"context-1m-2025-08-07 blocked"}]}`
				} else if tc.allow {
					settings[SettingKeyBetaPolicySettings] = `{"rules":[]}`
				}
				svc.settingService = NewSettingService(&gatewayTTLSettingRepo{data: settings}, svc.cfg)
				path := "/v1/messages"
				fields := tc.fields
				if count {
					path += "/count_tokens"
				} else {
					fields += `,"max_tokens":8193`
				}
				raw := fmt.Sprintf(`{"model":%q,%s,"output_config":{"effort":"medium"},"messages":[{"role":"user","content":"hello"}]}`, tc.model, fields)
				ctx := context.WithValue(t.Context(), trustedClaudeInjectionModeContextKey{}, ClaudeInjectionModeZero)
				rec := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(rec)
				c.Request = httptest.NewRequest(http.MethodPost, path, strings.NewReader(raw)).WithContext(ctx)
				c.Request.Header.Set("Anthropic-Version", "2023-06-01")
				if tc.beta {
					c.Request.Header.Add("Anthropic-Beta", "compact-2026-01-12")
					c.Request.Header.Add("Anthropic-Beta", claude.BetaContext1M)
				}
				parsed, err := ParseGatewayRequest(NewRequestBodyRef([]byte(raw)), PlatformAnthropic)
				require.NoError(t, err)
				if count {
					err = svc.ForwardCountTokens(ctx, c, account, parsed)
				} else {
					_, err = svc.Forward(ctx, c, account, parsed)
				}
				if tc.beta {
					require.True(t, containsBetaToken(anthropicClientBetaHeader(c.Request.Header), claude.BetaContext1M))
				}
				if tc.want == "" {
					require.Error(t, err)
					require.True(t, IsGatewayRequestValidationError(err))
					require.Empty(t, upstream.bodies)
					// Messages delegates beta rejection to handleBetaPolicyError,
					// which also handles streams with committed response headers.
					if tc.beta && !count {
						var blocked *BetaBlockedError
						require.ErrorAs(t, err, &blocked)
						require.Contains(t, blocked.Message, claude.BetaContext1M)
						require.Empty(t, rec.Body.String())
						return
					}
					require.Equal(t, 400, rec.Code)
					require.Equal(t, "false", rec.Header().Get("X-Should-Retry"))
					if tc.beta {
						require.Contains(t, err.Error(), claude.BetaContext1M)
					}
					return
				}
				require.NoError(t, err)
				require.Len(t, upstream.bodies, 1)
				wire := upstream.bodies[0]
				require.Equal(t, tc.want, gjson.GetBytes(wire, "thinking.type").String())
				if tc.fields == enabled && tc.want == "adaptive" {
					require.Equal(t, raw, string(parsed.Body.Bytes()))
					require.False(t, gjson.GetBytes(wire, "thinking.budget_tokens").Exists())
					require.Equal(t, "omitted", gjson.GetBytes(wire, "thinking.display").String())
				}
				if tc.want == "enabled" {
					require.Equal(t, int64(4096), gjson.GetBytes(wire, "thinking.budget_tokens").Int())
				}
				require.JSONEq(t, gjson.Get(raw, "messages").Raw, gjson.GetBytes(wire, "messages").Raw)
				if !count {
					require.Equal(t, "medium", gjson.GetBytes(wire, "output_config.effort").String())
					require.Equal(t, int64(8193), gjson.GetBytes(wire, "max_tokens").Int())
				}
			})
		}
	}
}

func TestClaude55MessagesMappedAttempt(t *testing.T) {
	const body = `{"model":"alias","max_tokens":1536,"thinking":{"type":"enabled","budget_tokens":1024},"messages":[{"role":"user","content":"hello"}]}`
	parsed, err := ParseGatewayRequest(NewRequestBodyRef([]byte(body)), PlatformAnthropic)
	require.NoError(t, err)
	called := false
	parsed.OnUpstreamAccepted = func() { called = true }
	policy := anthropicRequestPolicy{}
	next, err := policy.prepareClaudeMessages(parsed, "claude-opus-5-5")
	require.NoError(t, err)
	require.NotSame(t, parsed, next)
	require.Equal(t, "alias", next.Model)
	require.NotNil(t, next.OnUpstreamAccepted)
	next.OnUpstreamAccepted()
	require.True(t, called)
	require.Equal(t, "adaptive", gjson.GetBytes(next.Body.Bytes(), "thinking.type").String())
	require.False(t, gjson.GetBytes(next.Body.Bytes(), "output_config.effort").Exists())
	retry, err := policy.prepareClaudeMessages(parsed, "claude-haiku-4-5")
	require.NoError(t, err)
	require.Equal(t, body, string(retry.Body.Bytes()))
}

func TestClaude55MessagesStream(t *testing.T) {
	const body = `{"model":"claude-haiku-5-5","stream":true,"max_tokens":2048,"thinking":{"type":"enabled","budget_tokens":1024},"messages":[{"role":"user","content":"hello"}]}`
	upstream := &protocolFixtureUpstream{respond: func(req *http.Request, body []byte) (*http.Response, error) {
		return protocolFixtureResponse(200, "text/event-stream", protocolFixtureSSE("claude-haiku-5-5", "ok", false, map[string]any{"input_tokens": 12})), nil
	}}
	svc, account := newProtocolFixtureService(t, upstream)
	account.Type = AccountTypeOAuth
	rec, err := protocolFixtureCall(t, svc, account, body, "")
	require.NoError(t, err)
	require.Equal(t, 200, rec.Code)
	require.Len(t, upstream.bodies, 1)
	sent := upstream.bodies[0]
	require.True(t, gjson.GetBytes(sent, "stream").Bool())
	require.Equal(t, int64(2048), gjson.GetBytes(sent, "max_tokens").Int())
	require.Equal(t, "adaptive", gjson.GetBytes(sent, "thinking.type").String())
	require.False(t, gjson.GetBytes(sent, "thinking.budget_tokens").Exists())
	require.False(t, gjson.GetBytes(sent, "output_config.effort").Exists())
}

func TestClaude55MessagesLegacyBetaScope(t *testing.T) {
	headers := http.Header{"Anthropic-Beta": {claude.BetaContext1M + ",compact-2026-01-12", claude.BetaContext1M}}
	drop := map[string]struct{}{"context-1m-*": {}}
	for _, model := range []string{"claude-haiku-4-5", "claude-opus-5-5", "claude-haiku-5-50"} {
		_, _, err := preservedAnthropicBeta(nil, model, headers, "", false, drop)
		require.ErrorContains(t, err, claude.BetaContext1M)
	}
	beta, _, err := preservedAnthropicBeta(nil, "claude-haiku-5-5", headers, claude.BetaContext1M, true, drop)
	require.NoError(t, err)
	require.Equal(t, "compact-2026-01-12", beta)
	drop["compact-2026-01-12"] = struct{}{}
	_, _, err = preservedAnthropicBeta(nil, "claude-haiku-5-5", headers, "", false, drop)
	require.ErrorContains(t, err, "compact-2026-01-12")
}

func TestClaude55MessagesMetadataAfterAdaptation(t *testing.T) {
	for _, supplied := range []bool{false, true} {
		upstream := &protocolFixtureUpstream{respond: func(req *http.Request, body []byte) (*http.Response, error) {
			return protocolFixtureResponse(200, "application/json", `{"type":"message","content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":1,"output_tokens":1}}`), nil
		}}
		svc, account := newProtocolFixtureService(t, upstream)
		svc.settingService = metadataPrivacyTestSettings(t, false)
		svc.identityService = NewIdentityService(&stubIdentityCache{})
		account.Type = AccountTypeOAuth
		raw := `{"model":"claude-haiku-5-5","max_tokens":2048,"thinking":{"type":"enabled","budget_tokens":1024},"messages":[{"role":"user","content":"hello"}]`
		if supplied {
			raw += `,"metadata":{"user_id":"private-customer-device"}`
		}
		_, err := protocolFixtureCall(t, svc, account, raw+"}", "")
		require.NoError(t, err)
		require.Len(t, upstream.bodies, 1)
		sent := upstream.bodies[0]
		require.Equal(t, "adaptive", gjson.GetBytes(sent, "thinking.type").String())
		require.NotContains(t, string(sent), "private-customer-device")
		require.Equal(t, !supplied, gjson.GetBytes(sent, "metadata.user_id").Exists())
	}
}

func TestClaude55MessagesAPIKeyNativeContext(t *testing.T) {
	for _, mode := range []string{ClaudeInjectionModeFull, ClaudeInjectionModeMicro, ClaudeInjectionModeZero} {
		for _, passthrough := range []bool{false, true} {
			for _, count := range []bool{false, true} {
				for _, block := range []bool{false, true} {
					t.Run(fmt.Sprintf("%s/passthrough=%v/count=%v/block=%v", mode, passthrough, count, block), func(t *testing.T) {
						upstream := &protocolFixtureUpstream{respond: func(req *http.Request, body []byte) (*http.Response, error) {
							require.Empty(t, anthropicProtocolHeaderValues(req.Header, "anthropic-beta"), "no empty header or stale 1M beta")
							require.Equal(t, "claude-haiku-5-5", gjson.GetBytes(body, "model").String())
							require.Equal(t, "adaptive", gjson.GetBytes(body, "thinking.type").String())
							require.False(t, gjson.GetBytes(body, "thinking.budget_tokens").Exists())
							if count {
								return protocolFixtureResponse(200, "application/json", `{"input_tokens":12}`), nil
							}
							require.Equal(t, int64(64), gjson.GetBytes(body, "max_tokens").Int())
							return protocolFixtureResponse(200, "application/json", `{"id":"msg_fixture","type":"message","role":"assistant","model":"claude-haiku-5-5","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":12,"output_tokens":4}}`), nil
						}}
						svc, account := newProtocolFixtureService(t, upstream)
						account.Type = AccountTypeAPIKey
						account.Credentials = map[string]any{"api_key": "fixture", "model_mapping": map[string]any{"public-model": "claude-haiku-5-5"}}
						account.Extra = map[string]any{"anthropic_passthrough": passthrough}
						settings := map[string]string{}
						if block {
							settings[SettingKeyBetaPolicySettings] = `{"rules":[{"beta_token":"context-1m-*","action":"block","scope":"all","error_message":"blocked by test policy"}]}`
						}
						svc.settingService = NewSettingService(&gatewayTTLSettingRepo{data: settings}, svc.cfg)
						path := "/v1/messages"
						raw := `{"model":"public-model","thinking":{"type":"enabled","budget_tokens":1024},"messages":[{"role":"user","content":"hello"}]`
						if count {
							path += "/count_tokens"
						} else {
							raw += `,"max_tokens":64`
						}
						raw += "}"
						ctx := context.WithValue(t.Context(), trustedClaudeInjectionModeContextKey{}, mode)
						c, _ := gin.CreateTestContext(httptest.NewRecorder())
						c.Request = httptest.NewRequest(http.MethodPost, path, strings.NewReader(raw)).WithContext(ctx)
						c.Request.Header.Set("Anthropic-Beta", claude.BetaContext1M)
						parsed, err := ParseGatewayRequest(NewRequestBodyRef([]byte(raw)), PlatformAnthropic)
						require.NoError(t, err)
						var result *ForwardResult
						if count {
							err = svc.ForwardCountTokens(ctx, c, account, parsed)
						} else {
							result, err = svc.Forward(ctx, c, account, parsed)
						}
						if block {
							require.ErrorContains(t, err, "blocked by test policy")
							require.True(t, IsGatewayRequestValidationError(err))
							require.Empty(t, upstream.bodies)
							return
						}
						require.NoError(t, err)
						require.Len(t, upstream.bodies, 1)
						require.Equal(t, raw, string(parsed.Body.Bytes()))
						if !count {
							require.NotNil(t, result)
							require.Equal(t, HashUsageRequestPayload(upstream.bodies[0]), result.ForwardedPayloadHash)
						}
					})
				}
			}
		}
	}
}

func TestClaude55MessagesBudgetAndVertexDates(t *testing.T) {
	for _, model := range []string{"claude-opus-5-5@20261007", "claude-haiku-5-5@20261007"} {
		for _, budget := range []string{"1024", "0", "1.5", `"1024"`, "null", `1024,"budget_tokens":4096`} {
			raw := `{"model":"alias","thinking":{"type":"enabled","budget_tokens":` + budget + `},"messages":[]}`
			parsed, err := ParseGatewayRequest(NewRequestBodyRef([]byte(raw)), PlatformAnthropic)
			require.NoError(t, err)
			next, err := (anthropicRequestPolicy{}).prepareClaudeMessages(parsed, model)
			if budget != "1024" {
				require.Error(t, err, budget)
				continue
			}
			require.NoError(t, err)
			require.Equal(t, "adaptive", gjson.GetBytes(next.Body.Bytes(), "thinking.type").String())
		}
	}
}
