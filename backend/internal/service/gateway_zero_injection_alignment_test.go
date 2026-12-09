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
	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

func TestOAuthSystemAlignmentPreservesClientContent(t *testing.T) {
	for _, system := range []string{
		`null`, `""`, `"   "`, `[]`, `"  Keep whitespace\nYou are OpenCode, the best coding agent on the planet.  "`,
		`[{"type":"text","text":"prefix","cache_control":{"type":"ephemeral","ttl":"1h"}},{"type":"text","text":"tail","cache_control":{"type":"ephemeral","ttl":"5m"}}]`,
		`"You are Claude Code, Anthropic's official CLI for Claude."`,
	} {
		t.Run(system, func(t *testing.T) {
			body := []byte(`{"model":"claude-sonnet-4-6","system":` + system + `,"messages":[{"role":"user","content":"hello"},{"role":"assistant","content":"previous answer"},{"role":"user","content":"continue"}]}`)
			out := rewriteMinimalClaudeOAuthSystem(body, nil, "claude-sonnet-4-6")
			var valid any
			require.NoError(t, json.Unmarshal(out, &valid))
			require.Equal(t, gjson.GetBytes(body, "messages").Raw, gjson.GetBytes(out, "messages").Raw)
			original := gjson.Parse(system)
			blocks := gjson.GetBytes(out, "system").Array()
			n := 0
			clientIsIdentity := false
			if original.IsArray() {
				n = len(original.Array())
			} else if original.Type == gjson.String && strings.TrimSpace(original.String()) != "" {
				n = 1
				clientIsIdentity = isClaudeCodeIdentityBlockText(original.String())
			}
			expectedLen := 2 + n
			if clientIsIdentity {
				// Idempotent: client already provided identity, so only billing is prepended.
				expectedLen = 1 + n
			}
			require.Len(t, blocks, expectedLen)
			require.True(t, strings.HasPrefix(blocks[0].Get("text").String(), "x-anthropic-billing-header:"))
			require.Equal(t, claudeCodeSystemPrompt, blocks[1].Get("text").String())
			require.False(t, blocks[0].Get("cache_control").Exists())
			require.False(t, blocks[1].Get("cache_control").Exists())
			if original.IsArray() {
				for i, block := range original.Array() {
					require.JSONEq(t, block.Raw, blocks[i+2].Raw)
				}
			} else if n == 1 && !clientIsIdentity {
				require.Equal(t, original.String(), blocks[2].Get("text").String())
			}
		})
	}
}

func TestOAuthSystemAlignmentKeepsCacheBoundariesAcrossTurns(t *testing.T) {
	prefix := strings.Repeat("Long client instruction. ", 250)
	for _, tt := range []struct {
		name                    string
		cachePrefix, appendTail bool
	}{
		{"cold", true, false}, {"moved", false, true}, {"keep old", true, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			first := map[string]any{"type": "text", "text": prefix}
			if tt.cachePrefix {
				first["cache_control"] = map[string]string{"type": "ephemeral", "ttl": "1h"}
			}
			blocks := []any{first}
			if tt.appendTail {
				blocks = append(blocks, map[string]any{"type": "text", "text": "tail", "cache_control": map[string]string{"type": "ephemeral", "ttl": "5m"}})
			}
			raw, err := json.Marshal(map[string]any{"system": blocks, "messages": []any{map[string]string{"role": "user", "content": "next"}}})
			require.NoError(t, err)
			out := rewriteMinimalClaudeOAuthSystem(raw, blocks, "")
			outBlocks := gjson.GetBytes(out, "system").Array()
			require.Len(t, outBlocks, len(blocks)+2)
			require.True(t, strings.HasPrefix(outBlocks[0].Get("text").String(), "x-anthropic-billing-header:"))
			require.Equal(t, claudeCodeSystemPrompt, outBlocks[1].Get("text").String())
			for i, block := range gjson.GetBytes(raw, "system").Array() {
				require.JSONEq(t, block.Raw, outBlocks[i+2].Raw)
			}
			require.Equal(t, gjson.GetBytes(raw, "messages").Raw, gjson.GetBytes(out, "messages").Raw)
		})
	}
}

func TestOAuthSystemAlignmentSeparateSystemArgument(t *testing.T) {
	body := []byte(`{"messages":[{"role":"user","content":"hello"}]}`)
	for _, system := range []any{"client", json.RawMessage(`"client"`), []any{map[string]any{"type": "text", "text": "client"}}} {
		out := rewriteMinimalClaudeOAuthSystem(body, system, "")
		require.Equal(t, claudeCodeSystemPrompt, gjson.GetBytes(out, "system.1.text").String())
		require.Equal(t, "client", gjson.GetBytes(out, "system.2.text").String())
		require.Equal(t, gjson.GetBytes(body, "messages").Raw, gjson.GetBytes(out, "messages").Raw)
	}
}

func TestOAuthSystemAlignmentConfiguration(t *testing.T) {
	body := []byte(`{"system":"client","messages":[{"role":"user","content":"hello"}]}`)
	t.Run("all blocks disabled preserves exact body", func(t *testing.T) {
		out := rewriteSystemForNonClaudeCodeWithPromptBlocks(body, nil, "", "", `[{"enabled":false,"text":"disabled"}]`)
		require.Equal(t, string(body), string(out))
	})
	for _, empty := range []string{`[]`, `{"blocks":[]}`} {
		t.Run("explicit empty "+empty, func(t *testing.T) {
			out := rewriteSystemForNonClaudeCodeWithPromptBlocks(body, nil, "", "legacy", empty)
			require.Equal(t, string(body), string(out))
		})
	}
	t.Run("legacy custom expansion retained", func(t *testing.T) {
		out := rewriteSystemForNonClaudeCodeWithPrompt(body, "client", "Custom expansion")
		require.Equal(t, "Custom expansion", gjson.GetBytes(out, "system.2.text").String())
		require.Equal(t, "ephemeral", gjson.GetBytes(out, "system.2.cache_control.type").String())
		require.Equal(t, "client", gjson.GetBytes(out, "system.3.text").String())
	})
	t.Run("explicit blocks override legacy expansion", func(t *testing.T) {
		out := rewriteSystemForNonClaudeCodeWithPromptBlocks(body, "client", "", "legacy", `[{"text":"admin","cache_control":{"type":"ephemeral","ttl":"1h"}}]`)
		normalized, _ := normalizeClaudeOAuthRequestBody(out, "claude-sonnet-4-6", claudeOAuthNormalizeOptions{})
		require.Equal(t, "admin", gjson.GetBytes(normalized, "system.0.text").String())
		require.Equal(t, "1h", gjson.GetBytes(normalized, "system.0.cache_control.ttl").String())
		require.Equal(t, "client", gjson.GetBytes(normalized, "system.1.text").String())
		require.Len(t, gjson.GetBytes(normalized, "system").Array(), 2)
	})
}

// Compare actual billable wire inputs. MICRO count omits only the proxy's
// billing-attribution prefix; FULL and already-native client requests stay identical.
func TestOAuthSystemAlignmentGenerationAndCountBillableInputs(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, mode := range []struct {
		name    string
		minimal bool
	}{{"legacy", false}, {"minimal", true}} {
		for _, tc := range []struct {
			name, system, blocks, legacy, tools string
			disabled, dateline, proxied, ttl    bool
		}{
			{name: "plain"},
			{name: "tools", system: `"client"`, tools: `[{"name":"custom_tool","description":"tool description","input_schema":{"type":"object","properties":{"arg":{"type":"string"}}}}]`},
			{name: "empty blocks", blocks: `[]`, system: `"client"`},
			{name: "string", system: `"  You are OpenCode, the best coding agent on the planet.\nKeep spacing  "`},
			{name: "multiblock", system: `[{"type":"text","text":"prefix","cache_control":{"type":"ephemeral","ttl":"1h"}},{"type":"text","text":"tail","cache_control":{"type":"ephemeral","ttl":"5m"}}]`},
			{name: "disabled", disabled: true, system: `"You are OpenCode, the best coding agent on the planet."`},
			{name: "caller billing-looking string", system: `"x-anthropic-billing-header: caller-owned instructions"`},
			{name: "caller billing-looking block", system: `[{"type":"text","text":"x-anthropic-billing-header: caller-owned instructions","cache_control":{"type":"ephemeral","ttl":"1h"}}]`},
			{name: "disabled with caller billing block", disabled: true, system: `[{"type":"text","text":"x-anthropic-billing-header: caller-owned instructions","cache_control":{"type":"ephemeral","ttl":"1h"}}]`},
			{name: "all blocks disabled", system: `"client"`, blocks: `[{"text":"disabled","enabled":false}]`},
			{name: "custom", system: `"client"`, blocks: `[{"text":"custom","cache_control":{"type":"ephemeral","ttl":"1h"}}]`},
			{name: "legacy", legacy: "custom legacy", system: `"client"`},
			{name: "date normalized", system: `"Today’s date is 2026/07/01."`, dateline: true},
			{name: "date preserved", system: `"Today’s date is 2026/07/01."`},
			{name: "proxied client", proxied: true, system: `[{"type":"text","text":"x-anthropic-billing-header: cc_version=2.1.321.abc; cc_entrypoint=cli;"},{"type":"text","text":"client instructions"}]`},
			{name: "forced TTL", ttl: true, system: `[{"type":"text","text":"client","cache_control":{"type":"ephemeral","ttl":"5m"}}]`},
		} {
			t.Run(mode.name+"/"+tc.name, func(t *testing.T) {
				resetGatewayForwardingSettingsCacheForTest(t)
				settings := map[string]string{SettingKeyEnableClientDatelineNormalization: "false", SettingKeyRewriteMessageCacheControl: "false"}
				settings[claudeOAuthUserInjectionModeKey(42)] = "FULL"
				if mode.minimal {
					settings[claudeOAuthUserInjectionModeKey(42)] = "MICRO"
				}
				if tc.disabled {
					settings[SettingKeyEnableClaudeOAuthSystemPromptInjection] = "false"
				}
				if tc.dateline {
					settings[SettingKeyEnableClientDatelineNormalization] = "true"
				}
				if tc.ttl {
					settings[SettingKeyEnableAnthropicCacheTTL1hInjection] = "true"
				}
				settings[SettingKeyClaudeOAuthSystemPromptBlocks] = tc.blocks
				settings[SettingKeyClaudeOAuthSystemPrompt] = tc.legacy
				cfg := &config.Config{Gateway: config.GatewayConfig{MaxLineSize: defaultMaxLineSize}}
				serviceSettings := NewSettingService(&gatewayTTLSettingRepo{data: settings}, cfg)
				raw := `{"model":"claude-sonnet-4-6","max_tokens":128,"messages":[{"role":"user","content":"hello"}]`
				if tc.tools != "" {
					raw += `,"tools":` + tc.tools
				}
				if tc.system != "" {
					raw += `,"system":` + tc.system
				}
				if tc.proxied {
					raw += `,"metadata":{"user_id":"existing-client"}`
				}
				raw += "}"
				account := &Account{ID: 402, Name: "local-wire-test", Platform: PlatformAnthropic, Type: AccountTypeSetupToken, Concurrency: 1, Credentials: map[string]any{"access_token": "test-token"}, Status: StatusActive, Schedulable: true}
				var wire [][]byte
				for _, count := range []bool{false, true} {
					response := `{"id":"msg_test","type":"message","role":"assistant","model":"claude-sonnet-4-6","content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":12,"output_tokens":1}}`
					endpoint := "/v1/messages"
					if count {
						response = `{"input_tokens":12}`
						endpoint += "/count_tokens"
					}
					upstream := &anthropicHTTPUpstreamRecorder{resp: &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(response))}}
					svc := &GatewayService{cfg: cfg, responseHeaderFilter: compileResponseHeaderFilter(cfg), httpUpstream: upstream, rateLimitService: &RateLimitService{}, deferredService: &DeferredService{}, settingService: serviceSettings}
					c, _ := gin.CreateTestContext(httptest.NewRecorder())
					c.Request = httptest.NewRequest(http.MethodPost, endpoint, nil)
					c.Request.Header.Set("User-Agent", "test-client")
					inputBody := []byte(raw)
					if count {
						// Count uses the input-only schema, as the original Python audit does.
						var err error
						inputBody, err = sjson.DeleteBytes(inputBody, "max_tokens")
						require.NoError(t, err)
					}
					parsed, err := ParseGatewayRequest(NewRequestBodyRef(inputBody), PlatformAnthropic)
					require.NoError(t, err)
					if count {
						require.NoError(t, svc.ForwardCountTokens(context.WithValue(context.Background(), ctxkey.UserID, int64(42)), c, account, parsed))
					} else {
						_, err = svc.Forward(context.WithValue(context.Background(), ctxkey.UserID, int64(42)), c, account, parsed)
						require.NoError(t, err)
					}
					wire = append(wire, append([]byte(nil), upstream.lastBody...))
				}
				if mode.minimal && !tc.disabled && !tc.proxied {
					generated := gjson.GetBytes(wire[0], "system").Array()
					counted := gjson.GetBytes(wire[1], "system").Array()
					require.Len(t, generated, len(counted)+1)
					require.True(t, strings.HasPrefix(generated[0].Get("text").String(), "x-anthropic-billing-header:"))
					require.Equal(t, claudeCodeSystemPrompt, counted[0].Get("text").String())
					require.False(t, counted[0].Get("cache_control").Exists())
					for i, block := range counted {
						require.JSONEq(t, generated[i+1].Raw, block.Raw)
					}
				} else {
					require.Equal(t, gjson.GetBytes(wire[0], "system").Raw, gjson.GetBytes(wire[1], "system").Raw)
				}
				for _, field := range []string{"messages", "tools", "model"} {
					require.Equal(t, gjson.GetBytes(wire[0], field).Raw, gjson.GetBytes(wire[1], field).Raw, field)
				}
				require.False(t, gjson.GetBytes(wire[1], "max_tokens").Exists())
				if mode.minimal {
					require.Equal(t, gjson.Get(raw, "messages").Raw, gjson.GetBytes(wire[0], "messages").Raw)
				}
				if tc.proxied {
					require.Len(t, gjson.GetBytes(wire[0], "system").Array(), 2)
				}
				if tc.disabled && mode.minimal {
					require.Equal(t, gjson.Get(raw, "system").Raw, gjson.GetBytes(wire[0], "system").Raw)
				}
			})
		}
	}

}

func TestOAuthSystemAlignmentCountPreservesCallerBillingBlocks(t *testing.T) {
	clientSystem := `[{"type":"text","text":"x-anthropic-billing-header: cc_version=2.1.333.abc; cc_entrypoint=cli;","cache_control":{"type":"ephemeral","ttl":"1h"}},{"type":"text","text":"You are Claude Code, Anthropic's official CLI for Claude.","cache_control":{"type":"ephemeral","ttl":"5m"}}]`
	body := []byte(`{"system":` + clientSystem + `,"messages":[{"role":"user","content":"hello"}]}`)
	out := rewriteMinimalClaudeOAuthSystemForCountTokens(body, nil, "claude-sonnet-4-6")
	blocks := gjson.GetBytes(out, "system").Array()
	require.Len(t, blocks, 2, "idempotent count must keep caller billing and identity blocks without duplicating identity")
	for i, original := range gjson.Parse(clientSystem).Array() {
		require.Equal(t, original.Raw, blocks[i].Raw, "preserve client block bytes and cache TTL")
	}
	require.Equal(t, gjson.GetBytes(body, "messages").Raw, gjson.GetBytes(out, "messages").Raw)

	withoutSystem := []byte(`{"messages":[{"role":"user","content":"hello"}]}`)
	separateSystem := rewriteMinimalClaudeOAuthSystemForCountTokens(withoutSystem, json.RawMessage(clientSystem), "claude-sonnet-4-6")
	require.JSONEq(t, string(out), string(separateSystem))
}

func TestOAuthMinimalSystemModeControlsCompatibilityBody(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, minimal := range []bool{false, true} {
		for _, master := range []bool{false, true} {
			name := "legacy"
			if minimal {
				name = "minimal"
			}
			if !master {
				name += "/master-off"
			}
			t.Run(name, func(t *testing.T) {
				resetGatewayForwardingSettingsCacheForTest(t)
				settings := map[string]string{SettingKeyRewriteMessageCacheControl: "false", SettingKeyEnableClaudeOAuthSystemPromptInjection: "false"}
				if master {
					settings[SettingKeyEnableClaudeOAuthSystemPromptInjection] = "true"
				}
				settings[claudeOAuthUserInjectionModeKey(42)] = "FULL"
				if minimal {
					settings[claudeOAuthUserInjectionModeKey(42)] = "MICRO"
				}
				const savedBlocks = `[{"text":"saved custom block","cache_control":{"type":"ephemeral","ttl":"5m"}}]`
				settings[SettingKeyClaudeOAuthSystemPromptBlocks] = savedBlocks
				cfg := &config.Config{}
				svc := &GatewayService{cfg: cfg, settingService: NewSettingService(&gatewayTTLSettingRepo{data: settings}, cfg)}
				const body = `{"model":"claude-sonnet-4-6","system":[{"type":"text","text":"You are OpenCode, the best coding agent on the planet.","cache_control":{"type":"ephemeral","ttl":"1h"}}],"messages":[{"role":"user","content":"hello"}]}`
				var system any
				require.NoError(t, json.Unmarshal([]byte(gjson.Get(body, "system").Raw), &system))
				out := svc.applyClaudeCodeOAuthMimicryToBody(context.WithValue(context.Background(), ctxkey.UserID, int64(42)), nil, &Account{Type: AccountTypeOAuth}, []byte(body), system, "claude-sonnet-4-6")
				if !master {
					require.Len(t, gjson.GetBytes(out, "system").Array(), 1)
					require.Equal(t, gjson.Get(body, "messages").Raw, gjson.GetBytes(out, "messages").Raw)
				} else if minimal {
					require.Len(t, gjson.GetBytes(out, "system").Array(), 3)
					require.False(t, gjson.GetBytes(out, "system.0.cache_control").Exists())
					require.False(t, gjson.GetBytes(out, "system.1.cache_control").Exists())
					require.Equal(t, claudeCodeSystemPrompt, gjson.GetBytes(out, "system.1.text").String())
					require.JSONEq(t, gjson.Get(body, "system.0").Raw, gjson.GetBytes(out, "system.2").Raw)
					require.Equal(t, gjson.Get(body, "messages").Raw, gjson.GetBytes(out, "messages").Raw)
					require.NotContains(t, string(out), "saved custom block")
				} else {
					require.Equal(t, "saved custom block", gjson.GetBytes(out, "system.0.text").String())
					require.Len(t, gjson.GetBytes(out, "messages").Array(), 3)
					require.Contains(t, gjson.GetBytes(out, "messages.0.content.0.text").String(), "[System Instructions]")
				}
				require.Equal(t, savedBlocks, settings[SettingKeyClaudeOAuthSystemPromptBlocks])
			})
		}
	}
}

func TestEnterpriseInjectionModeSwitchDoesNotAffectOtherTenants(t *testing.T) {
	resetGatewayForwardingSettingsCacheForTest(t)
	cfg := &config.Config{}
	settings := NewSettingService(&gatewayTTLSettingRepo{data: map[string]string{SettingKeyRewriteMessageCacheControl: "false"}}, cfg)
	svc := &GatewayService{cfg: cfg, settingService: settings}
	const raw = `{"model":"claude-sonnet-4-6","system":[{"type":"text","text":"client instruction","cache_control":{"type":"ephemeral"}}],"messages":[{"role":"user","content":"hello"}]}`
	var system any
	require.NoError(t, json.Unmarshal([]byte(gjson.Get(raw, "system").Raw), &system))
	transform := func(userID int64) []byte {
		return svc.applyClaudeCodeOAuthMimicryToBody(context.WithValue(context.Background(), ctxkey.UserID, userID), nil, &Account{Type: AccountTypeOAuth}, []byte(raw), system, "claude-sonnet-4-6")
	}
	assertMicro := func(out []byte) {
		t.Helper()
		require.Len(t, gjson.GetBytes(out, "messages").Array(), 1)
		require.Len(t, gjson.GetBytes(out, "system").Array(), 3)
		require.Equal(t, claudeCodeSystemPrompt, gjson.GetBytes(out, "system.1.text").String())
		require.Equal(t, "client instruction", gjson.GetBytes(out, "system.2.text").String())
		require.False(t, gjson.GetBytes(out, "system.0.cache_control").Exists())
		require.False(t, gjson.GetBytes(out, "system.1.cache_control").Exists())
	}
	assertMicro(transform(101))
	assertMicro(transform(202))
	require.NoError(t, settings.SetClaudeOAuthInjectionModeForUser(context.Background(), 101, ClaudeInjectionModeFull))
	full := transform(101)
	require.Len(t, gjson.GetBytes(full, "messages").Array(), 3)
	require.Equal(t, claudeCodeSystemPromptExpansion, gjson.GetBytes(full, "system.2.text").String())
	assertMicro(transform(202))
	require.NoError(t, settings.SetClaudeOAuthInjectionModeForUser(context.Background(), 101, ClaudeInjectionModeMicro))
	assertMicro(transform(101))
	assertMicro(transform(202))
}
