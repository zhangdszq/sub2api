//go:build unit

package service

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestEnterpriseClaude56SamplingForward(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const (
		messages  = "/v1/messages"
		count     = "/v1/messages/count_tokens"
		chat      = "/v1/chat/completions"
		responses = "/v1/responses"
	)
	for _, tc := range []struct {
		name, path, model, params string
		enterprise, allowed       bool
	}{
		{"opus_temperature", messages, "claude-opus-5-6", `"temperature":1.0`, true, true},
		{"sonnet_top_p", messages, "claude-sonnet-5-6", `"top_p":0.99`, true, true},
		{"null_and_top_p", messages, "claude-opus-5-6", `"temperature":null,"top_p":0.99`, true, true},
		{"nulls", messages, "claude-sonnet-5-6", `"temperature":null,"top_k":null,"top_p":null,"thinking":{"type":"adaptive","budget_tokens":null}`, true, true},
		{"other_model", messages, "claude-sonnet-5-5", `"temperature":null`, true, false},
		{"stream", messages, "claude-opus-5-6", `"stream":true,"temperature":1`, true, true},
		{"count", count, "claude-opus-5-6", `"temperature":1`, true, true},
		{"count_top_p", count, "claude-sonnet-5-6", `"top_p":0.99`, true, true},
		{"count_nulls", count, "claude-opus-5-6", `"temperature":null,"top_p":0.99,"top_k":null`, true, true},
		{"chat", chat, "claude-sonnet-5-6", `"temperature":1`, true, true},
		{"responses", responses, "claude-opus-5-6", `"top_p":0.99`, true, true},
		{"non_default", messages, "claude-opus-5-6", `"temperature":0.7`, true, false},
		{"count_non_default", count, "claude-opus-5-6", `"top_p":1`, true, false},
		{"chat_both", chat, "claude-sonnet-5-6", `"temperature":1,"top_p":0.99`, true, false},
		{"responses_top_k", responses, "claude-opus-5-6", `"top_k":1`, true, false},
		{"ordinary", messages, "claude-opus-5-6", `"temperature":1`, false, false},
		{"ordinary_chat", chat, "claude-sonnet-5-6", `"temperature":1`, false, false},
		{"ordinary_responses", responses, "claude-opus-5-6", `"top_p":0.99`, false, false},
		{"ordinary_count", count, "claude-opus-5-6", `"temperature":1`, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream := &protocolFixtureUpstream{respond: func(req *http.Request, body []byte) (*http.Response, error) {
				if tc.path == count {
					return protocolFixtureResponse(200, "application/json", `{"input_tokens":12}`), nil
				}
				if gjson.GetBytes(body, "stream").Bool() {
					return protocolFixtureResponse(200, "text/event-stream", protocolFixtureSSE(tc.model, "ok", false, map[string]any{"input_tokens": 12})), nil
				}
				return protocolFixtureResponse(200, "application/json", fmt.Sprintf(`{"id":"msg_sampling","type":"message","role":"assistant","model":%q,"content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":12,"output_tokens":4,"cache_read_input_tokens":31,"cache_creation_input_tokens":7}}`, tc.model)), nil
			}}
			svc, account := newProtocolFixtureService(t, upstream)
			account.Type = AccountTypeOAuth
			svc.settingService = NewSettingService(&gatewayTTLSettingRepo{data: map[string]string{claudeOAuthUserInjectionModeKey(22): ClaudeInjectionModeZero}}, svc.cfg)
			fields := `"max_tokens":137,"messages":[{"role":"user","content":"hello"}]`
			if tc.path == count {
				fields = `"messages":[{"role":"user","content":"hello"}]`
			}
			if tc.path == responses {
				fields = `"max_output_tokens":137,"input":"hello"`
			}
			raw := fmt.Sprintf(`{"model":%q,%s,%s}`, tc.model, tc.params, fields)
			body := []byte(raw)
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			ctx := context.WithValue(context.Background(), ctxkey.UserID, int64(22))
			c.Request = httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(raw)).WithContext(ctx)
			c.Request.Header.Set("Anthropic-Version", "2023-06-01")
			c.Request.Header.Set("X-AnyToken-Enterprise", "true") // never enough to opt in
			key := &APIKey{ID: 19, Name: "relay-forged", UserID: 22, Status: StatusAPIKeyActive, User: &User{ID: 22, Email: "org-another-tenant@enterprise.anytoken.internal", RestrictPublicGroups: tc.enterprise}}
			c.Set("api_key", key)
			diagnostic := &messagesDiagnostic{}
			c.Set(messagesDiagnosticKey, diagnostic)
			var result *ForwardResult
			var err error
			switch tc.path {
			case chat:
				result, err = svc.ForwardAsChatCompletions(ctx, c, account, body, nil)
			case responses:
				result, err = svc.ForwardAsResponses(ctx, c, account, body, nil)
			default:
				parsed, parseErr := ParseGatewayRequest(NewRequestBodyRef(body), PlatformAnthropic)
				require.NoError(t, parseErr)
				if tc.path == count {
					err = svc.ForwardCountTokens(ctx, c, account, parsed)
					require.Equal(t, raw, string(parsed.Body.Bytes()), "preserve original request on failover")
				} else {
					result, err = svc.Forward(ctx, c, account, parsed)
				}
			}
			if !tc.allowed {
				require.Error(t, err)
				require.Equal(t, 400, rec.Code, rec.Body.String())
				require.Empty(t, upstream.bodies)
				require.Nil(t, result)
				return
			}
			require.NoError(t, err)
			require.Equal(t, 200, rec.Code, rec.Body.String())
			require.Len(t, upstream.bodies, 1)
			sent := upstream.bodies[0]
			if tc.path == count {
				require.JSONEq(t, `{"input_tokens":12}`, rec.Body.String())
				require.False(t, gjson.GetBytes(sent, "system").Exists())
				require.JSONEq(t, gjson.GetBytes(body, "messages").Raw, gjson.GetBytes(sent, "messages").Raw)
				for _, field := range []string{"temperature", "top_p", "top_k"} {
					require.False(t, gjson.GetBytes(sent, field).Exists(), "count_tokens rejects generation field %s", field)
				}
				return
			}
			require.Equal(t, int64(137), gjson.GetBytes(sent, "max_tokens").Int())
			for _, name := range []string{"temperature", "top_p"} {
				require.Equal(t, gjson.GetBytes(body, name).Value(), gjson.GetBytes(sent, name).Value(), name)
			}
			require.NotNil(t, result)
			require.Equal(t, 12, result.Usage.InputTokens)
			require.Equal(t, 4, result.Usage.OutputTokens)
			if tc.path == messages && !gjson.GetBytes(body, "stream").Bool() {
				expected := ""
				if gjson.GetBytes(body, "temperature").Type == gjson.Number {
					expected = "temperature"
				} else if gjson.GetBytes(body, "top_p").Type == gjson.Number {
					expected = "top_p"
				}
				require.Equal(t, expected, diagnostic.samplingDefault)
				require.Equal(t, 31, result.Usage.CacheReadInputTokens)
				require.Equal(t, 7, result.Usage.CacheCreationInputTokens)
				require.JSONEq(t, gjson.GetBytes(body, "messages").Raw, gjson.GetBytes(sent, "messages").Raw)
				// ZERO keeps the existing billing attribution block only.
				blocks := gjson.GetBytes(sent, "system").Array()
				require.Len(t, blocks, 1)
				require.Contains(t, blocks[0].Get("text").String(), "x-anthropic-billing-header:")
			}
		})
	}
}

func TestEnterpriseClaude56SamplingSettings(t *testing.T) {
	for _, model := range []string{"claude-opus-5-6", "claude-sonnet-5-6", "anthropic/claude-sonnet-5.6"} {
		for _, body := range []string{
			`{"temperature":1}`, `{"temperature":1.0}`, `{"top_p":0.99}`,
			`{"temperature":null,"top_p":0.99}`, `{"temperature":1,"top_p":null}`,
			`{"temperature":null,"top_p":null,"top_k":null,"thinking":{"type":"adaptive","budget_tokens":null}}`,
		} {
			require.NoError(t, anthropicRequestPolicy{allowClaude56Defaults: true}.validateClaudeRequestSettings([]byte(body), model), model+body)
			require.Error(t, validateClaude55Request([]byte(body), model), model+body)
		}
		for _, body := range []string{
			`{"temperature":"1"}`, `{"temperature":0}`, `{"temperature":0.7}`, `{"temperature":true}`,
			`{"top_p":1}`, `{"top_p":"0.99"}`, `{"top_p":0.9}`, `{"top_k":0}`, `{"top_k":1}`,
			`{"temperature":1,"top_p":0.99}`, `{"temperature":1,"thinking":{"type":"enabled"}}`,
			`{"temperature":1,"thinking":{"type":"adaptive","budget_tokens":1024}}`, `{"temperature":1,"tool_choice":{"type":"any"}}`,
		} {
			require.Error(t, anthropicRequestPolicy{allowClaude56Defaults: true}.validateClaudeRequestSettings([]byte(body), model), model+body)
		}
	}
	for _, model := range []string{"claude-sonnet-5-5", "claude-haiku-5-5", "claude-opus-5-6-preview", "claude-opus-4-6"} {
		for _, body := range []string{`{"temperature":0.7}`, `{"temperature":1,"top_p":0.99}`, `{"top_k":null}`} {
			require.Equal(t, validateClaude55Request([]byte(body), model), anthropicRequestPolicy{allowClaude56Defaults: true}.validateClaudeRequestSettings([]byte(body), model))
		}
	}
}

func TestEnterpriseClaude56SamplingIdentity(t *testing.T) {
	var missing *APIKey
	require.False(t, missing.allowsClaude56SamplingDefaults())
	key := &APIKey{ID: 13, UserID: 6, Name: "relay-test", User: &User{ID: 6, Email: "org-test@enterprise.anytoken.internal", RestrictPublicGroups: true}}
	require.True(t, key.allowsClaude56SamplingDefaults())
	key.User.ID++
	require.False(t, key.allowsClaude56SamplingDefaults())
	key.User.ID = key.UserID
	key.User.Email = "user@example.org"
	require.False(t, key.allowsClaude56SamplingDefaults())
	key.User.Role = RoleAdmin
	require.True(t, key.allowsClaude56SamplingDefaults())
	key.Name = "ordinary-admin"
	require.False(t, key.allowsClaude56SamplingDefaults())
}

func TestEnterpriseClaude56SamplingVersion(t *testing.T) {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	c.Set("api_key", &APIKey{ID: 2, UserID: 7, User: &User{ID: 7, Email: "org-customer@enterprise.anytoken.internal", RestrictPublicGroups: true}})
	for _, version := range []string{"", "2023-06-01", "2026-10-21", "2099-01-01"} {
		c.Request.Header.Set("Anthropic-Version", version)
		require.Equal(t, version == "" || version == "2023-06-01", anthropicRequestPolicyFor(c, "claude-opus-5-6").allowClaude56Defaults, version)
		require.False(t, anthropicRequestPolicyFor(c, "claude-opus-5-6-preview").allowClaude56Defaults)
	}
}

func TestEnterpriseClaude56SamplingFallbackResetsDiagnostic(t *testing.T) {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	c.Set("api_key", &APIKey{ID: 2, UserID: 7, User: &User{ID: 7, Email: "org-customer@enterprise.anytoken.internal", RestrictPublicGroups: true}})
	d := &messagesDiagnostic{}
	c.Set(messagesDiagnosticKey, d)
	policy := anthropicRequestPolicyFor(c, "claude-opus-5-6")
	require.NoError(t, policy.validateClaudeRequestSettings([]byte(`{"temperature":1}`), "claude-opus-5-6"))
	require.Equal(t, "temperature", d.samplingDefault)
	_ = anthropicRequestPolicyFor(c, "claude-haiku-5-5")
	require.Empty(t, d.samplingDefault)
}
