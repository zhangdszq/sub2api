package service

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	"github.com/gin-gonic/gin"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func enableExperimentalDualAnchorForTest(t *testing.T) {
	t.Helper()
	previous := experimentalDualAnchorActivation
	previousConfig := experimentalDualAnchorConfig
	previousClient := dualAuthorityClient
	authority := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-AnyToken-Bridge-Token") != "test-secret" || r.Header.Get("X-AnyToken-Dual-Authority-Token") != "issuer-only" || r.URL.Query().Get("namespace") != "primary" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_, _ = fmt.Fprintf(w, `{"allow":%t}`, r.URL.Query().Get("userId") != "10")
	}))
	t.Setenv(anyTokenBridgeTokenEnv, "test-secret")
	t.Setenv("ANYTOKEN_DUAL_ANCHOR_AUTHORITY_TOKEN", "issuer-only")
	dualAuthorityClient = authority.Client()
	experimentalDualAnchorActivation = true
	experimentalDualAnchorConfig = dualAnchorConfig{enabled: true, issuer: true, allEnterprises: true, identity: dualAnchorIdentity{35, 2, 48}, authorityURL: authority.URL, namespace: "primary"}
	t.Cleanup(func() {
		authority.Close()
		dualAuthorityClient = previousClient
		experimentalDualAnchorActivation = previous
		experimentalDualAnchorConfig = previousConfig
	})
}

// Legacy fixture key is intentionally ignored by the new live authority.
func dualAnchorEnterpriseKey(userID int64) string {
	return "claude_dual_anchor_enterprise:user:" + strconv.FormatInt(userID, 10)
}

func TestZeroDualStartupConfigFailClosed(t *testing.T) {
	base := map[string]string{"ANYTOKEN_DUAL_ANCHOR_ENABLED": "true", "ANYTOKEN_DUAL_ANCHOR_KEY_ID": "35", "ANYTOKEN_DUAL_ANCHOR_USER_ID": "2", "ANYTOKEN_DUAL_ANCHOR_GROUP_ID": "48", anyTokenBridgeTokenEnv: "secret"}
	for _, tc := range []struct {
		key, value string
		want       bool
	}{{"", "", true}, {"ANYTOKEN_DUAL_ANCHOR_ENABLED", "", false}, {"ANYTOKEN_DUAL_ANCHOR_ENABLED", "TRUE", false}, {anyTokenBridgeTokenEnv, " ", false}} {
		m := map[string]string{}
		for k, v := range base {
			m[k] = v
		}
		if tc.key != "" {
			m[tc.key] = tc.value
		}
		got := loadDualAnchorConfig(func(k string) string { return m[k] })
		require.Equal(t, tc.want, got.enabled, tc.key)
	}
	receiver := loadDualAnchorConfig(func(k string) string { return base[k] })
	require.True(t, receiver.enabled)
	require.False(t, receiver.issuer, "receiver does not issue without explicit opt-in")
	base["ANYTOKEN_DUAL_ANCHOR_ISSUER_ENABLED"] = "true"
	require.True(t, loadDualAnchorConfig(func(k string) string { return base[k] }).issuer)
	base["ANYTOKEN_DUAL_ANCHOR_ISSUER_ENABLED"] = "invalid"
	require.False(t, loadDualAnchorConfig(func(k string) string { return base[k] }).issuer)
}

func TestZeroDualStaleUserFlagCannotPromote(t *testing.T) {
	enableExperimentalDualAnchorForTest(t)
	cfg := &config.Config{}
	s := NewSettingService(&gatewayTTLSettingRepo{data: map[string]string{claudeOAuthUserInjectionModeKey(2): ClaudeInjectionModeZero, dualAnchorEnterpriseKey(2): "true", "claude_dual_anchor:user:2": "true"}}, cfg)
	require.Equal(t, ClaudeInjectionModeZero, s.ClaudeOAuthInjectionModeForUser(context.Background(), 2))
}

func TestZeroDualReusesOnlyMatchingOwnerVerifiedMode(t *testing.T) {
	enableExperimentalDualAnchorForTest(t)
	repo := &claudeModeRepo{values: map[string]string{
		claudeOAuthUserInjectionModeKey(2): ClaudeInjectionModeZero,
		claudeOAuthUserInjectionModeKey(9): ClaudeInjectionModeMicro,
	}}
	svc := &GatewayService{settingService: NewSettingService(repo, nil)}
	ctx := context.WithValue(context.Background(), ctxkey.UserID, int64(2))
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil).WithContext(ctx)
	group := int64(48)
	c.Set("api_key", &APIKey{ID: 35, UserID: 2, GroupID: &group, Status: StatusActive})
	ctx, err := svc.EnsureVerifiedClaudeInjectionMode(ctx, c)
	require.NoError(t, err)
	require.True(t, dualAnchorAuthorized(svc.withDualAnchorKeyPolicy(ctx, c)))
	repo.mu.Lock()
	reads := repo.reads
	repo.mu.Unlock()
	require.Equal(t, 1, reads, "policy should reuse the authenticated request snapshot")
	// A replaced owner must not inherit ZERO from the previous principal.
	other := context.WithValue(ctx, ctxkey.UserID, int64(9))
	c.Set("api_key", &APIKey{ID: 99, UserID: 9, GroupID: &group, Status: StatusActive})
	require.False(t, dualAnchorAuthorized(svc.withDualAnchorKeyPolicy(other, c)))
	repo.mu.Lock()
	reads = repo.reads
	repo.mu.Unlock()
	require.Equal(t, 2, reads)
}

func TestZeroDualMixedRolloutAcceptsLegacyOnlyUntilEnabled(t *testing.T) {
	enableExperimentalDualAnchorForTest(t)
	t.Setenv(anyTokenBridgeTokenEnv, "test-secret")
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	makeHeaders := func(id dualAnchorIdentity) http.Header {
		h := http.Header{}
		h.Set(AnyTokenClaudeInjectionModeHeader, ClaudeInjectionModeZeroDual)
		h.Set(AnyTokenClaudeInjectionTimestampHeader, ts)
		h.Set(dualKeyHeader, strconv.FormatInt(id.key, 10))
		h.Set(dualUserHeader, strconv.FormatInt(id.user, 10))
		h.Set(dualGroupHeader, strconv.FormatInt(id.group, 10))
		h.Set(AnyTokenClaudeInjectionSignatureHeader, hex.EncodeToString(dualAnchorRelaySignature("test-secret", http.MethodPost, "/v1/messages", ts, id)))
		return h
	}
	legacy := dualAnchorIdentity{35, 2, 48}
	other := dualAnchorIdentity{99, 9, 70}
	verify := func(id dualAnchorIdentity) bool {
		return dualAnchorAuthorized(WithVerifiedClaudeInjectionModeFromRelayRequest(context.Background(), makeHeaders(id), http.MethodPost, "/v1/messages"))
	}
	experimentalDualAnchorConfig.allEnterprises = false
	require.True(t, verify(legacy))
	require.False(t, verify(other), "old/pinned receivers reject other identities")
	experimentalDualAnchorConfig.allEnterprises = true
	require.True(t, verify(legacy), "upgraded receiver accepts old Snow assertion")
	require.True(t, verify(other), "upgraded receiver accepts a signed authorized enterprise assertion")
}

func TestZeroDualLegacyPinnedIssuerWithoutMarker(t *testing.T) {
	enableExperimentalDualAnchorForTest(t)
	experimentalDualAnchorConfig.allEnterprises = false
	settings := NewSettingService(&gatewayTTLSettingRepo{data: map[string]string{claudeOAuthUserInjectionModeKey(2): ClaudeInjectionModeZero}}, &config.Config{})
	svc := &GatewayService{settingService: settings}
	for _, tc := range []struct {
		key  int64
		want bool
	}{{35, true}, {36, false}} {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		group := int64(48)
		c.Set("api_key", &APIKey{ID: tc.key, UserID: 2, GroupID: &group, Status: StatusActive})
		ctx := context.WithValue(context.Background(), ctxkey.UserID, int64(2))
		require.Equal(t, tc.want, dualAnchorAuthorized(svc.withDualAnchorKeyPolicy(ctx, c)))
	}
}

type dualFailingSettingRepo struct{ *gatewayTTLSettingRepo }

func (r *dualFailingSettingRepo) GetValue(context.Context, string) (string, error) {
	return "", errors.New("settings unavailable")
}
func (r *dualFailingSettingRepo) GetMultiple(context.Context, []string) (map[string]string, error) {
	return nil, errors.New("settings unavailable")
}

func TestZeroDualAllZeroEnterprisesAndSettingErrors(t *testing.T) {
	enableExperimentalDualAnchorForTest(t)
	cfg := &config.Config{}
	settings := NewSettingService(&gatewayTTLSettingRepo{data: map[string]string{
		claudeOAuthUserInjectionModeKey(2): ClaudeInjectionModeZero, dualAnchorEnterpriseKey(2): "true",
		claudeOAuthUserInjectionModeKey(9): ClaudeInjectionModeZero, dualAnchorEnterpriseKey(9): "true",
		claudeOAuthUserInjectionModeKey(7):  ClaudeInjectionModeMicro,
		claudeOAuthUserInjectionModeKey(8):  ClaudeInjectionModeFull,
		claudeOAuthUserInjectionModeKey(10): ClaudeInjectionModeZero, // no trusted enterprise marker
	}}, cfg)
	svc := &GatewayService{settingService: settings}
	for _, tc := range []struct {
		key, owner, contextOwner, group int64
		status                          string
		want                            bool
	}{
		{35, 2, 2, 48, StatusActive, true},
		{99, 2, 2, 67, StatusActive, true},   // rotated/new key and different group
		{101, 9, 9, 70, StatusActive, true},  // independent ZERO enterprise
		{101, 9, 2, 70, StatusActive, false}, // owner/context mismatch
		{102, 7, 7, 70, StatusActive, false}, // MICRO
		{103, 8, 8, 70, StatusActive, false}, // FULL
		{104, 9, 9, 70, "disabled", false},
		{105, 10, 10, 70, StatusActive, false}, // unprovisioned/ordinary user
	} {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		group := tc.group
		c.Set("api_key", &APIKey{ID: tc.key, UserID: tc.owner, GroupID: &group, Status: tc.status})
		ctx := context.WithValue(context.Background(), ctxkey.UserID, tc.contextOwner)
		require.Equal(t, tc.want, dualAnchorAuthorized(svc.withDualAnchorKeyPolicy(ctx, c)))
	}
	// A valid ungrouped key remains valid; the signed identity uses group zero.
	ungrouped, _ := gin.CreateTestContext(httptest.NewRecorder())
	ungrouped.Set("api_key", &APIKey{ID: 106, UserID: 9, Status: StatusActive})
	ungroupedCtx := context.WithValue(context.Background(), ctxkey.UserID, int64(9))
	require.True(t, dualAnchorAuthorized(svc.withDualAnchorKeyPolicy(ungroupedCtx, ungrouped)))
	broken := NewSettingService(&dualFailingSettingRepo{&gatewayTTLSettingRepo{}}, cfg)
	broken.cacheClaudeUserModeLocked(2, ClaudeInjectionModeZero, time.Minute)
	svc.settingService = broken
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	group := int64(48)
	c.Set("api_key", &APIKey{ID: 35, UserID: 2, GroupID: &group, Status: StatusActive})
	ctx := context.WithValue(context.Background(), ctxkey.UserID, int64(2))
	got := svc.withDualAnchorKeyPolicy(ctx, c)
	require.False(t, dualAnchorAuthorized(got), "an unavailable settings store cannot enable the optimization")
	require.Equal(t, ClaudeInjectionModeZero, svc.claudeOAuthInjectionMode(got), "last-known ZERO must not become MICRO")
}

func TestExperimentalDualAnchorCrossTurn(t *testing.T) {
	content := strings.Repeat("Some stable prior context. ", 40) + "ending"
	mk := func(tail string, cc bool) []byte {
		b := map[string]any{"type": "text", "text": content}
		if cc {
			b["cache_control"] = map[string]any{"type": "ephemeral"}
		}
		blocks := []any{b}
		if tail != "" {
			blocks = append(blocks, map[string]any{"type": "text", "text": tail, "cache_control": map[string]any{"type": "ephemeral"}})
		}
		raw, _ := json.Marshal(map[string]any{"system": blocks, "messages": []any{map[string]any{"role": "user", "content": "ok"}}})
		return raw
	}
	cold := experimentalDualAnchor(mk("", true))
	moved := experimentalDualAnchor(mk("short", false))
	c := gjson.GetBytes(cold, "system").Array()
	m := gjson.GetBytes(moved, "system").Array()
	require.Len(t, c, 2)
	require.Len(t, m, 3)
	require.Equal(t, content, c[0].Get("text").String()+c[1].Get("text").String())
	require.Equal(t, c[0].Get("text").String(), m[0].Get("text").String())
	require.Equal(t, c[1].Get("text").String(), m[1].Get("text").String())
	require.True(t, c[1].Get("cache_control").Exists())
	require.Equal(t, "short", m[2].Get("text").String())
}
func TestExperimentalDualAnchorLimitAndFallback(t *testing.T) {
	text := strings.Repeat("safe content ", 50) + "end"
	b, _ := json.Marshal(map[string]any{"system": []any{map[string]any{"type": "text", "text": text, "cache_control": map[string]any{"type": "ephemeral", "ttl": "1h"}}}, "tools": []any{map[string]any{"cache_control": map[string]any{"type": "ephemeral"}}}, "messages": []any{map[string]any{"content": []any{map[string]any{"cache_control": map[string]any{"type": "ephemeral"}}}}}, "cache_control": map[string]any{"type": "ephemeral"}})
	out := experimentalDualAnchor(b)
	require.Equal(t, 4, countAllCacheControl(mustDecodeDualTest(t, out)), "existing four breakpoints must stay intact")
	require.False(t, gjson.GetBytes(out, "system.0.cache_control").Exists())
	require.True(t, gjson.GetBytes(out, "system.1.cache_control").Exists())
	for _, raw := range []string{`{"system":[],"system":[]}`, `{"system":[{"type":"text","text":"\ud800"}]}`} {
		require.Equal(t, raw, string(experimentalDualAnchor([]byte(raw))))
	}
}
func TestExperimentalDualAnchorShortAndUnknown(t *testing.T) {
	text := strings.Repeat("a ", 300) + "end"
	raw := []byte(fmt.Sprintf(`{"system":[{"type":"text","text":%q},{"type":"text","text":"short"},{"type":"text","text":"unchanged","citations":{"enabled":true}}]}`, text))
	out := experimentalDualAnchor(raw)
	require.Equal(t, 4, len(gjson.GetBytes(out, "system").Array()))
	require.Equal(t, "short", gjson.GetBytes(out, "system.2.text").String())
	require.True(t, gjson.GetBytes(out, "system.3.citations.enabled").Bool())
}

func mustDecodeDualTest(t *testing.T, raw []byte) any {
	t.Helper()
	var v any
	require.NoError(t, json.Unmarshal(raw, &v))
	return v
}

func TestExperimentalDualAnchorExtraFieldsMaintainPrefix(t *testing.T) {
	text := strings.Repeat("stable customer content ", 40) + "end"
	old := map[string]any{"type": "text", "text": text, "cache_control": map[string]any{"type": "ephemeral"}}
	cold, _ := json.Marshal(map[string]any{"system": []any{old}, "messages": []any{map[string]any{"role": "user", "content": "ok"}}})
	next, _ := json.Marshal(map[string]any{"system": []any{old, map[string]any{"type": "text", "text": "short", "cache_control": map[string]any{"type": "ephemeral"}}}, "tools": []any{map[string]any{"name": "x", "cache_control": map[string]any{"type": "ephemeral"}}}, "messages": []any{map[string]any{"role": "user", "content": []any{map[string]any{"type": "image", "source": map[string]any{"type": "base64", "data": "AA=="}, "cache_control": map[string]any{"type": "ephemeral"}}}}}})
	a, b := experimentalDualAnchor(cold), experimentalDualAnchor(next)
	for _, i := range []string{"0", "1"} {
		require.Equal(t, gjson.GetBytes(a, "system."+i+".text").String(), gjson.GetBytes(b, "system."+i+".text").String())
	}
	require.Equal(t, 4, countAllCacheControl(mustDecodeDualTest(t, b)))
	require.Equal(t, "AA==", gjson.GetBytes(b, "messages.0.content.0.source.data").String())
}

func TestExperimentalDualAnchorMustReceiveOriginalOnce(t *testing.T) {
	text := strings.Repeat("stable content ", 50) + "end"
	raw, _ := json.Marshal(map[string]any{"system": []any{map[string]any{"type": "text", "text": text, "cache_control": map[string]any{"type": "ephemeral"}}}})
	once := experimentalDualAnchor(raw)
	twice := experimentalDualAnchor(once)
	require.NotEqual(t, string(once), string(twice), "research transformer is NOT idempotent; callers must reuse immutable original")
}

func TestExperimentalDualAnchorPreservesUnknownBlockVerbatim(t *testing.T) {
	text := strings.Repeat("stable text ", 50) + "end"
	other := `{ "type":"image", "arbitrary":9007199254740993, "nested" : [ 1, 2 ] }`
	raw := []byte(fmt.Sprintf(`{"system":[{"type":"text","text":%q},%s]}`, text, other))
	out := experimentalDualAnchor(raw)
	require.True(t, strings.Contains(string(out), other), "unknown block must retain raw bytes")
}

func TestExperimentalDualAnchorEscapedMessagesDoNotAlterPrefix(t *testing.T) {
	text := strings.Repeat("stable content ", 50) + "end"
	makeBody := func(msg string) []byte {
		return []byte(fmt.Sprintf(`{"system":[{"type":"text","text":%q,"cache_control":{"type":"ephemeral"}}],"messages":[{"role":"user","content":%s}]}`, text, msg))
	}
	a := experimentalDualAnchor(makeBody(`"ok"`))
	b := experimentalDualAnchor(makeBody(`"\u4e2d"`))
	require.Equal(t, gjson.GetBytes(a, "system.0.text").String(), gjson.GetBytes(b, "system.0.text").String())
	require.True(t, gjson.GetBytes(b, "system.1.text").Exists())
	require.Equal(t, `"\u4e2d"`, gjson.GetBytes(b, "messages.0.content").Raw)
}

func TestZeroDualRelaySignatureBinding(t *testing.T) {
	enableExperimentalDualAnchorForTest(t)
	t.Setenv(anyTokenBridgeTokenEnv, "test-secret")
	t.Setenv("ANYTOKEN_DUAL_ANCHOR_KEY_ID", "35")
	t.Setenv("ANYTOKEN_DUAL_ANCHOR_USER_ID", "2")
	t.Setenv("ANYTOKEN_DUAL_ANCHOR_GROUP_ID", "48")
	now := time.Now()
	ts := strconv.FormatInt(now.Unix(), 10)
	h := http.Header{}
	h.Set(AnyTokenClaudeInjectionModeHeader, ClaudeInjectionModeZeroDual)
	h.Set(AnyTokenClaudeInjectionTimestampHeader, ts)
	h.Set(dualKeyHeader, "35")
	h.Set(dualUserHeader, "2")
	h.Set(dualGroupHeader, "48")
	h.Set(AnyTokenClaudeInjectionSignatureHeader, hex.EncodeToString(dualAnchorRelaySignature("test-secret", http.MethodPost, "/v1/messages", ts, dualAnchorIdentity{35, 2, 48})))
	ctx := withVerifiedClaudeInjectionModeFromRelayMethod(context.Background(), h, http.MethodPost, "/v1/messages", now)
	mode, ok := TrustedClaudeInjectionModeFromContext(ctx)
	require.True(t, ok)
	require.Equal(t, ClaudeInjectionModeZeroDual, mode)
	_, ok = TrustedClaudeInjectionModeFromContext(withVerifiedClaudeInjectionModeFromRelayMethod(context.Background(), h, http.MethodPost, "/v1/messages/count_tokens", now))
	require.False(t, ok)
	_, ok = TrustedClaudeInjectionModeFromContext(withVerifiedClaudeInjectionModeFromRelayMethod(context.Background(), h, http.MethodGet, "/v1/messages", now))
	require.False(t, ok)
	h.Set(dualKeyHeader, "36")
	_, ok = TrustedClaudeInjectionModeFromContext(withVerifiedClaudeInjectionModeFromRelayMethod(context.Background(), h, http.MethodPost, "/v1/messages", now))
	require.False(t, ok)
	h.Set(dualKeyHeader, "35")
	for _, field := range []struct{ key, bad, good string }{{dualUserHeader, "3", "2"}, {dualGroupHeader, "49", "48"}, {AnyTokenClaudeInjectionTimestampHeader, strconv.FormatInt(now.Add(-3*time.Minute).Unix(), 10), ts}} {
		h.Set(field.key, field.bad)
		_, ok = TrustedClaudeInjectionModeFromContext(withVerifiedClaudeInjectionModeFromRelayMethod(context.Background(), h, http.MethodPost, "/v1/messages", now))
		require.False(t, ok)
		h.Set(field.key, field.good)
	}
	h.Del(dualGroupHeader)
	_, ok = TrustedClaudeInjectionModeFromContext(withVerifiedClaudeInjectionModeFromRelayMethod(context.Background(), h, http.MethodPost, "/v1/messages", now))
	require.False(t, ok)
	h.Set(dualGroupHeader, "48")
	h.Set(AnyTokenClaudeInjectionSignatureHeader, hex.EncodeToString(claudeInjectionRelaySignature("test-secret", ClaudeInjectionModeZeroDual, ts, "/v1/messages")))
	_, ok = TrustedClaudeInjectionModeFromContext(withVerifiedClaudeInjectionModeFromRelayMethod(context.Background(), h, http.MethodPost, "/v1/messages", now))
	require.False(t, ok)
	h.Set(AnyTokenClaudeInjectionModeHeader, ClaudeInjectionModeZero)
	_, ok = TrustedClaudeInjectionModeFromContext(withVerifiedClaudeInjectionModeFromRelayMethod(context.Background(), h, http.MethodPost, "/v1/messages", now))
	require.False(t, ok)
}

func TestZeroDualGenerationCountScoped(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("ANYTOKEN_DUAL_ANCHOR_KEY_ID", "35")
	t.Setenv("ANYTOKEN_DUAL_ANCHOR_USER_ID", "2")
	t.Setenv("ANYTOKEN_DUAL_ANCHOR_GROUP_ID", "48")
	for _, mode := range []string{ClaudeInjectionModeZero, ClaudeInjectionModeZeroDual} {
		t.Run(mode, func(t *testing.T) {
			data := map[string]string{claudeOAuthUserInjectionModeKey(42): mode, SettingKeyEnableClientDatelineNormalization: "false", SettingKeyRewriteMessageCacheControl: "false"}
			if mode == ClaudeInjectionModeZeroDual {
				data[claudeOAuthUserInjectionModeKey(42)] = ClaudeInjectionModeZero
				data["claude_dual_anchor:user:42"] = "true"
			}
			settings := NewSettingService(&gatewayTTLSettingRepo{data: data}, &config.Config{})
			content := strings.Repeat("stable content ", 80) + "end"
			input, _ := json.Marshal(map[string]any{"model": "claude-sonnet-4-6", "max_tokens": 128, "system": []any{map[string]any{"type": "text", "text": content, "cache_control": map[string]any{"type": "ephemeral"}}}, "messages": []any{map[string]any{"role": "user", "content": "ok"}}})
			var wires [][]byte
			for _, count := range []bool{false, true} {
				response := `{"id":"msg_test","type":"message","role":"assistant","model":"claude-sonnet-4-6","content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":12,"output_tokens":1}}`
				endpoint := "/v1/messages"
				if count {
					response = `{"input_tokens":12}`
					endpoint += "/count_tokens"
				}
				upstream := &anthropicHTTPUpstreamRecorder{resp: &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(response))}}
				cfg := &config.Config{Gateway: config.GatewayConfig{MaxLineSize: defaultMaxLineSize}}
				svc := &GatewayService{cfg: cfg, responseHeaderFilter: compileResponseHeaderFilter(cfg), httpUpstream: upstream, rateLimitService: &RateLimitService{}, deferredService: &DeferredService{}, settingService: settings}
				c, _ := gin.CreateTestContext(httptest.NewRecorder())
				c.Request = httptest.NewRequest(http.MethodPost, endpoint, nil)
				c.Request.Header.Set("User-Agent", "test-client")
				parsed, err := ParseGatewayRequest(NewRequestBodyRef(input), PlatformAnthropic)
				require.NoError(t, err)
				ctx := context.WithValue(context.Background(), ctxkey.UserID, int64(42))
				if mode == ClaudeInjectionModeZeroDual {
					ctx = context.WithValue(ctx, trustedClaudeInjectionModeContextKey{}, mode)
					ctx = context.WithValue(ctx, authorizedDualAnchorKey{}, dualAnchorIdentity{35, 2, 48})
				}
				require.Equal(t, mode, svc.claudeOAuthInjectionMode(ctx))
				if mode == ClaudeInjectionModeZeroDual {
					require.Len(t, gjson.GetBytes(experimentalDualAnchor(input), "system").Array(), 2)
				}
				account := &Account{ID: 402, Platform: PlatformAnthropic, Type: AccountTypeSetupToken, Credentials: map[string]any{"access_token": "test-token"}, Status: StatusActive, Schedulable: true}
				if count {
					require.NoError(t, svc.ForwardCountTokens(ctx, c, account, parsed))
				} else {
					_, err = svc.Forward(ctx, c, account, parsed)
					require.NoError(t, err)
				}
				wires = append(wires, append([]byte(nil), upstream.lastBody...))
			}
			generated := gjson.GetBytes(wires[0], "system").Array()
			counted := gjson.GetBytes(wires[1], "system").Array()
			require.Len(t, generated, len(counted)+1)
			want := 1
			if mode == ClaudeInjectionModeZeroDual && experimentalDualAnchorActivation {
				want = 2
			}
			require.Len(t, counted, want)
			var reconstructed string
			for i, b := range counted {
				require.JSONEq(t, b.Raw, generated[i+1].Raw)
				reconstructed += b.Get("text").String()
			}
			require.Equal(t, content, reconstructed)
		})
	}
}

func TestZeroDualTrustedClaudeCodeForwardOnce(t *testing.T) {
	enableExperimentalDualAnchorForTest(t)
	gin.SetMode(gin.TestMode)
	t.Setenv(anyTokenBridgeTokenEnv, "test-secret")
	t.Setenv("ANYTOKEN_DUAL_ANCHOR_KEY_ID", "35")
	t.Setenv("ANYTOKEN_DUAL_ANCHOR_USER_ID", "2")
	t.Setenv("ANYTOKEN_DUAL_ANCHOR_GROUP_ID", "48")
	content := strings.Repeat("stable content ", 80) + "end"
	input, err := json.Marshal(map[string]any{"model": "claude-sonnet-4-6", "max_tokens": 128, "system": []any{map[string]any{"type": "text", "text": content, "cache_control": map[string]any{"type": "ephemeral"}}}, "messages": []any{map[string]any{"role": "user", "content": "ok"}}})
	require.NoError(t, err)
	for _, endpoint := range []string{"/v1/messages", "/v1/messages/count_tokens"} {
		for _, signed := range []bool{true, false} {
			for attempt := 0; attempt < 2; attempt++ {
				response := `{"id":"msg_test","type":"message","role":"assistant","model":"claude-sonnet-4-6","content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":12,"output_tokens":1}}`
				if strings.HasSuffix(endpoint, "count_tokens") {
					response = `{"input_tokens":12}`
				}
				up := &anthropicHTTPUpstreamRecorder{resp: &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(response))}}
				cfg := &config.Config{Gateway: config.GatewayConfig{MaxLineSize: defaultMaxLineSize}}
				svc := &GatewayService{cfg: cfg, responseHeaderFilter: compileResponseHeaderFilter(cfg), httpUpstream: up, rateLimitService: &RateLimitService{}, deferredService: &DeferredService{}, settingService: NewSettingService(&gatewayTTLSettingRepo{data: map[string]string{claudeOAuthUserInjectionModeKey(42): ClaudeInjectionModeZero}}, cfg)}
				c, _ := gin.CreateTestContext(httptest.NewRecorder())
				c.Request = httptest.NewRequest(http.MethodPost, endpoint, nil)
				c.Request.Header.Set("User-Agent", "claude-cli/2.1.0")
				parsed, e := ParseGatewayRequest(NewRequestBodyRef(input), PlatformAnthropic)
				require.NoError(t, e)
				ctx := context.WithValue(context.Background(), ctxkey.UserID, int64(42))
				ctx = context.WithValue(ctx, ctxkey.IsClaudeCodeClient, true)
				if signed {
					ts := strconv.FormatInt(time.Now().Unix(), 10)
					h := http.Header{}
					h.Set(AnyTokenClaudeInjectionModeHeader, ClaudeInjectionModeZeroDual)
					h.Set(AnyTokenClaudeInjectionTimestampHeader, ts)
					h.Set(dualKeyHeader, "35")
					h.Set(dualUserHeader, "2")
					h.Set(dualGroupHeader, "48")
					h.Set(AnyTokenClaudeInjectionSignatureHeader, hex.EncodeToString(dualAnchorRelaySignature("test-secret", http.MethodPost, endpoint, ts, dualAnchorIdentity{35, 2, 48})))
					ctx = WithVerifiedClaudeInjectionModeFromRelayRequest(ctx, h, http.MethodPost, endpoint)
				}
				account := &Account{ID: 402, Platform: PlatformAnthropic, Type: AccountTypeSetupToken, Credentials: map[string]any{"access_token": "test-token"}, Status: StatusActive, Schedulable: true}
				if strings.HasSuffix(endpoint, "count_tokens") {
					require.NoError(t, svc.ForwardCountTokens(ctx, c, account, parsed))
				} else {
					_, e = svc.Forward(ctx, c, account, parsed)
					require.NoError(t, e)
				}
				blocks := gjson.GetBytes(up.lastBody, "system").Array()
				want := 1
				if signed {
					want = 2
				}
				require.Len(t, blocks, want)
				var got string
				for _, b := range blocks {
					got += b.Get("text").String()
				}
				require.Equal(t, content, got)
			}
		}
	}
}

func TestZeroDualPinnedKeyPolicy(t *testing.T) {
	enableExperimentalDualAnchorForTest(t)
	t.Setenv("ANYTOKEN_DUAL_ANCHOR_KEY_ID", "35")
	t.Setenv("ANYTOKEN_DUAL_ANCHOR_USER_ID", "2")
	t.Setenv("ANYTOKEN_DUAL_ANCHOR_GROUP_ID", "48")
	for _, tc := range []struct {
		name                             string
		keyID, keyUser, ctxUser, groupID int64
		status, mode                     string
		want                             bool
	}{
		{"matched", 35, 2, 2, 48, StatusActive, ClaudeInjectionModeZero, true},
		{"other key", 36, 2, 2, 48, StatusActive, ClaudeInjectionModeZero, true},
		{"other owner", 35, 3, 2, 48, StatusActive, ClaudeInjectionModeZero, false},
		{"other context owner", 35, 2, 3, 48, StatusActive, ClaudeInjectionModeZero, false},
		{"other group", 35, 2, 2, 49, StatusActive, ClaudeInjectionModeZero, true},
		{"disabled key", 35, 2, 2, 48, "disabled", ClaudeInjectionModeZero, false},
		{"micro mode", 35, 2, 2, 48, StatusActive, ClaudeInjectionModeMicro, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{}
			settings := NewSettingService(&gatewayTTLSettingRepo{data: map[string]string{claudeOAuthUserInjectionModeKey(tc.ctxUser): tc.mode, dualAnchorEnterpriseKey(tc.ctxUser): "true"}}, cfg)
			svc := &GatewayService{settingService: settings}
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Set("api_key", &APIKey{ID: tc.keyID, UserID: tc.keyUser, GroupID: &tc.groupID, Status: tc.status})
			ctx := context.WithValue(context.Background(), ctxkey.UserID, tc.ctxUser)
			got := svc.withDualAnchorKeyPolicy(ctx, c)
			require.Equal(t, tc.want, dualAnchorAuthorized(got))
			if tc.want {
				require.Equal(t, ClaudeInjectionModeZeroDual, svc.claudeOAuthInjectionMode(got))
			}
		})
	}

	// An identically numbered credential on a receiver must never originate policy.
	experimentalDualAnchorConfig.issuer = false
	receiver, _ := gin.CreateTestContext(httptest.NewRecorder())
	receiverGroup := int64(48)
	receiver.Set("api_key", &APIKey{ID: 35, UserID: 2, GroupID: &receiverGroup, Status: StatusActive})
	cfg := &config.Config{}
	receiverSvc := &GatewayService{settingService: NewSettingService(&gatewayTTLSettingRepo{data: map[string]string{claudeOAuthUserInjectionModeKey(2): ClaudeInjectionModeZero, dualAnchorEnterpriseKey(2): "true"}}, cfg)}
	receiverCtx := context.WithValue(context.Background(), ctxkey.UserID, int64(2))
	require.False(t, dualAnchorAuthorized(receiverSvc.withDualAnchorKeyPolicy(receiverCtx, receiver)))
	experimentalDualAnchorConfig.issuer = true

	experimentalDualAnchorConfig = dualAnchorConfig{}
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	group := int64(48)
	c.Set("api_key", &APIKey{ID: 35, UserID: 2, GroupID: &group, Status: StatusActive})
	svc := &GatewayService{}
	ctx := context.WithValue(context.Background(), ctxkey.UserID, int64(2))
	require.False(t, dualAnchorAuthorized(svc.withDualAnchorKeyPolicy(ctx, c)))
}

func TestZeroDualPinnedKeyForwardAndCount(t *testing.T) {
	enableExperimentalDualAnchorForTest(t)
	t.Setenv("ANYTOKEN_DUAL_ANCHOR_KEY_ID", "35")
	t.Setenv("ANYTOKEN_DUAL_ANCHOR_USER_ID", "2")
	t.Setenv("ANYTOKEN_DUAL_ANCHOR_GROUP_ID", "48")
	content := strings.Repeat("stable prefix ", 90) + "end"
	input, _ := json.Marshal(map[string]any{"model": "claude-sonnet-4-6", "max_tokens": 128, "system": []any{map[string]any{"type": "text", "text": content, "cache_control": map[string]any{"type": "ephemeral"}}}, "messages": []any{map[string]any{"role": "user", "content": "ok"}}})
	for _, endpoint := range []string{"/v1/messages", "/v1/messages/count_tokens"} {
		for _, keyID := range []int64{35, 36} {
			response := `{"id":"msg_test","type":"message","role":"assistant","model":"claude-sonnet-4-6","content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":12,"output_tokens":1}}`
			if strings.HasSuffix(endpoint, "count_tokens") {
				response = `{"input_tokens":12}`
			}
			up := &anthropicHTTPUpstreamRecorder{resp: &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(response))}}
			cfg := &config.Config{Gateway: config.GatewayConfig{MaxLineSize: defaultMaxLineSize}}
			svc := &GatewayService{cfg: cfg, responseHeaderFilter: compileResponseHeaderFilter(cfg), httpUpstream: up, rateLimitService: &RateLimitService{}, deferredService: &DeferredService{}, settingService: NewSettingService(&gatewayTTLSettingRepo{data: map[string]string{claudeOAuthUserInjectionModeKey(2): ClaudeInjectionModeZero, dualAnchorEnterpriseKey(2): "true"}}, cfg)}
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest(http.MethodPost, endpoint, nil)
			group := int64(48)
			c.Set("api_key", &APIKey{ID: keyID, UserID: 2, GroupID: &group, Status: StatusActive})
			parsed, e := ParseGatewayRequest(NewRequestBodyRef(input), PlatformAnthropic)
			require.NoError(t, e)
			ctx := context.WithValue(context.Background(), ctxkey.UserID, int64(2))
			ctx = context.WithValue(ctx, ctxkey.IsClaudeCodeClient, true)
			account := &Account{ID: 402, Platform: PlatformAnthropic, Type: AccountTypeSetupToken, Credentials: map[string]any{"access_token": "test-token"}, Status: StatusActive, Schedulable: true}
			if strings.HasSuffix(endpoint, "count_tokens") {
				require.NoError(t, svc.ForwardCountTokens(ctx, c, account, parsed))
			} else {
				_, e = svc.Forward(ctx, c, account, parsed)
				require.NoError(t, e)
			}
			blocks := gjson.GetBytes(up.lastBody, "system").Array()
			want := 1
			if keyID == 35 || keyID == 36 {
				want = 2
			}
			require.Len(t, blocks, want)
			var got string
			for _, b := range blocks {
				got += b.Get("text").String()
			}
			require.Equal(t, content, got)
		}
	}
}

func TestZeroDualPinnedKeySignedRelayTwoHops(t *testing.T) {
	enableExperimentalDualAnchorForTest(t)
	t.Setenv("ANYTOKEN_DUAL_ANCHOR_KEY_ID", "35")
	t.Setenv("ANYTOKEN_DUAL_ANCHOR_USER_ID", "2")
	t.Setenv("ANYTOKEN_DUAL_ANCHOR_GROUP_ID", "48")
	t.Setenv(anyTokenBridgeTokenEnv, "test-secret")
	cfg := &config.Config{}
	svc := &GatewayService{settingService: NewSettingService(&gatewayTTLSettingRepo{data: map[string]string{claudeOAuthUserInjectionModeKey(2): ClaudeInjectionModeZero, dualAnchorEnterpriseKey(2): "true"}}, cfg)}
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	group := int64(48)
	c.Set("api_key", &APIKey{ID: 35, UserID: 2, GroupID: &group, Status: StatusActive})
	ctx := context.WithValue(context.Background(), ctxkey.UserID, int64(2))
	ctx = svc.withDualAnchorKeyPolicy(ctx, c)
	require.True(t, dualAnchorAuthorized(ctx))
	// Receivers may verify and forward an authenticated assertion, but cannot originate it.
	experimentalDualAnchorConfig.issuer = false
	account := &Account{Type: AccountTypeAPIKey, Credentials: map[string]any{"base_url": "https://relay.example"}, Extra: map[string]any{"anytoken_relay_node_code": "internal"}}
	for hop := 0; hop < 2; hop++ {
		req := httptest.NewRequest(http.MethodPost, "https://relay.example/v1/messages", nil)
		require.NoError(t, svc.applyClaudeInjectionModeRelayHeaders(ctx, account, req))
		ctx = WithVerifiedClaudeInjectionModeFromRelayRequest(context.Background(), req.Header, req.Method, req.URL.Path)
		mode, ok := TrustedClaudeInjectionModeFromContext(ctx)
		require.True(t, ok)
		require.Equal(t, ClaudeInjectionModeZeroDual, mode)
	}
}

func TestExperimentalDualAnchorLargeBodyFallback(t *testing.T) {
	text := strings.Repeat("stable text ", 50) + "end"
	raw := []byte(fmt.Sprintf(`{"system":[{"type":"text","text":%q}],"messages":[{"role":"user","content":%q}]}`, text, strings.Repeat("a", 300*1024)))
	require.Equal(t, raw, experimentalDualAnchor(raw))
}

func TestExperimentalDualAnchorUnicodeEscapedSystem(t *testing.T) {
	for _, tc := range []struct{ name, escaped, want string }{
		{"chinese", strings.Repeat(`\u4e2d\u6587`, 300) + ` end`, strings.Repeat("中文", 300) + " end"},
		{"emoji", strings.Repeat(`\ud83d\ude00`, 300) + ` end`, strings.Repeat("😀", 300) + " end"},
		{"literal slash u", strings.Repeat(`\\ud800`, 300) + ` end`, strings.Repeat(`\ud800`, 300) + " end"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := []byte(fmt.Sprintf(`{"system":[{"type":"text","text":"%s","cache_control":{"type":"ephemeral"}}],"messages":[{"role":"user","content":"ok"}]}`, tc.escaped))
			out := experimentalDualAnchor(original)
			blocks := gjson.GetBytes(out, "system").Array()
			require.Len(t, blocks, 2)
			require.Equal(t, tc.want, blocks[0].Get("text").String()+blocks[1].Get("text").String())
			require.True(t, blocks[0].Get("cache_control").Exists())
			require.True(t, blocks[1].Get("cache_control").Exists())
			next := []byte(fmt.Sprintf(`{"system":[{"type":"text","text":"%s"},{"type":"text","text":"short","cache_control":{"type":"ephemeral"}}],"messages":[{"role":"user","content":"\u4e2d"}]}`, tc.escaped))
			moved := gjson.GetBytes(experimentalDualAnchor(next), "system").Array()
			require.Len(t, moved, 3)
			require.Equal(t, blocks[0].Get("text").String(), moved[0].Get("text").String())
			require.Equal(t, blocks[1].Get("text").String(), moved[1].Get("text").String())
		})
	}
}

func TestExperimentalDualAnchorRejectInvalidSurrogates(t *testing.T) {
	for _, bad := range []string{`\ud800`, `\udc00`, `\ud800\u0061`, `\ud800\ud800`, `\udc00\ud800`} {
		raw := []byte(fmt.Sprintf(`{"system":[{"type":"text","text":"%s %s end","cache_control":{"type":"ephemeral"}}]}`, strings.Repeat("stable ", 100), bad))
		require.Equal(t, raw, experimentalDualAnchor(raw), bad)
	}
}

func TestZeroDualPublicModeRejectsInternalState(t *testing.T) {
	s := NewSettingService(&gatewayTTLSettingRepo{data: map[string]string{}}, &config.Config{})
	require.Error(t, s.SetClaudeOAuthInjectionModeForUser(context.Background(), 42, ClaudeInjectionModeZeroDual))
}
