package service

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	"github.com/gin-gonic/gin"
)

const (
	AnyTokenClaudeInjectionModeHeader      = "X-AnyToken-Claude-Injection-Mode"
	AnyTokenClaudeInjectionTimestampHeader = "X-AnyToken-Claude-Injection-Timestamp"
	AnyTokenClaudeInjectionSignatureHeader = "X-AnyToken-Claude-Injection-Signature"
	dualKeyHeader                          = "X-AnyToken-Dual-Key-Id"
	dualUserHeader                         = "X-AnyToken-Dual-User-Id"
	dualGroupHeader                        = "X-AnyToken-Dual-Group-Id"
	claudeInjectionRelayMaxAge             = 2 * time.Minute
	claudeInjectionRelayFutureSkew         = 15 * time.Second
)

type trustedClaudeInjectionModeContextKey struct{}
type authorizedDualAnchorKey struct{}
type dualAnchorIdentity struct{ key, user, group int64 }
type dualAnchorConfig struct {
	enabled        bool
	issuer         bool
	allEnterprises bool
	identity       dualAnchorIdentity
	authorityURL   string
	namespace      string
}

func loadDualAnchorConfig(get func(string) string) dualAnchorConfig {
	if get("ANYTOKEN_DUAL_ANCHOR_ENABLED") != "true" || strings.TrimSpace(get(anyTokenBridgeTokenEnv)) == "" {
		return dualAnchorConfig{}
	}
	parse := func(name string) (int64, bool) {
		raw := get(name)
		v, err := strconv.ParseInt(raw, 10, 64)
		return v, err == nil && v > 0 && strconv.FormatInt(v, 10) == raw
	}
	key, k := parse("ANYTOKEN_DUAL_ANCHOR_KEY_ID")
	user, u := parse("ANYTOKEN_DUAL_ANCHOR_USER_ID")
	group, g := parse("ANYTOKEN_DUAL_ANCHOR_GROUP_ID")
	all := get("ANYTOKEN_DUAL_ANCHOR_ALL_ENTERPRISES") == "true"
	if !all && (!k || !u || !g) {
		return dualAnchorConfig{}
	}
	return dualAnchorConfig{enabled: true, issuer: get("ANYTOKEN_DUAL_ANCHOR_ISSUER_ENABLED") == "true", allEnterprises: all, identity: dualAnchorIdentity{key, user, group}, authorityURL: get("ANYTOKEN_DUAL_ANCHOR_AUTHORITY_URL"), namespace: get("ANYTOKEN_DUAL_ANCHOR_AUTHORITY_NAMESPACE")}
}

// withDualAnchorKeyPolicy uses the authenticated key owner and an authoritative
// ZERO setting. It never derives enterprise identity from client headers.
func (s *GatewayService) withDualAnchorKeyPolicy(ctx context.Context, c *gin.Context) context.Context {
	if !experimentalDualAnchorActivation || !experimentalDualAnchorConfig.issuer || ctx == nil || c == nil {
		return ctx
	}
	if _, relayed := TrustedClaudeInjectionModeFromContext(ctx); relayed {
		return ctx
	}
	authenticatedUser, ok := ctx.Value(ctxkey.UserID).(int64)
	key := getAPIKeyFromContext(c)
	if !ok || authenticatedUser <= 0 || key == nil || !key.IsActive() || key.ID <= 0 || key.UserID != authenticatedUser || s == nil || s.settingService == nil {
		return ctx
	}
	var group int64
	if key.GroupID != nil {
		group = *key.GroupID
		if group < 0 {
			return ctx
		}
	}
	identity := dualAnchorIdentity{key.ID, authenticatedUser, group}
	if !experimentalDualAnchorConfig.allEnterprises {
		// Preserve the already deployed pinned-key policy until the global
		// rollout has explicitly upgraded every receiver.
		if identity != experimentalDualAnchorConfig.identity || s.claudeOAuthInjectionMode(ctx) != ClaudeInjectionModeZero {
			return ctx
		}
		return context.WithValue(ctx, authorizedDualAnchorKey{}, identity)
	}
	// A settings-store error never authorizes the optimization. Existing ZERO
	// resolution remains independent, so it is not downgraded to MICRO here.
	policyCtx, cancel := context.WithTimeout(ctx, gatewayForwardingDBTimeout)
	defer cancel()
	var mode string
	var err error
	if snap, ok := ctx.Value(verifiedClaudeModeSnapshotKey{}).(verifiedClaudeModeSnapshot); ok && snap.userID == authenticatedUser {
		mode = snap.mode
	} else {
		if s.settingService.settingRepo == nil {
			return ctx
		}
		mode, err = s.settingService.GetClaudeOAuthInjectionModeForUser(policyCtx, authenticatedUser)
	}
	if err != nil || mode != ClaudeInjectionModeZero || !dualAnchorAuthorityAllows(policyCtx, experimentalDualAnchorConfig, identity, nil) {
		return ctx
	}
	return context.WithValue(ctx, authorizedDualAnchorKey{}, identity)
}

func dualAnchorAuthorized(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	if mode, ok := TrustedClaudeInjectionModeFromContext(ctx); ok && mode != ClaudeInjectionModeZeroDual {
		return false
	}
	value, ok := ctx.Value(authorizedDualAnchorKey{}).(dualAnchorIdentity)
	return ok && value.key > 0 && value.user > 0 && value.group >= 0 && (experimentalDualAnchorConfig.allEnterprises || value == experimentalDualAnchorConfig.identity)
}

// TrustedClaudeInjectionModeFromContext exposes only a verified internal relay
// override. A client-supplied mode header alone never establishes this value.
func TrustedClaudeInjectionModeFromContext(ctx context.Context) (string, bool) {
	if ctx == nil {
		return "", false
	}
	mode, ok := ctx.Value(trustedClaudeInjectionModeContextKey{}).(string)
	return mode, ok && (mode == ClaudeInjectionModeMicro || mode == ClaudeInjectionModeFull || mode == ClaudeInjectionModeZero || mode == ClaudeInjectionModeZeroDual)
}

func claudeInjectionRelaySignature(secret, mode, timestamp, path string) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	// Domain separation prevents another bridge protocol's HMAC from being used here.
	_, _ = mac.Write([]byte("anytoken-claude-injection-v1\n" + mode + "\n" + timestamp + "\n" + path))
	return mac.Sum(nil)
}

func dualAnchorRelaySignature(secret, method, path, timestamp string, id dualAnchorIdentity) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	fmt.Fprintf(mac, "anytoken-dual-v2\n%s\n%s\n%s\n%d\n%d\n%d", method, path, timestamp, id.key, id.user, id.group)
	return mac.Sum(nil)
}

func singleClaudeInjectionRelayHeader(headers http.Header, name string) (string, bool) {
	var value string
	count := 0
	for key, values := range headers {
		if strings.EqualFold(key, name) {
			count += len(values)
			if len(values) == 1 {
				value = values[0]
			}
		}
	}
	return value, count == 1
}

// WithVerifiedClaudeInjectionModeFromRelay verifies a short-lived, path-bound
// assertion from another AnyToken node. Invalid, expired or absent signatures
// never establish an override; ingress rejects a present but invalid envelope.
func WithVerifiedClaudeInjectionModeFromRelay(ctx context.Context, headers http.Header, path string) context.Context {
	return withVerifiedClaudeInjectionModeFromRelay(ctx, headers, path, time.Now())
}

func WithVerifiedClaudeInjectionModeFromRelayRequest(ctx context.Context, headers http.Header, method, path string) context.Context {
	return withVerifiedClaudeInjectionModeFromRelayMethod(ctx, headers, method, path, time.Now())
}

func withVerifiedClaudeInjectionModeFromRelay(ctx context.Context, headers http.Header, path string, now time.Time) context.Context {
	return withVerifiedClaudeInjectionModeFromRelayMethod(ctx, headers, "", path, now)
}

func withVerifiedClaudeInjectionModeFromRelayMethod(ctx context.Context, headers http.Header, method, path string, now time.Time) context.Context {
	mode, modeOK := singleClaudeInjectionRelayHeader(headers, AnyTokenClaudeInjectionModeHeader)
	timestamp, timestampOK := singleClaudeInjectionRelayHeader(headers, AnyTokenClaudeInjectionTimestampHeader)
	signature, signatureOK := singleClaudeInjectionRelayHeader(headers, AnyTokenClaudeInjectionSignatureHeader)
	if !modeOK || !timestampOK || !signatureOK || (mode != ClaudeInjectionModeMicro && mode != ClaudeInjectionModeFull && mode != ClaudeInjectionModeZero && mode != ClaudeInjectionModeZeroDual) || path == "" {
		return ctx
	}
	seconds, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil || strconv.FormatInt(seconds, 10) != timestamp {
		return ctx
	}
	issuedAt := time.Unix(seconds, 0)
	if issuedAt.Before(now.Add(-claudeInjectionRelayMaxAge)) || issuedAt.After(now.Add(claudeInjectionRelayFutureSkew)) {
		return ctx
	}
	secret := strings.TrimSpace(os.Getenv(anyTokenBridgeTokenEnv))
	if secret == "" {
		return ctx
	}
	supplied, err := hex.DecodeString(signature)
	if err != nil || len(supplied) != sha256.Size {
		return ctx
	}
	expected := claudeInjectionRelaySignature(secret, mode, timestamp, path)
	var identity dualAnchorIdentity
	if mode == ClaudeInjectionModeZeroDual {
		if !experimentalDualAnchorActivation || method != http.MethodPost {
			return ctx
		}
		k, kOK := singleClaudeInjectionRelayHeader(headers, dualKeyHeader)
		u, uOK := singleClaudeInjectionRelayHeader(headers, dualUserHeader)
		g, gOK := singleClaudeInjectionRelayHeader(headers, dualGroupHeader)
		key, e1 := strconv.ParseInt(k, 10, 64)
		user, e2 := strconv.ParseInt(u, 10, 64)
		group, e3 := strconv.ParseInt(g, 10, 64)
		identity = dualAnchorIdentity{key, user, group}
		if !kOK || !uOK || !gOK || e1 != nil || e2 != nil || e3 != nil || key <= 0 || user <= 0 || group < 0 || strconv.FormatInt(key, 10) != k || strconv.FormatInt(user, 10) != u || strconv.FormatInt(group, 10) != g {
			return ctx
		}
		if !experimentalDualAnchorConfig.allEnterprises && identity != experimentalDualAnchorConfig.identity {
			return ctx
		}
		expected = dualAnchorRelaySignature(secret, method, path, timestamp, identity)
	}
	if !hmac.Equal(supplied, expected) {
		return ctx
	}
	// Record the verified hop on the request trace ledger as well, so traces built from
	// contexts detached from this one (usage workers) still carry relay_hop.
	markAnyTokenRelayHop(ctx)
	if mode == ClaudeInjectionModeZeroDual {
		ctx = context.WithValue(ctx, authorizedDualAnchorKey{}, identity)
	}
	return context.WithValue(ctx, trustedClaudeInjectionModeContextKey{}, mode)
}

// HasClaudeInjectionRelayHeaders distinguishes ordinary client requests from an
// attempted relay assertion, including empty or noncanonical header variants.
func HasClaudeInjectionRelayHeaders(headers http.Header) bool {
	for key := range headers {
		if isClaudeInjectionRelayHeader(key) {
			return true
		}
	}
	return false
}

func isClaudeInjectionRelayHeader(key string) bool {
	return strings.EqualFold(key, AnyTokenClaudeInjectionModeHeader) ||
		strings.EqualFold(key, AnyTokenClaudeInjectionTimestampHeader) ||
		strings.EqualFold(key, AnyTokenClaudeInjectionSignatureHeader) || strings.EqualFold(key, dualKeyHeader) || strings.EqualFold(key, dualUserHeader) || strings.EqualFold(key, dualGroupHeader)
}

// StripClaudeInjectionRelayHeaders prevents internal policy assertions from
// escaping the trusted relay hop or appearing in later request debug snapshots.
func StripClaudeInjectionRelayHeaders(headers http.Header) {
	for key := range headers {
		if isClaudeInjectionRelayHeader(key) {
			delete(headers, key)
		}
	}
}

// isTrustedAnyTokenRelayTarget reports whether account+req targets a trusted internal
// AnyToken relay node (and never the public Anthropic upstream).
func isTrustedAnyTokenRelayTarget(account *Account, req *http.Request) bool {
	if account == nil || account.Type != AccountTypeAPIKey || strings.TrimSpace(account.GetExtraString("anytoken_relay_node_code")) == "" {
		return false
	}
	if req == nil || req.URL == nil || req.URL.Path == "" {
		return false
	}
	if strings.TrimSpace(account.GetCredential("base_url")) == "" && account.GetAnthropicProtocolBaseURL() == "" {
		return false
	}
	host := strings.ToLower(req.URL.Hostname())
	return host != "" && host != "anthropic.com" && !strings.HasSuffix(host, ".anthropic.com")
}

// applyClaudeInjectionModeRelayHeaders signs only explicitly marked AnyToken
// API-key relay accounts. Ordinary provider requests never carry these headers,
// including values introduced by account-level header overrides.
func (s *GatewayService) applyClaudeInjectionModeRelayHeaders(ctx context.Context, account *Account, req *http.Request) error {
	if req == nil {
		return fmt.Errorf("cannot apply Claude injection relay policy to a nil request")
	}
	StripClaudeInjectionRelayHeaders(req.Header)
	if account == nil || account.Type != AccountTypeAPIKey || strings.TrimSpace(account.GetExtraString("anytoken_relay_node_code")) == "" {
		return nil
	}
	secret := strings.TrimSpace(os.Getenv(anyTokenBridgeTokenEnv))
	if secret == "" {
		return fmt.Errorf("Claude injection policy relay requires ANYTOKEN_BRIDGE_TOKEN")
	}
	if req.URL == nil || req.URL.Path == "" {
		return fmt.Errorf("Claude injection policy relay requires an endpoint path")
	}
	if strings.TrimSpace(account.GetCredential("base_url")) == "" && account.GetAnthropicProtocolBaseURL() == "" {
		return fmt.Errorf("Claude injection policy relay requires an explicit relay base URL")
	}
	host := strings.ToLower(req.URL.Hostname())
	if host == "anthropic.com" || strings.HasSuffix(host, ".anthropic.com") {
		return fmt.Errorf("Claude injection policy relay cannot target the public Anthropic upstream")
	}
	mode := s.claudeOAuthInjectionMode(ctx)
	timestamp := strconv.FormatInt(time.Now().Unix(), 10)
	signature := claudeInjectionRelaySignature(secret, mode, timestamp, req.URL.Path)
	if mode == ClaudeInjectionModeZeroDual {
		identity, ok := ctx.Value(authorizedDualAnchorKey{}).(dualAnchorIdentity)
		if !experimentalDualAnchorActivation || !ok || identity.key <= 0 || identity.user <= 0 || identity.group < 0 || (!experimentalDualAnchorConfig.allEnterprises && identity != experimentalDualAnchorConfig.identity) || req.Method != http.MethodPost {
			return fmt.Errorf("invalid dual anchor relay identity")
		}
		signature = dualAnchorRelaySignature(secret, req.Method, req.URL.Path, timestamp, identity)
		if req.Header == nil {
			req.Header = make(http.Header)
		}
		req.Header.Set(dualKeyHeader, strconv.FormatInt(identity.key, 10))
		req.Header.Set(dualUserHeader, strconv.FormatInt(identity.user, 10))
		req.Header.Set(dualGroupHeader, strconv.FormatInt(identity.group, 10))
	}
	if req.Header == nil {
		req.Header = make(http.Header)
	}
	req.Header.Set(AnyTokenClaudeInjectionModeHeader, mode)
	req.Header.Set(AnyTokenClaudeInjectionTimestampHeader, timestamp)
	req.Header.Set(AnyTokenClaudeInjectionSignatureHeader, hex.EncodeToString(signature))
	return nil
}
