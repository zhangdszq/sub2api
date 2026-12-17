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
)

const (
	AnyTokenClaudeInjectionModeHeader      = "X-AnyToken-Claude-Injection-Mode"
	AnyTokenClaudeInjectionTimestampHeader = "X-AnyToken-Claude-Injection-Timestamp"
	AnyTokenClaudeInjectionSignatureHeader = "X-AnyToken-Claude-Injection-Signature"
	claudeInjectionRelayMaxAge             = 2 * time.Minute
	claudeInjectionRelayFutureSkew         = 15 * time.Second
)

type trustedClaudeInjectionModeContextKey struct{}

// TrustedClaudeInjectionModeFromContext exposes only a verified internal relay
// override. A client-supplied mode header alone never establishes this value.
func TrustedClaudeInjectionModeFromContext(ctx context.Context) (string, bool) {
	if ctx == nil {
		return "", false
	}
	mode, ok := ctx.Value(trustedClaudeInjectionModeContextKey{}).(string)
	return mode, ok && (mode == ClaudeInjectionModeMicro || mode == ClaudeInjectionModeFull || mode == ClaudeInjectionModeZero)
}

func claudeInjectionRelaySignature(secret, mode, timestamp, path string) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	// Domain separation prevents another bridge protocol's HMAC from being used here.
	_, _ = mac.Write([]byte("anytoken-claude-injection-v1\n" + mode + "\n" + timestamp + "\n" + path))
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

func withVerifiedClaudeInjectionModeFromRelay(ctx context.Context, headers http.Header, path string, now time.Time) context.Context {
	mode, modeOK := singleClaudeInjectionRelayHeader(headers, AnyTokenClaudeInjectionModeHeader)
	timestamp, timestampOK := singleClaudeInjectionRelayHeader(headers, AnyTokenClaudeInjectionTimestampHeader)
	signature, signatureOK := singleClaudeInjectionRelayHeader(headers, AnyTokenClaudeInjectionSignatureHeader)
	if !modeOK || !timestampOK || !signatureOK || (mode != ClaudeInjectionModeMicro && mode != ClaudeInjectionModeFull && mode != ClaudeInjectionModeZero) || path == "" {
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
	if !hmac.Equal(supplied, expected) {
		return ctx
	}
	// Record the verified hop on the request trace ledger as well, so traces built from
	// contexts detached from this one (usage workers) still carry relay_hop.
	markAnyTokenRelayHop(ctx)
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
		strings.EqualFold(key, AnyTokenClaudeInjectionSignatureHeader)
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
	if req.Header == nil {
		req.Header = make(http.Header)
	}
	req.Header.Set(AnyTokenClaudeInjectionModeHeader, mode)
	req.Header.Set(AnyTokenClaudeInjectionTimestampHeader, timestamp)
	req.Header.Set(AnyTokenClaudeInjectionSignatureHeader, hex.EncodeToString(signature))
	return nil
}
