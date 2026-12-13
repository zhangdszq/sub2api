package service

import (
	"context"

	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	"github.com/gin-gonic/gin"
)

type anthropicProtocolPreservationKey struct{}

// The native Messages entry points freeze this policy from authenticated
// enterprise ownership. It is deliberately independent of client User-Agent or
// unverified relay headers and does not change the MICRO system layout.
func withAnthropicProtocolPreservation(ctx context.Context) context.Context {
	return context.WithValue(ctx, anthropicProtocolPreservationKey{}, true)
}

func preserveAnthropicClientSemantics(ctx context.Context) bool {
	return IsAnthropicProtocolPreserved(ctx)
}

// IsAnthropicProtocolPreserved lets the HTTP handler preserve the final upstream
// error after ordinary account failover has been exhausted.
func IsAnthropicProtocolPreserved(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	enabled, _ := ctx.Value(anthropicProtocolPreservationKey{}).(bool)
	return enabled
}

// NativeAnthropicProtocolForUser is also used before account selection to
// reject a configured parameter rewrite or disable synthetic warmup replies.
// Only authenticated ownership or a verified internal relay can enable it.
func (s *GatewayService) NativeAnthropicProtocolForUser(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	if preserveAnthropicClientSemantics(ctx) {
		return true
	}
	_, trustedRelay := TrustedClaudeInjectionModeFromContext(ctx)
	userID, _ := ctx.Value(ctxkey.UserID).(int64)
	return (trustedRelay || userID > 0) && s.claudeOAuthMinimalSystemEnabled(ctx)
}

// PreservesAnthropicProtocol checks the actual selected account, including on
// fallback to a different platform after the initial group was resolved.
func (s *GatewayService) PreservesAnthropicProtocol(ctx context.Context, account *Account) bool {
	return account != nil && account.Platform == PlatformAnthropic &&
		(account.IsOAuth() || account.Type == AccountTypeAPIKey) && s.NativeAnthropicProtocolForUser(ctx)
}

func (s *GatewayService) nativeAnthropicProtocolContext(ctx context.Context, c *gin.Context, account *Account) context.Context {
	if !s.PreservesAnthropicProtocol(ctx, account) {
		return ctx
	}
	if !preserveAnthropicClientSemantics(ctx) {
		ctx = withAnthropicProtocolPreservation(ctx)
	}
	if c != nil && c.Request != nil {
		c.Request = c.Request.WithContext(ctx)
	}
	return ctx
}
