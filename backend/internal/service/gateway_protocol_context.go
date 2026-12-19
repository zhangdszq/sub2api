package service

import (
	"context"
	"fmt"

	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	"github.com/gin-gonic/gin"
)

type verifiedClaudeModeSnapshotKey struct{}
type verifiedClaudeModeSnapshot struct {
	userID int64
	mode   string
}

// DualAnchorAllEnterprisesEnabled reports the immutable startup gates.
func DualAnchorAllEnterprisesEnabled() bool {
	return experimentalDualAnchorActivation && experimentalDualAnchorConfig.allEnterprises
}

// EnsureVerifiedClaudeInjectionMode snapshots only an authenticated, verified
// mode. It must run before streaming/queue heartbeats or upstream forwarding.
// A verified relay already carries the upstream policy and needs no local read.
func (s *GatewayService) EnsureVerifiedClaudeInjectionMode(ctx context.Context, c *gin.Context) (context.Context, error) {
	// Keep the existing gateway behavior when this experimental feature is off.
	// In that case this check does not fix pre-existing cold-cache behavior.
	if !DualAnchorAllEnterprisesEnabled() {
		return ctx, nil
	}
	if ctx == nil {
		return ctx, fmt.Errorf("Claude injection mode unavailable")
	}
	if _, ok := TrustedClaudeInjectionModeFromContext(ctx); ok {
		return ctx, nil
	}
	userID, ok := ctx.Value(ctxkey.UserID).(int64)
	if !ok || userID <= 0 {
		// Internal callers without an authenticated user retain existing behavior.
		return ctx, nil
	}
	// Failover must keep the same already-verified policy for the lifetime of
	// the request. Never reuse a different authenticated user's snapshot.
	if c != nil && c.Request != nil {
		if snap, ok := c.Request.Context().Value(verifiedClaudeModeSnapshotKey{}).(verifiedClaudeModeSnapshot); ok && snap.userID == userID {
			ctx = context.WithValue(ctx, resolvedClaudeInjectionModeKey{}, snap.mode)
			ctx = context.WithValue(ctx, verifiedClaudeModeSnapshotKey{}, snap)
			c.Request = c.Request.WithContext(ctx)
			return ctx, nil
		}
	}
	if s == nil || s.settingService == nil {
		return ctx, fmt.Errorf("Claude injection mode unavailable")
	}
	mode, err := s.settingService.checkedClaudeOAuthInjectionModeForUser(ctx, userID)
	if err != nil {
		return ctx, fmt.Errorf("Claude injection mode unavailable: %w", err)
	}
	ctx = context.WithValue(ctx, resolvedClaudeInjectionModeKey{}, mode)
	ctx = context.WithValue(ctx, verifiedClaudeModeSnapshotKey{}, verifiedClaudeModeSnapshot{userID: userID, mode: mode})
	if c != nil && c.Request != nil {
		c.Request = c.Request.WithContext(ctx)
	}
	return ctx, nil
}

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
