package service

import (
	"context"
	"net/http"
	"strings"
	"time"
)

// DualPoolRiskGateConstraint separates access control (which pool tiers may be
// selected after a risk/auth error) from candidate ordering (which may include
// model-specific priority overrides such as Opus on Max).
type DualPoolRiskGateConstraint struct {
	MaxBasePriority int
	BlockBackupTier bool
}

type dualPoolRiskGateContextKeyType struct{}

var dualPoolRiskGateContextKey = dualPoolRiskGateContextKeyType{}

type dualPoolTraceMetaContextKeyType struct{}

var dualPoolTraceMetaContextKey = dualPoolTraceMetaContextKeyType{}

// DualPoolTraceMeta carries per-request dual-pool and sticky-session scheduling
// telemetry from the gateway handler loop into the AnyToken trace emitter.
type DualPoolTraceMeta struct {
	FailoverCount        int
	IsOverflow           bool
	IsOpusDedicated      bool
	RiskGateTriggered    bool
	BackupTierRestricted bool
	RiskGateBlocked      bool
	BlockReason          string
	StickyBoundAccountID int64
	StickyHonored        *bool
}

// WithDualPoolRiskGateConstraint attaches or tightens a dual-pool tier access
// constraint in ctx. Once set, constraints can only tighten, never widen.
func WithDualPoolRiskGateConstraint(ctx context.Context, constraint DualPoolRiskGateConstraint) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if existing, ok := DualPoolRiskGateConstraintFromContext(ctx); ok {
		merged := existing
		if constraint.BlockBackupTier {
			merged.BlockBackupTier = true
		}
		if constraint.MaxBasePriority > 0 && (merged.MaxBasePriority == 0 || constraint.MaxBasePriority < merged.MaxBasePriority) {
			merged.MaxBasePriority = constraint.MaxBasePriority
		}
		return context.WithValue(ctx, dualPoolRiskGateContextKey, merged)
	}
	return context.WithValue(ctx, dualPoolRiskGateContextKey, constraint)
}

// DualPoolRiskGateConstraintFromContext returns the active risk-gate constraint, if any.
func DualPoolRiskGateConstraintFromContext(ctx context.Context) (DualPoolRiskGateConstraint, bool) {
	if ctx == nil {
		return DualPoolRiskGateConstraint{}, false
	}
	v, ok := ctx.Value(dualPoolRiskGateContextKey).(DualPoolRiskGateConstraint)
	return v, ok
}

// IsAllowedByDualPoolRiskGate checks whether an account may be selected under
// the active risk-gate access constraint. Access is evaluated strictly against
// the account's tier and base Priority (never model-overridden priority), so a
// model priority override (e.g. Opus=5 on Max) cannot bypass a Pro risk gate.
func (a *Account) IsAllowedByDualPoolRiskGate(ctx context.Context) bool {
	if a == nil {
		return false
	}
	c, ok := DualPoolRiskGateConstraintFromContext(ctx)
	if !ok {
		return true
	}
	if c.BlockBackupTier && a.GetPoolTier() == "MAX" {
		return false
	}
	if c.MaxBasePriority > 0 && a.Priority > c.MaxBasePriority {
		return false
	}
	return true
}

// WithDualPoolTraceMeta attaches dual-pool telemetry to the context.
func WithDualPoolTraceMeta(ctx context.Context, meta DualPoolTraceMeta) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, dualPoolTraceMetaContextKey, meta)
}

// DualPoolTraceMetaFromContext extracts dual-pool telemetry from the context.
func DualPoolTraceMetaFromContext(ctx context.Context) (DualPoolTraceMeta, bool) {
	if ctx == nil {
		return DualPoolTraceMeta{}, false
	}
	meta, ok := ctx.Value(dualPoolTraceMetaContextKey).(DualPoolTraceMeta)
	return meta, ok
}

// IsDualPoolEnabled returns true only when this account explicitly belongs to a
// cluster with Pro/Max dual-pool scheduling enabled.
func (a *Account) IsDualPoolEnabled() bool {
	if a == nil || a.Extra == nil {
		return false
	}
	v, ok := a.Extra["anytoken_dual_pool_enabled"]
	if !ok || v == nil {
		return false
	}
	switch b := v.(type) {
	case bool:
		return b
	case string:
		return strings.EqualFold(strings.TrimSpace(b), "true") || strings.TrimSpace(b) == "1"
	case float64:
		return b != 0
	case int:
		return b != 0
	default:
		return false
	}
}

// GetPoolTier returns the normalized AnyToken pool tier ("PRO", "MAX", or "")
// configured in account.Extra["anytoken_pool_tier"].
func (a *Account) GetPoolTier() string {
	if a == nil || a.Extra == nil {
		return ""
	}
	raw := strings.ToUpper(strings.TrimSpace(a.GetExtraString("anytoken_pool_tier")))
	switch raw {
	case "PRO", "MAX":
		return raw
	default:
		return ""
	}
}

// GetStickySessionTTL returns the per-account sticky session TTL configured in
// account.Extra["sticky_session_ttl_minutes"], falling back to the global
// stickySessionTTL (1h) when unset or non-positive.
func (a *Account) GetStickySessionTTL() time.Duration {
	if a != nil && a.Extra != nil {
		if v, ok := a.Extra["sticky_session_ttl_minutes"]; ok {
			if mins := parseExtraInt(v); mins > 0 {
				return time.Duration(mins) * time.Minute
			}
		}
	}
	return stickySessionTTL
}

// GetRiskGateMaxPriority returns the maximum base priority allowed when this
// account triggers a risk/auth/compliance error during failover. Returns 0 when disabled.
func (a *Account) GetRiskGateMaxPriority() int {
	if a == nil || a.Extra == nil {
		return 0
	}
	if v, ok := a.Extra["risk_gate_max_priority"]; ok {
		if maxP := parseExtraInt(v); maxP > 0 {
			return maxP
		}
	}
	return 0
}

// GetEffectivePriorityForModel returns the model-specific priority override from
// account.Extra["model_priority_overrides"] when matched (exact or prefix "*"
// glob), falling back to account.Priority.
func (a *Account) GetEffectivePriorityForModel(model string) int {
	if a == nil {
		return 0
	}
	if model != "" && a.Extra != nil {
		if raw, ok := a.Extra["model_priority_overrides"]; ok {
			if val, matched := matchModelIntRule(raw, model); matched && val > 0 {
				return val
			}
		}
	}
	return a.Priority
}

// GetEffectiveConcurrencyForModel returns the effective concurrency cap for
// requestedModel. When account.Extra["model_concurrency_limits"] matches, it
// returns min(account.Concurrency, limit) (or limit if account.Concurrency <= 0).
func (a *Account) GetEffectiveConcurrencyForModel(model string) int {
	if a == nil {
		return 0
	}
	base := a.Concurrency
	if limit, ok := matchModelIntRule(a.Extra["model_concurrency_limits"], model); ok && (base <= 0 || limit < base) {
		return limit
	}
	return base
}

// Load weighting is independent of the account's hard slot limit. Only an
// explicit model cap changes the configured scheduling denominator.
func (a *Account) loadFactorForModel(model string) int {
	weight := a.EffectiveLoadFactor()
	if limit, ok := matchModelIntRule(a.Extra["model_concurrency_limits"], model); ok && limit < weight && (a.Concurrency <= 0 || limit < a.Concurrency) {
		return limit
	}
	return weight
}

// Record only primary candidates whose capacity was checked by this selection.
type dualPoolCapacityFallback struct {
	observed bool
	priority int
}

// isTemporarilyUnavailableForCapacity reports whether an otherwise enabled
// account is currently cooling down due to soft-sleep threshold, rate limit,
// overload, or quota exhaustion (rather than being paused, errored, or expired).
func (a *Account) isTemporarilyUnavailableForCapacity() bool {
	if a == nil || !a.IsActive() || !a.Schedulable {
		return false
	}
	if a.ClaudeCredentialHeld() || a.ClaudeCredentialExpired() {
		return false
	}
	now := time.Now()
	if a.AutoPauseOnExpired && a.ExpiresAt != nil && !now.Before(*a.ExpiresAt) {
		return false
	}
	if a.OverloadUntil != nil && now.Before(*a.OverloadUntil) {
		return true
	}
	if a.RateLimitResetAt != nil && now.Before(*a.RateLimitResetAt) {
		return true
	}
	if a.TempUnschedulableUntil != nil && now.Before(*a.TempUnschedulableUntil) {
		return true
	}
	return a.SupportsAccountQuota() && a.IsQuotaExceeded()
}

func (f *dualPoolCapacityFallback) unavailable(account *Account, model string) {
	if !account.IsDualPoolEnabled() || account.GetPoolTier() != "PRO" {
		return
	}
	priority := account.GetEffectivePriorityForModel(model)
	if !f.observed || priority < f.priority {
		f.observed = true
		f.priority = priority
	}
}

func (f dualPoolCapacityFallback) appliesTo(account *Account, model string) bool {
	return f.observed && account.IsDualPoolEnabled() && account.GetPoolTier() == "MAX" &&
		f.priority < account.GetEffectivePriorityForModel(model)
}

// IsModelDedicatedLane returns true if the account has an explicit higher
// priority override (smaller value) for the requested model (e.g., Opus on Max).
func (a *Account) IsModelDedicatedLane(model string) bool {
	if a == nil || model == "" {
		return false
	}
	return a.GetEffectivePriorityForModel(model) < a.Priority
}

func matchModelIntRule(raw any, model string) (int, bool) {
	m, ok := raw.(map[string]any)
	if !ok || len(m) == 0 {
		return 0, false
	}
	normModel := strings.ToLower(strings.TrimSpace(model))
	if normModel == "" {
		return 0, false
	}

	// 1. Exact match first (case-insensitive)
	for k, v := range m {
		if strings.ToLower(strings.TrimSpace(k)) == normModel {
			if parsed := parseExtraInt(v); parsed > 0 {
				return parsed, true
			}
		}
	}

	// 2. Longest prefix/wildcard match (e.g. "claude-opus-*", "opus")
	bestLen := -1
	bestVal := 0
	for k, v := range m {
		pattern := strings.ToLower(strings.TrimSpace(k))
		if pattern == "" {
			continue
		}
		matched := false
		matchLen := 0
		if strings.HasSuffix(pattern, "*") {
			prefix := strings.TrimSuffix(pattern, "*")
			if strings.HasPrefix(normModel, prefix) {
				matched = true
				matchLen = len(prefix)
			}
		} else if strings.Contains(normModel, pattern) {
			matched = true
			matchLen = len(pattern)
		}
		if matched && matchLen > bestLen {
			if parsed := parseExtraInt(v); parsed > 0 {
				bestLen = matchLen
				bestVal = parsed
			}
		}
	}
	if bestLen >= 0 {
		return bestVal, true
	}
	return 0, false
}

// ClassifyFailoverRiskGate inspects an upstream failover error to decide whether
// it is a risk/auth/compliance event that must NOT escalate from a front-line
// shield pool (Pro) into a protected backup pool (Max).
//
// Returns:
//   - isRiskOrAuth: true when cross-tier escalation must be blocked (403, 401,
//     400 org-disabled / KYC / content safety / usage policy).
//   - isRequestDeterministic: true when the error is tied to the request content
//     itself (e.g., content safety / usage policy refusal), so retries must stop
//     immediately across all protocols and tiers.
//   - reason: compact machine-readable block reason for trace telemetry.
func ClassifyFailoverRiskGate(statusCode int, body []byte) (isRiskOrAuth bool, isRequestDeterministic bool, reason string) {
	msg := strings.ToLower(strings.TrimSpace(extractUpstreamErrorMessage(body)))
	rawLower := strings.ToLower(string(body))

	if strings.Contains(msg, "usage policy") ||
		strings.Contains(msg, "content policy") ||
		strings.Contains(msg, "content filtering") ||
		strings.Contains(msg, "safety policy") ||
		strings.Contains(msg, "violates our") ||
		strings.Contains(rawLower, "content_filtering") ||
		strings.Contains(rawLower, "usage_policy") {
		return true, true, "compliance_refusal"
	}

	switch statusCode {
	case http.StatusForbidden:
		return true, false, "upstream_403_risk"
	case http.StatusUnauthorized:
		return true, false, "upstream_401_auth"
	case http.StatusBadRequest:
		if strings.Contains(msg, "organization has been disabled") ||
			strings.Contains(msg, "identity verification") ||
			strings.Contains(msg, "account has been disabled") ||
			strings.Contains(msg, "suspended") {
			return true, false, "upstream_400_account_risk"
		}
	case http.StatusTooManyRequests, 529, http.StatusServiceUnavailable, http.StatusBadGateway, http.StatusGatewayTimeout:
		return false, false, ""
	}
	return false, false, ""
}
