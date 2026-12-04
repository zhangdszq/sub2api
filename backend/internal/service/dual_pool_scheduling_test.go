package service

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestDualPoolAccountHelpersAndRiskGateAccessSeparation(t *testing.T) {
	pro := &Account{
		ID:          1,
		Platform:    PlatformAnthropic,
		Priority:    10,
		Concurrency: 12,
		Extra: map[string]any{
			"anytoken_dual_pool_enabled": true,
			"anytoken_pool_tier":         "pro",
			"sticky_session_ttl_minutes": 30,
			"risk_gate_max_priority":     20,
		},
	}
	maxAcc := &Account{
		ID:          2,
		Platform:    PlatformAnthropic,
		Priority:    80,
		Concurrency: 8,
		Extra: map[string]any{
			"anytoken_dual_pool_enabled": true,
			"anytoken_pool_tier":         "MAX",
			"sticky_session_ttl_minutes": 12,
			"model_priority_overrides": map[string]any{
				"claude-opus-*": 5,
			},
			"model_concurrency_limits": map[string]any{
				"claude-opus-*": 6,
			},
		},
	}

	require.True(t, pro.IsDualPoolEnabled())
	require.Equal(t, "PRO", pro.GetPoolTier())
	require.Equal(t, 30*time.Minute, pro.GetStickySessionTTL())
	require.Equal(t, 20, pro.GetRiskGateMaxPriority())

	require.True(t, maxAcc.IsDualPoolEnabled())
	require.Equal(t, "MAX", maxAcc.GetPoolTier())
	require.Equal(t, 12*time.Minute, maxAcc.GetStickySessionTTL())
	require.Equal(t, 5, maxAcc.GetEffectivePriorityForModel("claude-opus-4-5-20251101"))
	require.Equal(t, 6, maxAcc.GetEffectiveConcurrencyForModel("claude-opus-4-5-20251101"))
	require.True(t, maxAcc.IsModelDedicatedLane("claude-opus-4-5-20251101"))

	// Access control vs ordering separation (Finding #5):
	// Even though maxAcc has effective priority 5 for Opus, the risk gate MUST
	// still block maxAcc based on base Priority (80 > 20) and tier ("MAX").
	riskCtx := WithDualPoolRiskGateConstraint(context.Background(), DualPoolRiskGateConstraint{
		MaxBasePriority: 20,
		BlockBackupTier: true,
	})
	require.True(t, pro.IsAllowedByDualPoolRiskGate(riskCtx))
	require.False(t, maxAcc.IsAllowedByDualPoolRiskGate(riskCtx))

	// A held or expired Claude OAuth credential is an auth outage, not capacity overflow.
	future := time.Now().Add(30 * time.Minute)
	past := time.Now().Add(-5 * time.Minute).Format(time.RFC3339)
	heldPro := &Account{
		ID:                     3,
		Platform:               PlatformAnthropic,
		Type:                   AccountTypeOAuth,
		Status:                 StatusActive,
		Schedulable:            true,
		TempUnschedulableUntil: &future,
		Extra:                  map[string]any{ClaudeCredentialHoldKey: true},
	}
	expiredPro := &Account{
		ID:                     4,
		Platform:               PlatformAnthropic,
		Type:                   AccountTypeOAuth,
		Status:                 StatusActive,
		Schedulable:            true,
		TempUnschedulableUntil: &future,
		Credentials:            map[string]any{"expires_at": past},
	}
	require.False(t, heldPro.isTemporarilyUnavailableForCapacity())
	require.False(t, expiredPro.isTemporarilyUnavailableForCapacity())
}

func TestAccountSchedulingThresholdReadsFromExtraFallback(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	resetAt := now.Add(2 * time.Hour)

	maxAcc := &Account{
		ID:               10,
		Platform:         PlatformAnthropic,
		SessionWindowEnd: &resetAt,
		Credentials: map[string]any{
			"account_scheduling_threshold": "",
		},
		Extra: map[string]any{
			"account_scheduling_threshold": 75,
			"session_window_utilization":   0.76,
		},
	}
	decision := EvaluateAccountSchedulingThreshold(maxAcc, nil, now)
	require.True(t, decision.ShouldPause)
	require.Equal(t, 75, decision.ThresholdPercent)
	require.Equal(t, "5h", decision.Window)
}

func TestAnyTokenTracePayloadZeroActualCostAndFlatPoolNoOverflow(t *testing.T) {
	// Regression for Finding #2 & #17:
	// ActualCost=0 with TotalCost=0.25 must report cost_usd=0 and original_cost_usd=0.25,
	// and a flat-pool Max account (dual_pool_enabled unset) must NOT be marked overflow.
	flatMax := &Account{
		ID:       33,
		Name:     "ACC-FLAT-MAX",
		Platform: PlatformAnthropic,
		Priority: 50,
		Extra: map[string]any{
			"anytoken_pool_tier": "MAX",
		},
	}
	usage := &UsageLog{
		ID:             9001,
		AccountID:      33,
		Account:        flatMax,
		RequestedModel: "claude-sonnet-4-6",
		ActualCost:     0,
		TotalCost:      0.25,
		CreatedAt:      time.Now(),
	}
	payload := buildAnyTokenTracePayloadWithContext(context.Background(), usage)
	require.Equal(t, 0.0, payload.CostUSD)
	require.Equal(t, 0.25, payload.OriginalCostUSD)
	require.False(t, payload.IsOverflow)
	require.False(t, payload.IsOpusDedicated)
	require.False(t, payload.RiskGateBlocked)
}

func TestClassifyFailoverRiskGate(t *testing.T) {
	isRisk, det, reason := ClassifyFailoverRiskGate(http.StatusForbidden, []byte(`{"error":{"message":"Account flagged"}}`))
	require.True(t, isRisk)
	require.False(t, det)
	require.Equal(t, "upstream_403_risk", reason)

	isRisk, det, reason = ClassifyFailoverRiskGate(http.StatusBadRequest, []byte(`{"error":{"message":"This request violates our usage policy"}}`))
	require.True(t, isRisk)
	require.True(t, det)
	require.Equal(t, "compliance_refusal", reason)

	isRisk, det, reason = ClassifyFailoverRiskGate(http.StatusTooManyRequests, []byte(`{"error":{"message":"rate limit exceeded"}}`))
	require.False(t, isRisk)
	require.False(t, det)
	require.Empty(t, reason)
}
