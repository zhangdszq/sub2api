package repository

import (
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/stretchr/testify/require"
)

func TestFilterSchedulerExtraPreservesDualPoolFields(t *testing.T) {
	now := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	resetAt := now.Add(2 * time.Hour)

	full := &service.Account{
		ID:               42,
		Platform:         service.PlatformAnthropic,
		Priority:         80,
		Concurrency:      8,
		SessionWindowEnd: &resetAt,
		Extra: map[string]any{
			"anytoken_dual_pool_enabled":   true,
			"anytoken_pool_tier":           "MAX",
			"account_scheduling_threshold": 75,
			"sticky_session_ttl_minutes":   12,
			"risk_gate_max_priority":       20,
			"max_sessions":                 10,
			"session_idle_timeout_minutes": 5,
			"session_window_utilization":   0.76,
			"model_priority_overrides": map[string]any{
				"claude-opus-*": 5,
			},
			"model_concurrency_limits": map[string]any{
				"claude-opus-*": 6,
			},
			"unrelated_blob": "dropped",
		},
	}

	projected := &service.Account{
		ID:               full.ID,
		Platform:         full.Platform,
		Priority:         full.Priority,
		Concurrency:      full.Concurrency,
		SessionWindowEnd: full.SessionWindowEnd,
		Extra:            filterSchedulerExtra(full.Extra),
	}

	require.True(t, projected.IsDualPoolEnabled())
	require.Equal(t, "MAX", projected.GetPoolTier())
	require.Equal(t, 12*time.Minute, projected.GetStickySessionTTL())
	require.Equal(t, 20, projected.GetRiskGateMaxPriority())
	require.Equal(t, 5, projected.GetEffectivePriorityForModel("claude-opus-4-5-20251101"))
	require.Equal(t, 6, projected.GetEffectiveConcurrencyForModel("claude-opus-4-5-20251101"))
	require.Equal(t, 8, projected.GetEffectiveConcurrencyForModel("claude-sonnet-4-6"))
	require.Nil(t, projected.Extra["unrelated_blob"])

	decision := service.EvaluateAccountSchedulingThreshold(projected, nil, now)
	require.True(t, decision.ShouldPause)
	require.Equal(t, 75, decision.ThresholdPercent)
}
