package handler

import (
	"context"
	"net/http"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/stretchr/testify/require"
)

func TestFailoverState_ApplyDualPoolRiskGate(t *testing.T) {
	proAccount := &service.Account{
		ID:       101,
		Platform: service.PlatformAnthropic,
		Priority: 10,
		Extra: map[string]any{
			"anytoken_dual_pool_enabled": true,
			"anytoken_pool_tier":         "PRO",
			"risk_gate_max_priority":     20,
		},
	}
	maxWithOpusOverride := &service.Account{
		ID:       202,
		Platform: service.PlatformAnthropic,
		Priority: 80,
		Extra: map[string]any{
			"anytoken_dual_pool_enabled": true,
			"anytoken_pool_tier":         "MAX",
			"model_priority_overrides": map[string]any{
				"claude-opus-*": 5,
			},
		},
	}
	plainAccount := &service.Account{
		ID:       303,
		Platform: service.PlatformAnthropic,
		Priority: 50,
	}

	t.Run("first choice Max has no overflow without observed fallback", func(t *testing.T) {
		fs := NewFailoverState(3, false)
		nilMeta := fs.BuildSelectionTraceMeta(nil, "example")
		require.False(t, nilMeta.IsOverflow)
		require.False(t, nilMeta.IsOpusDedicated)
		direct := fs.BuildDualPoolTraceMeta(maxWithOpusOverride, "example")
		require.False(t, direct.IsOverflow)
		require.False(t, direct.BackupTierRestricted)
		selected := &service.AccountSelectionResult{Account: maxWithOpusOverride, ProCapacityFallback: true}
		require.True(t, fs.BuildSelectionTraceMeta(selected, "example").IsOverflow)
	})

	t.Run("403 on Pro blocks Max even when Max has Opus priority override 5", func(t *testing.T) {
		fs := NewFailoverState(3, false)
		stopNow := fs.ApplyDualPoolRiskGate(proAccount, &service.UpstreamFailoverError{
			StatusCode:   http.StatusForbidden,
			ResponseBody: []byte(`{"error":{"message":"Forbidden by risk control"}}`),
		})
		require.False(t, stopNow)
		require.True(t, fs.RiskGateTriggered)
		require.Equal(t, "upstream_403_risk", fs.BlockReason)

		ctx := fs.SelectionContext(context.Background())
		require.True(t, proAccount.IsAllowedByDualPoolRiskGate(ctx))
		require.False(t, maxWithOpusOverride.IsAllowedByDualPoolRiskGate(ctx))

		// If another Pro account later succeeds with 200, trace must NOT mark risk_gate_blocked=true (Finding #12)
		meta := fs.BuildDualPoolTraceMeta(proAccount, "claude-sonnet-4-6")
		require.False(t, meta.RiskGateBlocked)
		require.True(t, meta.RiskGateTriggered)
		require.True(t, meta.BackupTierRestricted)
	})

	t.Run("compliance refusal stops immediately even on account without risk_gate_max_priority", func(t *testing.T) {
		fs := NewFailoverState(3, false)
		stopNow := fs.ApplyDualPoolRiskGate(plainAccount, &service.UpstreamFailoverError{
			StatusCode:   http.StatusBadRequest,
			ResponseBody: []byte(`{"error":{"message":"Request violates our content policy"}}`),
		})
		require.True(t, stopNow)
		require.True(t, fs.RiskGateTriggered)
		require.Equal(t, "compliance_refusal", fs.BlockReason)
	})

	t.Run("429 capacity error on Pro permits smooth overflow to Max", func(t *testing.T) {
		fs := NewFailoverState(3, false)
		stopNow := fs.ApplyDualPoolRiskGate(proAccount, &service.UpstreamFailoverError{
			StatusCode:   http.StatusTooManyRequests,
			ResponseBody: []byte(`{"error":{"message":"rate limit exceeded"}}`),
		})
		require.False(t, stopNow)
		require.False(t, fs.RiskGateTriggered)
		require.Nil(t, fs.RiskGateConstraint)

		meta := fs.BuildDualPoolTraceMeta(maxWithOpusOverride, "claude-sonnet-4-6")
		require.True(t, meta.IsOverflow)
		require.False(t, meta.IsOpusDedicated)

		opusMeta := fs.BuildDualPoolTraceMeta(maxWithOpusOverride, "claude-opus-4-5")
		require.False(t, opusMeta.IsOverflow)
		require.True(t, opusMeta.IsOpusDedicated)
	})

	t.Run("credential hold 503 does not mark overflow or trigger backoff/reset", func(t *testing.T) {
		fs := NewFailoverState(3, false)
		credErr := &service.UpstreamFailoverError{
			StatusCode: http.StatusServiceUnavailable,
			Stage:      service.GatewayFailureStageAccountAuth,
			Scope:      service.GatewayFailureScopeAccount,
			Reason:     service.GatewayFailureReason("claude_credential_held"),
		}
		stopNow := fs.ApplyDualPoolRiskGate(proAccount, credErr)
		require.False(t, stopNow)
		require.False(t, fs.BuildDualPoolTraceMeta(maxWithOpusOverride, "claude-sonnet-4-6").IsOverflow)

		fs.LastFailoverErr = credErr
		fs.FailedAccountIDs[proAccount.ID] = struct{}{}
		require.Equal(t, FailoverExhausted, fs.HandleSelectionExhausted(context.Background()))
		require.Contains(t, fs.FailedAccountIDs, proAccount.ID)
	})

	t.Run("503 after 403 risk gate does not clear failed Pro accounts", func(t *testing.T) {
		fs := NewFailoverState(3, false)
		fs.ApplyDualPoolRiskGate(proAccount, &service.UpstreamFailoverError{
			StatusCode:   http.StatusForbidden,
			ResponseBody: []byte(`{"error":{"message":"Forbidden"}}`),
		})
		fs.FailedAccountIDs[proAccount.ID] = struct{}{}
		fs.LastFailoverErr = &service.UpstreamFailoverError{StatusCode: http.StatusServiceUnavailable}
		require.Equal(t, FailoverExhausted, fs.HandleSelectionExhausted(context.Background()))
		require.Contains(t, fs.FailedAccountIDs, proAccount.ID)
	})
}
