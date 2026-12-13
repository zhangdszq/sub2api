//go:build unit

package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func fableHold() map[string]any {
	return map[string]any{
		"claude-fable-5-2": map[string]any{
			"rate_limited_at":     "2026-12-13T00:00:00Z",
			"rate_limit_reset_at": "2099-12-13T00:00:00Z",
			"reason":              "anthropic_fable_credits_required",
		},
	}
}

// AnyToken 控制面对 Claude 账号的例行同步每次都从零构造 extra 整包 PUT，
// 不能因此抹掉网关刚写入的模型级冷却。
func TestUpdateAccount_RoutineExtraReplacePreservesModelRateLimits(t *testing.T) {
	hold := fableHold()
	repo := &updateAccountOveragesRepoStub{account: &Account{
		ID: 201, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Status: StatusActive,
		Extra: map[string]any{"anytoken_account_id": 9, modelRateLimitsKey: hold},
	}}

	updated, err := (&adminServiceImpl{accountRepo: repo}).UpdateAccount(context.Background(), 201, &UpdateAccountInput{
		Extra: map[string]any{"anytoken_account_id": 9, "anytoken_pool_tier": "PRO"},
	})

	require.NoError(t, err)
	require.Equal(t, hold, updated.Extra[modelRateLimitsKey])
	require.Equal(t, "PRO", updated.Extra["anytoken_pool_tier"])
}

// 编辑表单带回的旧快照不能把已被清除的冷却写回。
func TestUpdateAccount_StaleIncomingModelRateLimitsAreDropped(t *testing.T) {
	repo := &updateAccountOveragesRepoStub{account: &Account{
		ID: 202, Platform: PlatformOpenAI, Type: AccountTypeAPIKey, Status: StatusActive,
		Extra: map[string]any{"custom": "old"},
	}}

	updated, err := (&adminServiceImpl{accountRepo: repo}).UpdateAccount(context.Background(), 202, &UpdateAccountInput{
		Extra: map[string]any{"custom": "new", modelRateLimitsKey: fableHold()},
	})

	require.NoError(t, err)
	require.NotContains(t, updated.Extra, modelRateLimitsKey)
	require.Equal(t, "new", updated.Extra["custom"])
}

// 仓储层在行锁内用最新行再调一次；期间新写入的冷却必须保留，期间被清除的不能复活。
func TestPreserveAnthropicUsageObservations_MirrorsModelRateLimits(t *testing.T) {
	hold := fableHold()
	dst := map[string]any{"anytoken_account_id": 9}
	PreserveAnthropicUsageObservations(dst, map[string]any{modelRateLimitsKey: hold})
	require.Equal(t, hold, dst[modelRateLimitsKey])

	dst = map[string]any{modelRateLimitsKey: hold}
	PreserveAnthropicUsageObservations(dst, map[string]any{})
	require.NotContains(t, dst, modelRateLimitsKey)
}
