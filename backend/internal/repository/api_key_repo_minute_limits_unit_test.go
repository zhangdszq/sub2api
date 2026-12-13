//go:build unit

package repository

import (
	"context"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/stretchr/testify/require"
)

func TestAPIKeyRepository_PersistsMinuteLimitsAndOverflowGroup(t *testing.T) {
	ctx := context.Background()
	repo, client := newAPIKeyRepoSQLite(t)

	user := mustCreateAPIKeyRepoUser(t, ctx, client, "minute-limits@example.com")
	overflow := int64(77)
	key := &service.APIKey{UserID: user.ID, Key: "sk-minute-limits-0001", Name: "dept", Status: service.StatusActive,
		RPMLimit: 60, TPMLimit: 5000, OverflowGroupID: &overflow}
	require.NoError(t, repo.Create(ctx, key))

	got, err := repo.GetByKeyForAuth(ctx, key.Key)
	require.NoError(t, err)
	require.Equal(t, 60, got.RPMLimit)
	require.Equal(t, 5000, got.TPMLimit)
	require.Equal(t, overflow, *got.OverflowGroupID)

	// 只声明分钟限额时溢出分组不被改动；声明 OverflowGroupID 且为 nil 时清空。
	key.RPMLimit, key.TPMLimit, key.OverflowGroupID = 0, 10, nil
	require.NoError(t, repo.Update(ctx, key, service.APIKeyUpdateFields{MinuteLimits: true}))
	got, err = repo.GetByID(ctx, key.ID)
	require.NoError(t, err)
	require.Equal(t, 0, got.RPMLimit)
	require.Equal(t, 10, got.TPMLimit)
	require.Equal(t, overflow, *got.OverflowGroupID)

	require.NoError(t, repo.Update(ctx, key, service.APIKeyUpdateFields{OverflowGroupID: true}))
	got, err = repo.GetByID(ctx, key.ID)
	require.NoError(t, err)
	require.Nil(t, got.OverflowGroupID)
}
