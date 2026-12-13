//go:build unit

package service

import (
	"context"
	"testing"

	infraerrors "github.com/Wei-Shaw/sub2api/internal/pkg/errors"
	"github.com/stretchr/testify/require"
)

// 桥接 Key 契约（3.1）：rpm_limit / tpm_limit / overflow_group_id / reset_quota 与建 Key 豁免。

func bridgeLimitGroups() *mockGroupRepoForGateway {
	return &mockGroupRepoForGateway{groups: map[int64]*Group{
		10: {ID: 10, Platform: PlatformAnthropic, Status: StatusActive},
		20: {ID: 20, Platform: PlatformAnthropic, Status: StatusActive},
		30: {ID: 30, Platform: PlatformOpenAI, Status: StatusActive},
	}}
}

func TestAPIKeyCreate_PersistsMinuteLimitsAndOverflowGroup(t *testing.T) {
	repo, cache := newCreateLimitStubs()
	svc := newCreateLimitService(repo, cache, 0, 0)
	svc.groupRepo = bridgeLimitGroups()

	key, err := svc.Create(context.Background(), 7, CreateAPIKeyRequest{
		Name: "dept", GroupID: int64Ptr(10), RPMLimit: 60, TPMLimit: 1000, OverflowGroupID: int64Ptr(20),
	})
	require.NoError(t, err)
	require.Len(t, repo.created, 1)
	require.Equal(t, 60, key.RPMLimit)
	require.Equal(t, 1000, key.TPMLimit)
	require.Equal(t, int64(20), *key.OverflowGroupID)

	// overflow_group_id=0 与缺省一样表示不溢出。
	key, err = svc.Create(context.Background(), 7, CreateAPIKeyRequest{Name: "dept", GroupID: int64Ptr(10), OverflowGroupID: int64Ptr(0)})
	require.NoError(t, err)
	require.Nil(t, key.OverflowGroupID)
}

func TestAPIKeyCreate_RejectsInvalidOverflowGroupAndLimits(t *testing.T) {
	cases := []struct {
		name string
		req  CreateAPIKeyRequest
		want error
	}{
		{name: "self", req: CreateAPIKeyRequest{GroupID: int64Ptr(10), OverflowGroupID: int64Ptr(10)}, want: ErrAPIKeyOverflowGroupInvalid},
		{name: "missing", req: CreateAPIKeyRequest{GroupID: int64Ptr(10), OverflowGroupID: int64Ptr(999)}, want: ErrAPIKeyOverflowGroupInvalid},
		{name: "platform mismatch", req: CreateAPIKeyRequest{GroupID: int64Ptr(10), OverflowGroupID: int64Ptr(30)}, want: ErrAPIKeyOverflowGroupInvalid},
		{name: "key without group", req: CreateAPIKeyRequest{OverflowGroupID: int64Ptr(20)}, want: ErrAPIKeyOverflowGroupInvalid},
		{name: "negative rpm", req: CreateAPIKeyRequest{GroupID: int64Ptr(10), RPMLimit: -1}, want: ErrAPIKeyMinuteLimitInvalid},
		{name: "negative tpm", req: CreateAPIKeyRequest{GroupID: int64Ptr(10), TPMLimit: -1}, want: ErrAPIKeyMinuteLimitInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo, cache := newCreateLimitStubs()
			svc := newCreateLimitService(repo, cache, 0, 0)
			svc.groupRepo = bridgeLimitGroups()
			tc.req.Name = "dept"
			_, err := svc.Create(context.Background(), 7, tc.req)
			require.ErrorIs(t, err, tc.want)
			require.Equal(t, 400, infraerrors.Code(err))
			require.Empty(t, repo.created)
		})
	}
}

func TestAPIKeyCreate_SkipCreateLimitsBypassesPerUserCaps(t *testing.T) {
	repo, cache := newCreateLimitStubs()
	repo.activeCount = 500
	svc := newCreateLimitService(repo, cache, 200, 1)

	for i := 0; i < 3; i++ {
		_, err := svc.Create(context.Background(), 7, CreateAPIKeyRequest{Name: "dept", SkipCreateLimits: true})
		require.NoError(t, err)
	}
	require.Len(t, repo.created, 3)
	require.Zero(t, cache.createCounts[7], "bridge creates must not consume the hourly create budget")

	// 普通自助建 Key 仍受限。
	_, err := svc.Create(context.Background(), 7, CreateAPIKeyRequest{Name: "self"})
	require.ErrorIs(t, err, ErrAPIKeyCountExceeded)
}

func newBridgeUpdateService(key *APIKey) (*APIKeyService, *updateFieldsAPIKeyRepoStub, *apiKeyCacheStub) {
	repo := &updateFieldsAPIKeyRepoStub{key: key}
	cache := &apiKeyCacheStub{}
	return &APIKeyService{
		apiKeyRepo: repo,
		userRepo:   &userRepoStub{user: &User{ID: 7}},
		groupRepo:  bridgeLimitGroups(),
		cache:      cache,
	}, repo, cache
}

func TestAPIKeyUpdate_MinuteLimitsAndOverflowGroup(t *testing.T) {
	svc, repo, _ := newBridgeUpdateService(&APIKey{ID: 1, UserID: 7, Key: "sk-a", GroupID: int64Ptr(10), RPMLimit: 5, Status: StatusActive})
	rpm, tpm := 0, 3000
	updated, err := svc.Update(context.Background(), 1, 7, UpdateAPIKeyRequest{RPMLimit: &rpm, TPMLimit: &tpm, OverflowGroupID: int64Ptr(20)})
	require.NoError(t, err)
	require.Equal(t, 0, updated.RPMLimit)
	require.Equal(t, 3000, updated.TPMLimit)
	require.Equal(t, int64(20), *updated.OverflowGroupID)
	require.Equal(t, APIKeyUpdateFields{MinuteLimits: true, OverflowGroupID: true}, repo.updateFields[0])

	// 0 = 清除溢出分组；缺省 = 不改。
	repo.key.OverflowGroupID = int64Ptr(20)
	updated, err = svc.Update(context.Background(), 1, 7, UpdateAPIKeyRequest{OverflowGroupID: int64Ptr(0)})
	require.NoError(t, err)
	require.Nil(t, updated.OverflowGroupID)
	require.Equal(t, APIKeyUpdateFields{OverflowGroupID: true}, repo.updateFields[1])

	name := "renamed"
	updated, err = svc.Update(context.Background(), 1, 7, UpdateAPIKeyRequest{Name: &name, GroupID: int64Ptr(10)})
	require.NoError(t, err)
	require.Equal(t, int64(20), *updated.OverflowGroupID)
	require.Equal(t, APIKeyUpdateFields{Name: true, GroupID: true}, repo.updateFields[2])
}

func TestAPIKeyUpdate_RevalidatesOverflowWhenGroupChanges(t *testing.T) {
	svc, repo, _ := newBridgeUpdateService(&APIKey{ID: 1, UserID: 7, Key: "sk-a", GroupID: int64Ptr(10), OverflowGroupID: int64Ptr(20), Status: StatusActive})
	_, err := svc.Update(context.Background(), 1, 7, UpdateAPIKeyRequest{GroupID: int64Ptr(20)})
	require.ErrorIs(t, err, ErrAPIKeyOverflowGroupInvalid)
	require.Empty(t, repo.updateFields)

	_, err = svc.Update(context.Background(), 1, 7, UpdateAPIKeyRequest{OverflowGroupID: int64Ptr(30)})
	require.ErrorIs(t, err, ErrAPIKeyOverflowGroupInvalid)

	updated, err := svc.Update(context.Background(), 1, 7, UpdateAPIKeyRequest{GroupID: int64Ptr(20), OverflowGroupID: int64Ptr(10)})
	require.NoError(t, err)
	require.Equal(t, int64(10), *updated.OverflowGroupID)
}

func TestAPIKeyUpdate_ResetQuotaClearsUsageAndInvalidatesAuthCache(t *testing.T) {
	svc, repo, cache := newBridgeUpdateService(&APIKey{ID: 1, UserID: 7, Key: "sk-a", Quota: 10, QuotaUsed: 12, Status: StatusAPIKeyQuotaExhausted})
	reset := true
	updated, err := svc.Update(context.Background(), 1, 7, UpdateAPIKeyRequest{ResetQuota: &reset})
	require.NoError(t, err)
	require.Zero(t, updated.QuotaUsed)
	require.Equal(t, StatusActive, updated.Status)
	require.Equal(t, APIKeyUpdateFields{QuotaUsed: true, Status: true}, repo.updateFields[0])
	require.Contains(t, cache.deleteAuthKeys, svc.authCacheKey("sk-a"))
}

func TestAPIKeyAuthSnapshotCarriesMinuteLimitsAndOverflow(t *testing.T) {
	svc := &APIKeyService{}
	key := &APIKey{ID: 1, UserID: 7, Key: "sk-a", GroupID: int64Ptr(10), RPMLimit: 6, TPMLimit: 7,
		OverflowGroupID: int64Ptr(20), User: &User{ID: 7}}
	snapshot := svc.snapshotFromAPIKey(context.Background(), key)
	require.Equal(t, apiKeyAuthSnapshotVersion, snapshot.Version)
	restored := svc.snapshotToAPIKey("sk-a", snapshot)
	require.Equal(t, 6, restored.RPMLimit)
	require.Equal(t, 7, restored.TPMLimit)
	require.Equal(t, int64(20), *restored.OverflowGroupID)
}
