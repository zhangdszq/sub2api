//go:build unit

package service

import (
	"context"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	"github.com/stretchr/testify/require"
)

// groupScopedOpenAISnapshotCache 按 bucket 分组返回快照账号，模拟主池与溢出池。
type groupScopedOpenAISnapshotCache struct {
	*openAISnapshotCacheStub
}

func (s groupScopedOpenAISnapshotCache) GetSnapshot(ctx context.Context, bucket SchedulerBucket) ([]*Account, bool, error) {
	all, hit, err := s.openAISnapshotCacheStub.GetSnapshot(ctx, bucket)
	var out []*Account
	for _, account := range all {
		if openAIStickyAccountMatchesGroup(account, &bucket.GroupID) {
			out = append(out, account)
		}
	}
	return out, hit, err
}

func newOpenAICrossPoolFixture(t *testing.T) (*OpenAIGatewayService, context.Context, *schedulerTestGatewayCache, *Account) {
	t.Helper()
	resetOpenAIAdvancedSchedulerSettingCacheForTest()
	account := func(id, groupID int64) *Account {
		return &Account{ID: id, Platform: PlatformOpenAI, Type: AccountTypeAPIKey, Status: StatusActive, Schedulable: true,
			Concurrency: 1, GroupIDs: []int64{groupID}, AccountGroups: []AccountGroup{{AccountID: id, GroupID: groupID}}}
	}
	primary, overflow := account(41, crossPoolKeyGroupID), account(42, crossPoolOverflowGroupID)
	groups := map[int64]*Group{
		crossPoolKeyGroupID:      {ID: crossPoolKeyGroupID, Platform: PlatformOpenAI, Status: StatusActive, Hydrated: true},
		crossPoolOverflowGroupID: {ID: crossPoolOverflowGroupID, Platform: PlatformOpenAI, Status: StatusActive, Hydrated: true},
	}
	snapshotCache := groupScopedOpenAISnapshotCache{&openAISnapshotCacheStub{
		snapshotAccounts: []*Account{primary, overflow},
		accountsByID:     map[int64]*Account{primary.ID: primary, overflow.ID: overflow},
	}}
	cfg := &config.Config{RunMode: config.RunModeStandard}
	cache := &schedulerTestGatewayCache{}
	svc := &OpenAIGatewayService{
		accountRepo:        schedulerTestOpenAIAccountRepo{accounts: []Account{*primary, *overflow}},
		cache:              cache,
		cfg:                cfg,
		concurrencyService: NewConcurrencyService(schedulerTestConcurrencyCache{}),
		schedulerSnapshot:  &SchedulerSnapshotService{cache: snapshotCache, groupRepo: &mockGroupRepoForGateway{groups: groups}},
	}
	ctx := context.WithValue(context.Background(), ctxkey.Group, groups[crossPoolKeyGroupID])
	ctx = WithAPIKeyOverflowScope(ctx, &APIKey{GroupID: int64Ptr(crossPoolKeyGroupID), OverflowGroupID: int64Ptr(crossPoolOverflowGroupID)})
	return svc, ctx, cache, primary
}

func TestOpenAICrossPoolOverflow_PrimaryUnavailableSelectsOverflowWithoutSticky(t *testing.T) {
	svc, ctx, cache, primary := newOpenAICrossPoolFixture(t)
	until := time.Now().Add(time.Hour)
	primary.TempUnschedulableUntil = &until
	keyGroupID := crossPoolKeyGroupID

	sel, decision, err := svc.SelectAccountWithSchedulerForCapability(ctx, &keyGroupID, "", "sess", "gpt-5.1", nil,
		OpenAIUpstreamTransportAny, OpenAIEndpointCapabilityChatCompletions, false, false, true)
	require.NoError(t, err)
	require.Equal(t, int64(42), sel.Account.ID)
	require.True(t, sel.CrossPoolOverflow)
	require.Equal(t, crossPoolOverflowGroupID, sel.OverflowGroupID)
	require.Equal(t, int64(42), decision.SelectedAccountID)

	// handler 在准入后按 Key 分组写粘性绑定，溢出账号必须被跳过。
	require.NoError(t, svc.BindStickySessionAfterProfitAdmission(ctx, &keyGroupID, "sess", sel.Account.ID))
	require.Empty(t, cache.sessionBindings)

	// 不可迁移的 previous_response_id 续链不溢出。
	_, _, err = svc.SelectAccountWithSchedulerForCapability(ctx, &keyGroupID, "resp_1", "sess", "gpt-5.1", nil,
		OpenAIUpstreamTransportAny, OpenAIEndpointCapabilityChatCompletions, false, false, true)
	require.ErrorIs(t, err, ErrNoAvailableAccounts)
}

func TestOpenAICrossPoolOverflow_PrimaryHealthyKeepsStickyBinding(t *testing.T) {
	svc, ctx, cache, _ := newOpenAICrossPoolFixture(t)
	keyGroupID := crossPoolKeyGroupID
	sel, _, err := svc.SelectAccountWithSchedulerForCapability(ctx, &keyGroupID, "", "sess", "gpt-5.1", nil,
		OpenAIUpstreamTransportAny, OpenAIEndpointCapabilityChatCompletions, false, false, true)
	require.NoError(t, err)
	require.Equal(t, int64(41), sel.Account.ID)
	require.False(t, sel.CrossPoolOverflow)
	require.NoError(t, svc.BindStickySessionAfterProfitAdmission(ctx, &keyGroupID, "sess", sel.Account.ID))
	require.NotEmpty(t, cache.sessionBindings)
}

type channelOverflowRepo struct{ schedulerTestOpenAIAccountRepo }

func (channelOverflowRepo) AnyTokenAliasOwners(ctx context.Context, groupID int64, model string) (map[int64]string, error) {
	if groupID == crossPoolKeyGroupID && model == "team-fast" {
		return map[int64]string{41: "gpt-5.1"}, nil
	}
	return nil, nil
}

func TestAnyTokenChannelAliasCannotSpillToUnmappedOverflow(t *testing.T) {
	svc, ctx, _, primary := newOpenAICrossPoolFixture(t)
	svc.accountRepo = channelOverflowRepo{svc.accountRepo.(schedulerTestOpenAIAccountRepo)}
	until := time.Now().Add(time.Hour)
	primary.TempUnschedulableUntil = &until
	keyGroupID := crossPoolKeyGroupID
	sel, _, err := svc.SelectAccountWithSchedulerForCapability(ctx, &keyGroupID, "", "sess", "team-fast", nil,
		OpenAIUpstreamTransportAny, OpenAIEndpointCapabilityChatCompletions, false, false, true)
	require.Error(t, err)
	require.Nil(t, sel)
}
