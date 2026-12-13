//go:build unit

package service

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	"github.com/stretchr/testify/require"
)

const (
	crossPoolKeyGroupID      = int64(10)
	crossPoolOverflowGroupID = int64(20)
	crossPoolModel           = "claude-sonnet-4-6"
)

// groupScopedAccountRepo 让 mock 账号仓库按分组成员关系过滤，模拟主池与溢出池两个号池。
type groupScopedAccountRepo struct {
	*mockAccountRepoForPlatform
}

func (r groupScopedAccountRepo) ListSchedulableByGroupIDAndPlatforms(ctx context.Context, groupID int64, platforms []string) ([]Account, error) {
	all, err := r.mockAccountRepoForPlatform.ListSchedulableByPlatforms(ctx, platforms)
	return filterAccountsByGroup(all, groupID), err
}

func (r groupScopedAccountRepo) ListSchedulableByGroupIDAndPlatform(ctx context.Context, groupID int64, platform string) ([]Account, error) {
	all, err := r.mockAccountRepoForPlatform.ListSchedulableByPlatform(ctx, platform)
	return filterAccountsByGroup(all, groupID), err
}

func filterAccountsByGroup(accounts []Account, groupID int64) []Account {
	var out []Account
	for i := range accounts {
		if openAIStickyAccountMatchesGroup(&accounts[i], &groupID) {
			out = append(out, accounts[i])
		}
	}
	return out
}

type crossPoolFixture struct {
	svc         *GatewayService
	ctx         context.Context
	cache       *mockGatewayCacheForPlatform
	concurrency *mockConcurrencyCache
	repo        *mockAccountRepoForPlatform
	groups      map[int64]*Group
}

func crossPoolAccount(id, groupID int64, priority int) Account {
	return Account{
		ID: id, Platform: PlatformAnthropic, Type: AccountTypeAPIKey, Priority: priority,
		Status: StatusActive, Schedulable: true, Concurrency: 5,
		GroupIDs: []int64{groupID}, AccountGroups: []AccountGroup{{AccountID: id, GroupID: groupID}},
	}
}

// 主池（10）只有账号 #1；溢出池（20）有 #2、#3。
func newCrossPoolFixture(t *testing.T, batch bool, withOverflow bool) *crossPoolFixture {
	t.Helper()
	groups := map[int64]*Group{
		crossPoolKeyGroupID:      {ID: crossPoolKeyGroupID, Name: "pool-a", Platform: PlatformAnthropic, Status: StatusActive, Hydrated: true},
		crossPoolOverflowGroupID: {ID: crossPoolOverflowGroupID, Name: "pool-b", Platform: PlatformAnthropic, Status: StatusActive, Hydrated: true},
	}
	repo := &mockAccountRepoForPlatform{
		accounts: []Account{
			crossPoolAccount(1, crossPoolKeyGroupID, 1),
			crossPoolAccount(2, crossPoolOverflowGroupID, 1),
			crossPoolAccount(3, crossPoolOverflowGroupID, 2),
		},
		accountsByID: map[int64]*Account{},
	}
	for i := range repo.accounts {
		repo.accountsByID[repo.accounts[i].ID] = &repo.accounts[i]
	}
	cfg := testConfig()
	cfg.Gateway.Scheduling.LoadBatchEnabled = batch
	cache := &mockGatewayCacheForPlatform{sessionBindings: map[string]int64{}}
	concurrency := &mockConcurrencyCache{}
	svc := &GatewayService{
		accountRepo:        groupScopedAccountRepo{repo},
		groupRepo:          &mockGroupRepoForGateway{groups: groups},
		cache:              cache,
		cfg:                cfg,
		concurrencyService: NewConcurrencyService(concurrency),
	}
	ctx := context.WithValue(context.Background(), ctxkey.Group, groups[crossPoolKeyGroupID])
	key := &APIKey{ID: 1, GroupID: int64Ptr(crossPoolKeyGroupID)}
	if withOverflow {
		key.OverflowGroupID = int64Ptr(crossPoolOverflowGroupID)
	}
	ctx = WithAPIKeyOverflowScope(ctx, key)
	return &crossPoolFixture{svc: svc, ctx: ctx, cache: cache, concurrency: concurrency, repo: repo, groups: groups}
}

func (f *crossPoolFixture) blockPrimary() {
	until := time.Now().Add(time.Hour)
	f.repo.accounts[0].TempUnschedulableUntil = &until
}

func (f *crossPoolFixture) selectAccount(t *testing.T, excluded map[int64]struct{}) (*AccountSelectionResult, error) {
	t.Helper()
	keyGroupID := crossPoolKeyGroupID
	sel, err := f.svc.SelectAccountWithLoadAwareness(f.ctx, &keyGroupID, "sess", crossPoolModel, excluded, "", 0)
	if sel != nil && sel.Acquired && sel.ReleaseFunc != nil {
		t.Cleanup(sel.ReleaseFunc)
	}
	return sel, err
}

func forEachSchedulingPath(t *testing.T, fn func(t *testing.T, batch bool)) {
	for _, batch := range []bool{true, false} {
		name := "legacy"
		if batch {
			name = "batch"
		}
		t.Run(name, func(t *testing.T) { fn(t, batch) })
	}
}

func TestCrossPoolOverflow_PrimaryUnavailableSelectsOverflowWithoutSticky(t *testing.T) {
	forEachSchedulingPath(t, func(t *testing.T, batch bool) {
		f := newCrossPoolFixture(t, batch, true)
		f.blockPrimary()
		sel, err := f.selectAccount(t, nil)
		require.NoError(t, err)
		require.Equal(t, int64(2), sel.Account.ID)
		require.True(t, sel.CrossPoolOverflow)
		require.Equal(t, crossPoolOverflowGroupID, sel.OverflowGroupID)
		require.Empty(t, f.cache.sessionBindings, "overflow selection must not write a sticky binding")

		// 转发后的绑定入口同样跳过溢出账号。
		require.NoError(t, f.svc.BindAdmittedSelection(f.ctx, sel, "sess"))
		require.NoError(t, f.svc.BindSelectionAfterForward(f.ctx, sel, "sess", 0, nil, nil, false))
		require.NoError(t, f.svc.BindThreadStickySessionAfterForward(f.ctx, sel.StickyGroupID, "sess", "thread", sel.Account, nil))
		require.NoError(t, f.svc.BindStickySession(f.ctx, int64Ptr(crossPoolKeyGroupID), "sess", sel.Account.ID))
		require.Empty(t, f.cache.sessionBindings)
	})
}

func TestCrossPoolOverflow_FailoverExhaustionOverflowsOneHop(t *testing.T) {
	forEachSchedulingPath(t, func(t *testing.T, batch bool) {
		f := newCrossPoolFixture(t, batch, true)
		sel, err := f.selectAccount(t, map[int64]struct{}{1: {}})
		require.NoError(t, err)
		require.True(t, sel.CrossPoolOverflow)
		require.Equal(t, int64(2), sel.Account.ID)

		// 溢出池也耗尽后返回原错误，不再链式溢出。
		_, err = f.selectAccount(t, map[int64]struct{}{1: {}, 2: {}, 3: {}})
		require.ErrorIs(t, err, ErrNoAvailableAccounts)
	})
}

func TestCrossPoolOverflow_PrimaryHealthyStaysInPrimaryAndBindsSticky(t *testing.T) {
	forEachSchedulingPath(t, func(t *testing.T, batch bool) {
		f := newCrossPoolFixture(t, batch, true)
		sel, err := f.selectAccount(t, nil)
		require.NoError(t, err)
		require.Equal(t, int64(1), sel.Account.ID)
		require.False(t, sel.CrossPoolOverflow)
		require.Equal(t, int64(1), f.cache.sessionBindings["sess"])
	})
}

func TestCrossPoolOverflow_NotAttemptedWhenUnconfiguredOrIneligible(t *testing.T) {
	cases := map[string]func(f *crossPoolFixture){
		"no overflow configured": nil,
		"overflow inactive":      func(f *crossPoolFixture) { f.groups[crossPoolOverflowGroupID].Status = StatusDisabled },
		"overflow platform":      func(f *crossPoolFixture) { f.groups[crossPoolOverflowGroupID].Platform = PlatformOpenAI },
		"overflow allowlist": func(f *crossPoolFixture) {
			f.groups[crossPoolOverflowGroupID].ModelAllowlist = GroupModelAllowlist{Enabled: true, Models: []string{"claude-opus-*"}}
		},
		"public model not allowed": func(f *crossPoolFixture) {
			f.groups[crossPoolOverflowGroupID].ModelAllowlist = GroupModelAllowlist{Enabled: true, Models: []string{crossPoolModel}}
			f.ctx = context.WithValue(f.ctx, ctxkey.RequestedPublicModel, "claude-fable-5-2")
		},
		"claude code only": func(f *crossPoolFixture) { f.groups[crossPoolOverflowGroupID].ClaudeCodeOnly = true },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := newCrossPoolFixture(t, true, mutate != nil)
			if mutate != nil {
				mutate(f)
			}
			f.blockPrimary()
			_, err := f.selectAccount(t, nil)
			require.ErrorIs(t, err, ErrNoAvailableAccounts)
		})
	}
}

func TestCrossPoolOverflow_OverflowGroupRoutingIsStrict(t *testing.T) {
	forEachSchedulingPath(t, func(t *testing.T, batch bool) {
		f := newCrossPoolFixture(t, batch, true)
		overflow := f.groups[crossPoolOverflowGroupID]
		overflow.ModelRoutingEnabled = true
		overflow.ModelRouting = map[string][]int64{crossPoolModel: {3}}
		f.blockPrimary()
		until := time.Now().Add(time.Hour)
		f.repo.accounts[2].TempUnschedulableUntil = &until

		// 路由账号 #3 不可用时，不得回退到溢出池里未被路由放行的 #2。
		_, err := f.selectAccount(t, nil)
		require.ErrorIs(t, err, ErrNoAvailableAccounts)

		f.repo.accounts[2].TempUnschedulableUntil = nil
		sel, err := f.selectAccount(t, nil)
		require.NoError(t, err)
		require.Equal(t, int64(3), sel.Account.ID)
	})
}

func TestCrossPoolOverflow_FullPrimaryPrefersImmediateOverflowSlot(t *testing.T) {
	f := newCrossPoolFixture(t, true, true)
	f.svc.cfg.Gateway.Scheduling.FallbackMaxWaiting = 3
	f.concurrency.loadMap = map[int64]*AccountLoadInfo{1: {AccountID: 1, LoadRate: 100}}
	f.concurrency.acquireResults = map[int64]bool{1: false}
	keyGroupID := crossPoolKeyGroupID

	sel, err := f.svc.SelectAccountWithLoadAwareness(f.ctx, &keyGroupID, "", crossPoolModel, nil, "", 0)
	require.NoError(t, err)
	require.True(t, sel.Acquired)
	require.True(t, sel.CrossPoolOverflow)
	require.Equal(t, int64(2), sel.Account.ID)
	sel.ReleaseFunc()

	// 溢出池同样满载时留在主池排队。
	f.concurrency.loadMap[2] = &AccountLoadInfo{AccountID: 2, LoadRate: 100}
	f.concurrency.loadMap[3] = &AccountLoadInfo{AccountID: 3, LoadRate: 100}
	f.concurrency.acquireResults[2], f.concurrency.acquireResults[3] = false, false
	sel, err = f.svc.SelectAccountWithLoadAwareness(f.ctx, &keyGroupID, "", crossPoolModel, nil, "", 0)
	require.NoError(t, err)
	require.False(t, sel.CrossPoolOverflow)
	require.Equal(t, int64(1), sel.Account.ID)
	require.NotNil(t, sel.WaitPlan)
	sel.WaitPlan.Release()
}

func TestCrossPoolOverflow_TraceMarksOverflowAccounts(t *testing.T) {
	key := &APIKey{ID: 1, GroupID: int64Ptr(crossPoolKeyGroupID), OverflowGroupID: int64Ptr(crossPoolOverflowGroupID)}
	overflowAccount := crossPoolAccount(2, crossPoolOverflowGroupID, 1)
	payload := buildAnyTokenTracePayload(&UsageLog{APIKey: key, Account: &overflowAccount, AccountID: 2})
	require.True(t, payload.CrossPoolOverflow)
	require.Equal(t, crossPoolOverflowGroupID, payload.OverflowGroupID)
	raw, err := json.Marshal(payload)
	require.NoError(t, err)
	require.Contains(t, string(raw), `"cross_pool_overflow":true`)
	require.Contains(t, string(raw), `"overflow_group_id":20`)

	primaryAccount := crossPoolAccount(1, crossPoolKeyGroupID, 1)
	payload = buildAnyTokenTracePayload(&UsageLog{APIKey: key, Account: &primaryAccount, AccountID: 1})
	require.False(t, payload.CrossPoolOverflow)
	require.Zero(t, payload.OverflowGroupID)

	unconfigured := &APIKey{ID: 1, GroupID: int64Ptr(crossPoolKeyGroupID)}
	payload = buildAnyTokenTracePayload(&UsageLog{APIKey: unconfigured, Account: &overflowAccount, AccountID: 2})
	require.False(t, payload.CrossPoolOverflow)
}
