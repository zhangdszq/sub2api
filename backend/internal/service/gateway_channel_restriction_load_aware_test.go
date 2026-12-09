//go:build unit

package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	"github.com/stretchr/testify/require"
)

// loadAwareRestrictionFixture 构造走负载感知路径（load_batch 开启 + 并发服务存在）的
// GatewayService：分组 10 绑定 upstream 计费基准的渠道，定价列表只允许 claude-sonnet-4-6。
// 账号 1 把 claude-fable-5-1 映射为自身（不在定价列表），账号 2 映射为 claude-sonnet-4-6（在列表）。
type loadAwareRestrictionFixture struct {
	svc              *GatewayService
	ctx              context.Context
	groupID          int64
	cache            *mockGatewayCacheForPlatform
	concurrencyCache *mockConcurrencyCache
}

func newLoadAwareRestrictionFixture(t *testing.T, restrict bool, sessionBindings map[string]int64, routing map[string][]int64) *loadAwareRestrictionFixture {
	t.Helper()

	groupID := int64(10)
	ch := Channel{
		ID:                 1,
		Status:             StatusActive,
		GroupIDs:           []int64{groupID},
		RestrictModels:     restrict,
		BillingModelSource: BillingModelSourceUpstream,
		ModelPricing: []ChannelModelPricing{
			{Platform: PlatformAnthropic, Models: []string{"claude-sonnet-4-6"}},
		},
	}
	channelSvc := newTestChannelService(makeStandardRepo(ch, map[int64]string{groupID: PlatformAnthropic}))

	accountRepo := &mockAccountRepoForPlatform{
		accounts: []Account{
			{
				ID: 1, Platform: PlatformAnthropic, Priority: 1, Status: StatusActive, Schedulable: true, Concurrency: 5,
				Credentials: map[string]any{
					"model_mapping": map[string]any{"claude-fable-5-1": "claude-fable-5-1"},
				},
			},
			{
				ID: 2, Platform: PlatformAnthropic, Priority: 2, Status: StatusActive, Schedulable: true, Concurrency: 5,
				Credentials: map[string]any{
					"model_mapping": map[string]any{"claude-fable-5-1": "claude-sonnet-4-6"},
				},
			},
		},
		accountsByID: map[int64]*Account{},
	}
	for i := range accountRepo.accounts {
		accountRepo.accountsByID[accountRepo.accounts[i].ID] = &accountRepo.accounts[i]
	}

	group := &Group{
		ID:                  groupID,
		Platform:            PlatformAnthropic,
		Status:              StatusActive,
		Hydrated:            true,
		ModelRoutingEnabled: len(routing) > 0,
		ModelRouting:        routing,
	}
	groupRepo := &mockGroupRepoForGateway{groups: map[int64]*Group{groupID: group}}

	cfg := testConfig()
	cfg.Gateway.Scheduling.LoadBatchEnabled = true
	cache := &mockGatewayCacheForPlatform{sessionBindings: sessionBindings}
	concurrencyCache := &mockConcurrencyCache{}

	svc := &GatewayService{
		accountRepo:        accountRepo,
		groupRepo:          groupRepo,
		channelService:     channelSvc,
		cache:              cache,
		cfg:                cfg,
		concurrencyService: NewConcurrencyService(concurrencyCache),
	}

	return &loadAwareRestrictionFixture{
		svc:              svc,
		ctx:              context.WithValue(context.Background(), ctxkey.Group, group),
		groupID:          groupID,
		cache:            cache,
		concurrencyCache: concurrencyCache,
	}
}

func TestSelectAccountWithLoadAwareness_UpstreamRestrictionSkipsDisallowedAccount(t *testing.T) {
	t.Parallel()

	f := newLoadAwareRestrictionFixture(t, true, nil, nil)
	result, err := f.svc.SelectAccountWithLoadAwareness(f.ctx, &f.groupID, "", "claude-fable-5-1", nil, "", 0)
	require.NoError(t, err)
	require.NotNil(t, result)
	require.NotNil(t, result.Account)
	require.Equal(t, int64(2), result.Account.ID, "上游模型不在渠道定价列表的高优先级账号必须被跳过")
	require.Equal(t, 1, f.concurrencyCache.loadBatchCalls, "应经过 Layer 2 负载感知选择")
}

func TestSelectAccountWithLoadAwareness_UpstreamRestrictionRejectsWhenAllAccountsDisallowed(t *testing.T) {
	t.Parallel()

	f := newLoadAwareRestrictionFixture(t, true, nil, nil)
	// 账号 2 也改为映射到不在定价列表的模型
	f.svc.accountRepo.(*mockAccountRepoForPlatform).accounts[1].Credentials = map[string]any{
		"model_mapping": map[string]any{"claude-fable-5-1": "claude-fable-5-1"},
	}

	result, err := f.svc.SelectAccountWithLoadAwareness(f.ctx, &f.groupID, "", "claude-fable-5-1", nil, "", 0)
	require.ErrorIs(t, err, ErrNoAvailableAccounts)
	require.ErrorContains(t, err, "channel pricing restriction")
	require.Nil(t, result)
	require.Equal(t, 0, f.concurrencyCache.acquireAccountCalls, "没有合规候选时不应尝试占用任何账号槽位")
}

func TestSelectAccountWithLoadAwareness_UpstreamRestrictionIgnoresStickyAccount(t *testing.T) {
	t.Parallel()

	f := newLoadAwareRestrictionFixture(t, true, map[string]int64{"sticky": 1}, nil)
	result, err := f.svc.SelectAccountWithLoadAwareness(f.ctx, &f.groupID, "sticky", "claude-fable-5-1", nil, "", 0)
	require.NoError(t, err)
	require.NotNil(t, result)
	require.NotNil(t, result.Account)
	require.Equal(t, int64(2), result.Account.ID, "粘性账号的上游模型不在定价列表时不得沿用粘性会话")
	require.Equal(t, int64(2), f.cache.sessionBindings["sticky"], "粘性会话应重新绑定到合规账号")
}

func TestSelectAccountWithLoadAwareness_UpstreamRestrictionFiltersRoutedAccounts(t *testing.T) {
	t.Parallel()

	f := newLoadAwareRestrictionFixture(t, true, nil, map[string][]int64{"claude-fable-5-1": {1}})
	result, err := f.svc.SelectAccountWithLoadAwareness(f.ctx, &f.groupID, "", "claude-fable-5-1", nil, "", 0)
	require.NoError(t, err)
	require.NotNil(t, result)
	require.NotNil(t, result.Account)
	require.Equal(t, int64(2), result.Account.ID, "模型路由指向的账号被渠道限制时应回退到合规账号")
}

func TestSelectAccountWithLoadAwareness_UpstreamRestrictionRoutedStickyAccountNotHonored(t *testing.T) {
	t.Parallel()

	f := newLoadAwareRestrictionFixture(t, true, map[string]int64{"sticky": 1}, map[string][]int64{"claude-fable-5-1": {1, 2}})
	result, err := f.svc.SelectAccountWithLoadAwareness(f.ctx, &f.groupID, "sticky", "claude-fable-5-1", nil, "", 0)
	require.NoError(t, err)
	require.NotNil(t, result)
	require.NotNil(t, result.Account)
	require.Equal(t, int64(2), result.Account.ID, "路由列表内的粘性账号被渠道限制时不得沿用")
}

func TestSelectAccountWithLoadAwareness_RestrictModelsDisabledKeepsPriorityOrder(t *testing.T) {
	t.Parallel()

	f := newLoadAwareRestrictionFixture(t, false, nil, nil)
	result, err := f.svc.SelectAccountWithLoadAwareness(f.ctx, &f.groupID, "", "claude-fable-5-1", nil, "", 0)
	require.NoError(t, err)
	require.NotNil(t, result)
	require.NotNil(t, result.Account)
	require.Equal(t, int64(1), result.Account.ID, "未开启限制时不应因定价列表过滤账号")
}

func TestLegacySchedulingHonorsUpstreamChannelPricing(t *testing.T) {
	const model = "claude-fable-5-1"
	for _, entry := range []string{"legacy", "load_batch_off"} {
		for _, platformMode := range []string{"mixed", "forced_platform"} {
			for _, tt := range []struct {
				name          string
				routed        []int64
				bound         int64
				restrict      bool
				noAlternative bool
				want          int64
			}{
				{name: "general", restrict: true, want: 2},
				{name: "sticky", bound: 1, restrict: true, want: 2},
				{name: "routed", routed: []int64{1}, restrict: true, want: 2},
				{name: "routed_sticky", routed: []int64{1, 2}, bound: 1, restrict: true, want: 2},
				{name: "routed_no_alternative", routed: []int64{1}, bound: 1, restrict: true, noAlternative: true},
				{name: "unrestricted", routed: []int64{1}, bound: 1, want: 1},
			} {
				t.Run(entry+"/"+platformMode+"/"+tt.name, func(t *testing.T) {
					var routes map[string][]int64
					if len(tt.routed) > 0 {
						routes = map[string][]int64{model: tt.routed}
					}
					f := newLoadAwareRestrictionFixture(t, tt.restrict, map[string]int64{"session": tt.bound}, routes)
					f.svc.cfg.Gateway.Scheduling.LoadBatchEnabled = false
					for _, a := range f.svc.accountRepo.(*mockAccountRepoForPlatform).accountsByID {
						a.AccountGroups = []AccountGroup{{GroupID: f.groupID, AccountID: a.ID}}
					}
					if platformMode == "forced_platform" {
						f.ctx = context.WithValue(f.ctx, ctxkey.ForcePlatform, PlatformAnthropic)
					}
					var excluded map[int64]struct{}
					if tt.noAlternative {
						excluded = map[int64]struct{}{2: {}}
					}
					var a *Account
					var err error
					if entry == "legacy" {
						a, err = f.svc.SelectAccountForModelWithExclusions(f.ctx, &f.groupID, "session", model, excluded)
					} else {
						var selected *AccountSelectionResult
						selected, err = f.svc.SelectAccountWithLoadAwareness(f.ctx, &f.groupID, "session", model, excluded, "", 0)
						if selected != nil {
							a = selected.Account
							t.Cleanup(selected.ReleaseFunc)
						}
					}
					if tt.noAlternative {
						require.ErrorIs(t, err, ErrNoAvailableAccounts)
						require.Nil(t, a)
						require.Zero(t, f.concurrencyCache.acquireAccountCalls)
						return
					}
					require.NoError(t, err)
					require.NotNil(t, a)
					require.Equal(t, tt.want, a.ID)
					require.Equal(t, tt.want, f.cache.sessionBindings["session"])
				})
			}
		}
	}
}

func TestLegacySchedulingRechecksUpdatedUpstreamMapping(t *testing.T) {
	const model = "claude-fable-5-1"
	f := newLoadAwareRestrictionFixture(t, true, nil, map[string][]int64{model: {1}})
	accounts := f.svc.accountRepo.(*mockAccountRepoForPlatform).accountsByID
	// The cached list still presents account 1 with account 2's allowed mapping.
	stale := *accounts[1]
	stale.Credentials = accounts[2].Credentials
	cache := &snapshotHydrationCache{snapshot: []*Account{&stale, accounts[2]}, accounts: accounts}
	f.svc.schedulerSnapshot = NewSchedulerSnapshotService(cache, nil, nil, nil, nil)
	f.svc.cfg.Gateway.Scheduling.LoadBatchEnabled = false

	selected, err := f.svc.SelectAccountWithLoadAwareness(f.ctx, &f.groupID, "", model, nil, "", 0)
	require.NoError(t, err)
	require.NotNil(t, selected)
	t.Cleanup(selected.ReleaseFunc)
	require.Equal(t, int64(2), selected.Account.ID)
	require.Equal(t, 1, f.concurrencyCache.acquireAccountCalls)
}

type channelRecheckConcurrency struct {
	*queueAdmissionTestCache
	releases int
}

func (c *channelRecheckConcurrency) ReleaseAccountSlot(context.Context, int64, string) error {
	c.releases++
	return nil
}

type channelRecheckSticky struct {
	*mockGatewayCacheForPlatform
	refreshes int
}

func (c *channelRecheckSticky) RefreshSessionTTL(context.Context, int64, string, time.Duration) error {
	c.refreshes++
	return nil
}

func TestLoadAwareHydratedChannelRestriction(t *testing.T) {
	const model = "claude-fable-5-1"
	for _, test := range []struct {
		name                            string
		routed, sticky, wait, loadError bool
	}{
		{name: "general_slot"},
		{name: "general_wait", wait: true},
		{name: "routed_slot", routed: true},
		{name: "routed_wait", routed: true, wait: true},
		{name: "sticky_slot", sticky: true},
		{name: "sticky_wait", sticky: true, wait: true},
		{name: "routed_sticky_slot", routed: true, sticky: true},
		{name: "load_read_error", loadError: true},
	} {
		for _, mode := range []string{"failover_to_healthy", "all_restricted"} {
			t.Run(test.name+"/"+mode, func(t *testing.T) {
				var routes map[string][]int64
				if test.routed {
					routes = map[string][]int64{model: {1}}
				}
				bindings := map[string]int64{}
				if test.sticky {
					bindings["session"] = 1
				}
				f := newLoadAwareRestrictionFixture(t, true, bindings, routes)
				f.svc.cfg.Gateway.Scheduling.StickySessionMaxWaiting = 3
				f.svc.cfg.Gateway.Scheduling.FallbackMaxWaiting = 3
				sticky := &channelRecheckSticky{mockGatewayCacheForPlatform: f.cache}
				f.svc.cache = sticky
				cs := &channelRecheckConcurrency{queueAdmissionTestCache: &queueAdmissionTestCache{mockConcurrencyCache: f.concurrencyCache, used: map[int64]int{}, probes: map[int64]int{}}}
				if test.wait {
					cs.acquireResults = map[int64]bool{1: false, 2: false}
				}
				if test.loadError {
					cs.loadBatchErr = errors.New("load read unavailable")
				}
				f.svc.concurrencyService = NewConcurrencyService(cs)
				sessions := &recordingSessionReservation{}
				f.svc.sessionLimitCache = sessions
				accounts := f.svc.accountRepo.(*mockAccountRepoForPlatform).accountsByID
				accounts[1].Type = AccountTypeOAuth
				accounts[1].Extra = map[string]any{"max_sessions": 3}
				stale := *accounts[1]
				stale.Credentials = accounts[2].Credentials
				f.svc.schedulerSnapshot = NewSchedulerSnapshotService(&snapshotHydrationCache{
					snapshot: []*Account{&stale, accounts[2]}, accounts: accounts,
				}, nil, nil, nil, nil)

				var excluded map[int64]struct{}
				if mode == "all_restricted" {
					excluded = map[int64]struct{}{2: {}}
				}

				got, err := f.svc.SelectAccountWithLoadAwareness(f.ctx, &f.groupID, "session", model, excluded, "", 0)
				if mode == "failover_to_healthy" {
					require.NoError(t, err)
					require.NotNil(t, got)
					require.NotNil(t, got.Account)
					require.Equal(t, int64(2), got.Account.ID, "hydrated 渠道受限账号释放后应继续回退到健康账号")
					if got.WaitPlan != nil {
						t.Cleanup(got.WaitPlan.Release)
					}
					if got.ReleaseFunc != nil {
						t.Cleanup(got.ReleaseFunc)
					}
					require.NotEmpty(t, sessions.reserved)
					require.Equal(t, sessions.reserved, sessions.released)
					require.False(t, sessions.served)
					require.Zero(t, cs.count(1))
					if test.wait {
						require.Equal(t, 1, cs.probes[1])
						require.Equal(t, 1, cs.count(2))
						require.Zero(t, cs.releases)
						require.False(t, got.Acquired)
					} else {
						require.Equal(t, 1, cs.releases)
						require.True(t, got.Acquired)
						require.Equal(t, int64(2), bindings["session"], "回退拿到槽位后粘性会话应重新绑定到健康账号")
					}
					require.Zero(t, sticky.refreshes)
					_, fresh := f.svc.selectionFreshness.lookup(1, time.Now())
					require.False(t, fresh)
					return
				}

				require.ErrorIs(t, err, ErrNoAvailableAccounts)
				require.ErrorContains(t, err, "channel pricing restriction")
				require.Nil(t, got)
				require.NotEmpty(t, sessions.reserved)
				require.Equal(t, sessions.reserved, sessions.released)
				require.False(t, sessions.served)
				require.Zero(t, cs.count(1))
				if test.wait {
					require.Equal(t, 1, cs.probes[1])
					require.Zero(t, cs.releases)
				} else {
					require.Equal(t, 1, cs.releases)
				}
				require.Zero(t, sticky.refreshes)
				if test.sticky {
					require.Equal(t, int64(1), bindings["session"])
				} else {
					require.Empty(t, bindings)
				}
				_, fresh := f.svc.selectionFreshness.lookup(1, time.Now())
				require.False(t, fresh)
			})
		}
	}
}

func TestLayer15StickySessionLimitDoesNotProbeStickyWaitQueue(t *testing.T) {
	const model = "claude-fable-5-1"
	for _, allRejected := range []bool{false, true} {
		name := "fallthrough_to_layer2"
		if allRejected {
			name = "no_double_probe_on_all_rejected"
		}
		t.Run(name, func(t *testing.T) {
			f := newLoadAwareRestrictionFixture(t, false, map[string]int64{"sticky-sess": 1}, nil)
			f.svc.cfg.Gateway.Scheduling.StickySessionMaxWaiting = 1
			f.svc.cfg.Gateway.Scheduling.FallbackMaxWaiting = 1
			accounts := f.svc.accountRepo.(*mockAccountRepoForPlatform).accounts
			accounts[0].Type = AccountTypeOAuth
			accounts[0].Extra = map[string]any{"max_sessions": 1}
			accounts[1].Type = AccountTypeOAuth
			accounts[1].Extra = map[string]any{"max_sessions": 1}
			cs := &queueAdmissionTestCache{
				mockConcurrencyCache: f.concurrencyCache,
				used:                 map[int64]int{1: 1}, // sticky wait queue is already full
				probes:               map[int64]int{},
			}
			f.svc.concurrencyService = NewConcurrencyService(cs)
			rejectIDs := map[int64]bool{1: true}
			if allRejected {
				rejectIDs[2] = true
			}
			f.svc.sessionLimitCache = &rejectingSessionLimitCache{rejectIDs: rejectIDs}

			res, err := f.svc.SelectAccountWithLoadAwareness(f.ctx, &f.groupID, "sticky-sess", model, nil, "", 0)
			if allRejected {
				require.Nil(t, res)
				require.ErrorIs(t, err, ErrAccountWaitQueueFull)
				require.Equal(t, 1, cs.probes[1], "仅应在 Layer 3 探测一次，Layer 1.5 不应对因 session_limit 被拒的粘性账号探测等待队列")
				return
			}
			require.NoError(t, err)
			require.NotNil(t, res)
			require.Equal(t, int64(2), res.Account.ID)
			require.Zero(t, cs.probes[1], "Layer 1.5 粘性账号因 session_limit 被拒后不应探测其等待队列")
		})
	}
}

func TestLoadBatchDisabledStickySessionLimitDoesNotDoubleProbe(t *testing.T) {
	const model = "claude-fable-5-1"
	f := newLoadAwareRestrictionFixture(t, false, map[string]int64{"sticky-sess": 1}, nil)
	f.svc.cfg.Gateway.Scheduling.LoadBatchEnabled = false
	f.svc.cfg.Gateway.Scheduling.StickySessionMaxWaiting = 2
	f.svc.cfg.Gateway.Scheduling.FallbackMaxWaiting = 5
	accounts := f.svc.accountRepo.(*mockAccountRepoForPlatform).accountsByID
	for _, a := range accounts {
		a.Type = AccountTypeOAuth
		a.Extra = map[string]any{"max_sessions": 1}
		a.AccountGroups = []AccountGroup{{GroupID: f.groupID, AccountID: a.ID}}
	}
	cs := &queueAdmissionTestCache{
		mockConcurrencyCache: f.concurrencyCache,
		used:                 map[int64]int{},
		probes:               map[int64]int{},
	}
	cs.acquireResults = map[int64]bool{1: false, 2: true}
	f.svc.concurrencyService = NewConcurrencyService(cs)
	f.svc.sessionLimitCache = &rejectingSessionLimitCache{rejectIDs: map[int64]bool{1: true}}

	res, err := f.svc.SelectAccountWithLoadAwareness(f.ctx, &f.groupID, "sticky-sess", model, nil, "", 0)
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Equal(t, int64(2), res.Account.ID)
	require.Equal(t, 1, cs.probes[1], "LoadBatchEnabled=false 下粘性账号因 session_limit 拒绝时不应再用 FallbackMaxWaiting 二次探测")
	require.Zero(t, cs.count(1))
}

func TestLoadBatchDisabledWaitPlanDoesNotBindStickySession(t *testing.T) {
	const model = "claude-fable-5-1"
	bindings := map[string]int64{}
	f := newLoadAwareRestrictionFixture(t, false, bindings, nil)
	f.svc.cfg.Gateway.Scheduling.LoadBatchEnabled = false
	f.svc.cfg.Gateway.Scheduling.FallbackMaxWaiting = 2
	for _, a := range f.svc.accountRepo.(*mockAccountRepoForPlatform).accountsByID {
		a.AccountGroups = []AccountGroup{{GroupID: f.groupID, AccountID: a.ID}}
	}
	cs := &queueAdmissionTestCache{
		mockConcurrencyCache: f.concurrencyCache,
		used:                 map[int64]int{},
		probes:               map[int64]int{},
	}
	cs.acquireResults = map[int64]bool{1: false, 2: false}
	f.svc.concurrencyService = NewConcurrencyService(cs)

	res, err := f.svc.SelectAccountWithLoadAwareness(f.ctx, &f.groupID, "wait-only", model, nil, "", 0)
	require.NoError(t, err)
	require.NotNil(t, res)
	require.False(t, res.Acquired)
	require.NotNil(t, res.WaitPlan)
	t.Cleanup(res.WaitPlan.Release)
	require.Empty(t, bindings, "未拿到槽位的等待计划不得提前写入粘性会话绑定")
}
