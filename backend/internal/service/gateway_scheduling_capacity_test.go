//go:build unit

package service

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Exercise the production first-choice policy without committing a selection.
func (s *GatewayService) selectByCapacityOrLRU(accounts []accountWithLoad, preferOAuth bool) *accountWithLoad {
	order := s.newSchedulingOrder(accounts, "", schedulingOrderOptions{preferOAuth: preferOAuth})
	defer order.close()
	return order.next()
}

type failingHydrationAccountRepo struct {
	*mockAccountRepoForPlatform
	failGetByID  map[int64]error
	getByIDCalls map[int64]int
}

func (r *failingHydrationAccountRepo) GetByID(ctx context.Context, id int64) (*Account, error) {
	if r.getByIDCalls == nil {
		r.getByIDCalls = make(map[int64]int)
	}
	r.getByIDCalls[id]++
	if err := r.failGetByID[id]; err != nil {
		return nil, err
	}
	return r.mockAccountRepoForPlatform.GetByID(ctx, id)
}

type rejectingSessionLimitCache struct {
	SessionLimitCache
	rejectIDs     map[int64]bool
	registerCalls map[int64]int
}

func (c *rejectingSessionLimitCache) ReserveSession(_ context.Context, accountID int64, _ string, _ int, _ time.Duration, _ string) (bool, bool, error) {
	if c.registerCalls == nil {
		c.registerCalls = make(map[int64]int)
	}
	c.registerCalls[accountID]++
	if c.rejectIDs[accountID] {
		return false, false, nil
	}
	return true, false, nil
}

type recordingSessionReservation struct {
	SessionLimitCache
	reserved, released string
	served             bool
}

func (c *recordingSessionReservation) ReserveSession(_ context.Context, _ int64, _ string, _ int, _ time.Duration, owner string) (bool, bool, error) {
	c.reserved = owner
	return true, true, nil
}

func (c *recordingSessionReservation) FinishSession(_ context.Context, _ int64, _ string, owner string, served bool) error {
	c.released, c.served = owner, served
	return nil
}

func newCapacitySchedulingService(accounts []Account, group *Group, loadMap map[int64]*AccountLoadInfo, acquireResults map[int64]bool, loadErr error) (*GatewayService, *mockGatewayCacheForPlatform) {
	repo := &mockAccountRepoForPlatform{
		accounts:     accounts,
		accountsByID: make(map[int64]*Account, len(accounts)),
	}
	for i := range repo.accounts {
		repo.accountsByID[repo.accounts[i].ID] = &repo.accounts[i]
	}

	groupRepo := &mockGroupRepoForGateway{
		groups: map[int64]*Group{group.ID: group},
	}

	cache := &mockGatewayCacheForPlatform{}
	cfg := testConfig()
	cfg.Gateway.Scheduling.LoadBatchEnabled = true

	concurrencyCache := &mockConcurrencyCache{
		loadMap:        loadMap,
		acquireResults: acquireResults,
		loadBatchErr:   loadErr,
	}

	svc := &GatewayService{
		accountRepo:        repo,
		groupRepo:          groupRepo,
		cache:              cache,
		cfg:                cfg,
		concurrencyService: NewConcurrencyService(concurrencyCache),
	}
	return svc, cache
}

func TestSelectAccountWithLoadAwareness_WeightedCapacityDistribution_Layer2(t *testing.T) {
	ctx := context.Background()
	groupID := int64(15)
	now := time.Now()
	older := now.Add(-1 * time.Hour)

	// Mirrors production AT_SIN_PRO_02:
	// 8 direct SG OAuth accounts (conc=12, older LastUsedAt) +
	// US-WORKER-01 relay (conc=360, recent LastUsedAt) +
	// US-WORKER-02 relay (conc=432, recent LastUsedAt).
	accounts := make([]Account, 0, 10)
	loadMap := make(map[int64]*AccountLoadInfo, 10)
	for i := int64(1); i <= 8; i++ {
		accounts = append(accounts, Account{
			ID:          i,
			Platform:    PlatformAnthropic,
			Type:        AccountTypeOAuth,
			Priority:    10,
			Concurrency: 12,
			Status:      StatusActive,
			Schedulable: true,
			LastUsedAt:  &older,
		})
		loadMap[i] = &AccountLoadInfo{AccountID: i, LoadRate: 0}
	}
	accounts = append(accounts,
		Account{
			ID:          19,
			Platform:    PlatformAnthropic,
			Type:        AccountTypeAPIKey,
			Priority:    10,
			Concurrency: 360,
			Status:      StatusActive,
			Schedulable: true,
			LastUsedAt:  &now,
		},
		Account{
			ID:          22,
			Platform:    PlatformAnthropic,
			Type:        AccountTypeAPIKey,
			Priority:    10,
			Concurrency: 432,
			Status:      StatusActive,
			Schedulable: true,
			LastUsedAt:  &now,
		},
	)
	loadMap[19] = &AccountLoadInfo{AccountID: 19, LoadRate: 0}
	loadMap[22] = &AccountLoadInfo{AccountID: 22, LoadRate: 0}

	group := &Group{
		ID:       groupID,
		Platform: PlatformAnthropic,
		Status:   StatusActive,
		Hydrated: true,
	}
	svc, _ := newCapacitySchedulingService(accounts, group, loadMap, nil, nil)

	const total = 8880
	counts := make(map[int64]int, 10)
	for i := 0; i < total; i++ {
		res, err := svc.SelectAccountWithLoadAwareness(ctx, &groupID, "", "claude-sonnet-5", nil, "", 0)
		require.NoError(t, err)
		require.NotNil(t, res)
		require.NotNil(t, res.Account)
		counts[res.Account.ID]++
		if res.ReleaseFunc != nil {
			res.ReleaseFunc()
		}
	}

	directTotal := 0
	for i := int64(1); i <= 8; i++ {
		directTotal += counts[i]
		require.Greater(t, counts[i], 50, "direct account %d should not starve", i)
		require.Less(t, counts[i], 220, "direct account %d should stay near ~120", i)
	}
	directShare := float64(directTotal) / float64(total)
	us1Share := float64(counts[19]) / float64(total)
	us2Share := float64(counts[22]) / float64(total)

	// Expected: direct 96/888 = 10.81%, us1 360/888 = 40.54%, us2 432/888 = 48.65%
	require.InDelta(t, 96.0/888.0, directShare, 0.025, "direct 8 accounts combined share")
	require.InDelta(t, 360.0/888.0, us1Share, 0.03, "US-WORKER-01 relay share")
	require.InDelta(t, 432.0/888.0, us2Share, 0.03, "US-WORKER-02 relay share")
}

func TestSelectAccountWithLoadAwareness_WeightedCapacityDistribution_Layer1ModelRouting(t *testing.T) {
	ctx := context.Background()
	groupID := int64(15)
	const model = "claude-fable-5-2"

	// Mirrors AT_SIN_MAX_02 routed via group 15 model_routing:
	// 10 direct SG MAX accounts (conc=8) + US-WORKER-01 (conc=40) + US-WORKER-02 (conc=8).
	accounts := make([]Account, 0, 12)
	loadMap := make(map[int64]*AccountLoadInfo, 12)
	routedIDs := make([]int64, 0, 12)
	for i := int64(1); i <= 10; i++ {
		accounts = append(accounts, Account{
			ID:          i,
			Platform:    PlatformAnthropic,
			Type:        AccountTypeOAuth,
			Priority:    80,
			Concurrency: 8,
			Status:      StatusActive,
			Schedulable: true,
		})
		loadMap[i] = &AccountLoadInfo{AccountID: i, LoadRate: 0}
		routedIDs = append(routedIDs, i)
	}
	accounts = append(accounts,
		Account{
			ID:          21,
			Platform:    PlatformAnthropic,
			Type:        AccountTypeAPIKey,
			Priority:    80,
			Concurrency: 40,
			Status:      StatusActive,
			Schedulable: true,
		},
		Account{
			ID:          20,
			Platform:    PlatformAnthropic,
			Type:        AccountTypeAPIKey,
			Priority:    80,
			Concurrency: 8,
			Status:      StatusActive,
			Schedulable: true,
		},
	)
	loadMap[21] = &AccountLoadInfo{AccountID: 21, LoadRate: 0}
	loadMap[20] = &AccountLoadInfo{AccountID: 20, LoadRate: 0}
	routedIDs = append(routedIDs, 21, 20)

	group := &Group{
		ID:                  groupID,
		Platform:            PlatformAnthropic,
		Status:              StatusActive,
		Hydrated:            true,
		ModelRoutingEnabled: true,
		ModelRouting:        map[string][]int64{model: routedIDs},
	}
	svc, _ := newCapacitySchedulingService(accounts, group, loadMap, nil, nil)

	const total = 6400
	counts := make(map[int64]int, 12)
	for i := 0; i < total; i++ {
		res, err := svc.SelectAccountWithLoadAwareness(ctx, &groupID, "", model, nil, "", 0)
		require.NoError(t, err)
		require.NotNil(t, res)
		counts[res.Account.ID]++
		if res.ReleaseFunc != nil {
			res.ReleaseFunc()
		}
	}

	// Expected: id=21 gets 40/128 = 31.25%; id=20 gets 8/128 = 6.25%; 10 direct get 80/128 = 62.5%
	require.InDelta(t, 40.0/128.0, float64(counts[21])/float64(total), 0.03)
	require.InDelta(t, 8.0/128.0, float64(counts[20])/float64(total), 0.02)
}

func TestSelectAccountWithLoadAwareness_OpusModelCapUsesBaseLoadFactorWeight(t *testing.T) {
	ctx := context.Background()
	groupID := int64(15)
	const model = "claude-opus-4-6"

	// Direct MAX account has base Concurrency=8 with Opus cap=6; relay has Concurrency=40 (5 accounts).
	// Capacity weighting uses EffectiveLoadFactor() (40:8 = 5:1), NOT 40:6 (6.67:1).
	accounts := []Account{
		{
			ID:          104,
			Platform:    PlatformAnthropic,
			Type:        AccountTypeOAuth,
			Priority:    80,
			Concurrency: 8,
			Status:      StatusActive,
			Schedulable: true,
			Extra: map[string]any{
				"model_priority_overrides": map[string]any{"claude-opus-*": 5},
				"model_concurrency_limits": map[string]any{"claude-opus-*": 6},
			},
		},
		{
			ID:          21,
			Platform:    PlatformAnthropic,
			Type:        AccountTypeAPIKey,
			Priority:    80,
			Concurrency: 40,
			Status:      StatusActive,
			Schedulable: true,
			Extra: map[string]any{
				"model_priority_overrides": map[string]any{"claude-opus-*": 5},
			},
		},
	}
	loadMap := map[int64]*AccountLoadInfo{
		104: {AccountID: 104, LoadRate: 0},
		21:  {AccountID: 21, LoadRate: 0},
	}
	group := &Group{ID: groupID, Platform: PlatformAnthropic, Status: StatusActive, Hydrated: true}
	svc, _ := newCapacitySchedulingService(accounts, group, loadMap, nil, nil)

	const total = 6000
	counts := map[int64]int{}
	for i := 0; i < total; i++ {
		res, err := svc.SelectAccountWithLoadAwareness(ctx, &groupID, "", model, nil, "", 0)
		require.NoError(t, err)
		counts[res.Account.ID]++
		if res.ReleaseFunc != nil {
			res.ReleaseFunc()
		}
	}

	// Expected: 8/48 = 16.67% for direct, 40/48 = 83.33% for relay (exact 1:5).
	require.InDelta(t, 8.0/48.0, float64(counts[104])/float64(total), 0.025)
	require.InDelta(t, 40.0/48.0, float64(counts[21])/float64(total), 0.025)
}

func TestSelectAccountWithLoadAwareness_ExplicitLoadFactorOverridesWeight(t *testing.T) {
	ctx := context.Background()
	groupID := int64(31)
	customLF := 60

	accounts := []Account{
		{ID: 1, Platform: PlatformAnthropic, Priority: 10, Concurrency: 12, LoadFactor: &customLF, Status: StatusActive, Schedulable: true},
		{ID: 2, Platform: PlatformAnthropic, Priority: 10, Concurrency: 12, Status: StatusActive, Schedulable: true},
	}
	loadMap := map[int64]*AccountLoadInfo{
		1: {AccountID: 1, LoadRate: 0},
		2: {AccountID: 2, LoadRate: 0},
	}
	group := &Group{ID: groupID, Platform: PlatformAnthropic, Status: StatusActive, Hydrated: true}
	svc, _ := newCapacitySchedulingService(accounts, group, loadMap, nil, nil)

	const total = 3600
	counts := map[int64]int{}
	for i := 0; i < total; i++ {
		res, err := svc.SelectAccountWithLoadAwareness(ctx, &groupID, "", "claude-sonnet-5", nil, "", 0)
		require.NoError(t, err)
		counts[res.Account.ID]++
		if res.ReleaseFunc != nil {
			res.ReleaseFunc()
		}
	}

	// Expected: 60/72 = 83.33% vs 12/72 = 16.67%
	require.InDelta(t, 60.0/72.0, float64(counts[1])/float64(total), 0.03)
	require.InDelta(t, 12.0/72.0, float64(counts[2])/float64(total), 0.03)
}

func TestSelectAccountWithLoadAwareness_HomogeneousPoolUsesLocalFreshnessLRU(t *testing.T) {
	ctx := context.Background()
	groupID := int64(32)
	stale := time.Now().Add(-10 * time.Minute)

	// 5 equal-capacity accounts whose DB LastUsedAt is frozen (simulating 10s
	// DeferredService flush lag or consecutive 400 responses).
	accounts := make([]Account, 0, 5)
	loadMap := make(map[int64]*AccountLoadInfo, 5)
	for i := int64(1); i <= 5; i++ {
		ts := stale.Add(time.Duration(i) * time.Second)
		accounts = append(accounts, Account{
			ID:          i,
			Platform:    PlatformAnthropic,
			Priority:    10,
			Concurrency: 12,
			Status:      StatusActive,
			Schedulable: true,
			LastUsedAt:  &ts,
		})
		loadMap[i] = &AccountLoadInfo{AccountID: i, LoadRate: 0}
	}
	group := &Group{ID: groupID, Platform: PlatformAnthropic, Status: StatusActive, Hydrated: true}
	svc, _ := newCapacitySchedulingService(accounts, group, loadMap, nil, nil)

	// Expect exact round-robin 1 -> 2 -> 3 -> 4 -> 5 repeated 3 times.
	var seq []int64
	for i := 0; i < 15; i++ {
		res, err := svc.SelectAccountWithLoadAwareness(ctx, &groupID, "", "claude-sonnet-5", nil, "", 0)
		require.NoError(t, err)
		seq = append(seq, res.Account.ID)
		if res.ReleaseFunc != nil {
			res.ReleaseFunc()
		}
	}
	require.Equal(t, []int64{1, 2, 3, 4, 5, 1, 2, 3, 4, 5, 1, 2, 3, 4, 5}, seq)
}

func TestSelectAccountWithLoadAwareness_StickyHitAdvancesLocalFreshness(t *testing.T) {
	ctx := context.Background()
	groupID := int64(33)
	t1 := time.Now().Add(-11 * time.Minute)
	t2 := time.Now().Add(-10 * time.Minute)

	accounts := []Account{
		{ID: 1, Platform: PlatformAnthropic, Priority: 10, Concurrency: 12, Status: StatusActive, Schedulable: true, LastUsedAt: &t1},
		{ID: 2, Platform: PlatformAnthropic, Priority: 10, Concurrency: 12, Status: StatusActive, Schedulable: true, LastUsedAt: &t2},
	}
	loadMap := map[int64]*AccountLoadInfo{
		1: {AccountID: 1, LoadRate: 0},
		2: {AccountID: 2, LoadRate: 0},
	}
	group := &Group{ID: groupID, Platform: PlatformAnthropic, Status: StatusActive, Hydrated: true}
	svc, cache := newCapacitySchedulingService(accounts, group, loadMap, nil, nil)
	cache.sessionBindings = map[string]int64{"sess-sticky": 1}

	// Sticky session hits account 1.
	res1, err := svc.SelectAccountWithLoadAwareness(ctx, &groupID, "sess-sticky", "claude-sonnet-5", nil, "", 0)
	require.NoError(t, err)
	require.Equal(t, int64(1), res1.Account.ID)

	// Immediately arriving brand-new session should pick account 2 instead of piling onto 1.
	res2, err := svc.SelectAccountWithLoadAwareness(ctx, &groupID, "sess-new", "claude-sonnet-5", nil, "", 0)
	require.NoError(t, err)
	require.Equal(t, int64(2), res2.Account.ID)
}

func TestSelectAccountWithLoadAwareness_BusySlotDoesNotAdvanceLocalFreshness(t *testing.T) {
	ctx := context.Background()
	groupID := int64(34)
	t1 := time.Now().Add(-11 * time.Minute)
	t2 := time.Now().Add(-10 * time.Minute)

	accounts := []Account{
		{ID: 1, Platform: PlatformAnthropic, Priority: 10, Concurrency: 12, Status: StatusActive, Schedulable: true, LastUsedAt: &t1},
		{ID: 2, Platform: PlatformAnthropic, Priority: 10, Concurrency: 12, Status: StatusActive, Schedulable: true, LastUsedAt: &t2},
	}
	loadMap := map[int64]*AccountLoadInfo{
		1: {AccountID: 1, LoadRate: 0},
		2: {AccountID: 2, LoadRate: 0},
	}
	acquireResults := map[int64]bool{1: false, 2: true}
	group := &Group{ID: groupID, Platform: PlatformAnthropic, Status: StatusActive, Hydrated: true}
	svc, _ := newCapacitySchedulingService(accounts, group, loadMap, acquireResults, nil)

	// Account 1 fails slot acquisition -> falls back to Account 2.
	res1, err := svc.SelectAccountWithLoadAwareness(ctx, &groupID, "", "claude-sonnet-5", nil, "", 0)
	require.NoError(t, err)
	require.Equal(t, int64(2), res1.Account.ID)
	_, recordedBusy := svc.selectionFreshness.lookup(1, time.Now())
	require.False(t, recordedBusy, "slot-busy account must not advance local freshness")

	// Now Account 1 becomes available again; it must still be selected first.
	acquireResults[1] = true
	res2, err := svc.SelectAccountWithLoadAwareness(ctx, &groupID, "", "claude-sonnet-5", nil, "", 0)
	require.NoError(t, err)
	require.Equal(t, int64(1), res2.Account.ID)
}

func TestSelectAccountWithLoadAwareness_PriorityAndLoadRateDominateWeight(t *testing.T) {
	ctx := context.Background()
	groupID := int64(35)

	t.Run("lower priority number always wins over larger weight", func(t *testing.T) {
		accounts := []Account{
			{ID: 1, Platform: PlatformAnthropic, Priority: 10, Concurrency: 12, Status: StatusActive, Schedulable: true},
			{ID: 2, Platform: PlatformAnthropic, Priority: 80, Concurrency: 432, Status: StatusActive, Schedulable: true},
		}
		loadMap := map[int64]*AccountLoadInfo{
			1: {AccountID: 1, LoadRate: 0},
			2: {AccountID: 2, LoadRate: 0},
		}
		group := &Group{ID: groupID, Platform: PlatformAnthropic, Status: StatusActive, Hydrated: true}
		svc, _ := newCapacitySchedulingService(accounts, group, loadMap, nil, nil)

		for i := 0; i < 100; i++ {
			res, err := svc.SelectAccountWithLoadAwareness(ctx, &groupID, "", "claude-sonnet-5", nil, "", 0)
			require.NoError(t, err)
			require.Equal(t, int64(1), res.Account.ID)
		}
	})

	t.Run("lower load rate always wins over larger weight", func(t *testing.T) {
		accounts := []Account{
			{ID: 1, Platform: PlatformAnthropic, Priority: 10, Concurrency: 12, Status: StatusActive, Schedulable: true},
			{ID: 2, Platform: PlatformAnthropic, Priority: 10, Concurrency: 432, Status: StatusActive, Schedulable: true},
		}
		loadMap := map[int64]*AccountLoadInfo{
			1: {AccountID: 1, LoadRate: 0},
			2: {AccountID: 2, LoadRate: 10},
		}
		group := &Group{ID: groupID, Platform: PlatformAnthropic, Status: StatusActive, Hydrated: true}
		svc, _ := newCapacitySchedulingService(accounts, group, loadMap, nil, nil)

		for i := 0; i < 100; i++ {
			res, err := svc.SelectAccountWithLoadAwareness(ctx, &groupID, "", "claude-sonnet-5", nil, "", 0)
			require.NoError(t, err)
			require.Equal(t, int64(1), res.Account.ID)
		}
	})
}

func TestSelectAccountWithLoadAwareness_LegacyFallbackPreservesWeightedCapacity(t *testing.T) {
	ctx := context.Background()
	groupID := int64(36)

	accounts := []Account{
		{ID: 1, Platform: PlatformAnthropic, Priority: 10, Concurrency: 12, Status: StatusActive, Schedulable: true},
		{ID: 19, Platform: PlatformAnthropic, Priority: 10, Concurrency: 360, Status: StatusActive, Schedulable: true},
	}
	group := &Group{ID: groupID, Platform: PlatformAnthropic, Status: StatusActive, Hydrated: true}
	svc, _ := newCapacitySchedulingService(accounts, group, nil, nil, errors.New("redis temporary failure"))

	const total = 3100
	counts := map[int64]int{}
	for i := 0; i < total; i++ {
		res, err := svc.SelectAccountWithLoadAwareness(ctx, &groupID, "", "claude-sonnet-5", nil, "", 0)
		require.NoError(t, err)
		counts[res.Account.ID]++
	}
	// Expected: 360/372 = 96.77% vs 12/372 = 3.23%
	require.InDelta(t, 360.0/372.0, float64(counts[19])/float64(total), 0.02)
	require.InDelta(t, 12.0/372.0, float64(counts[1])/float64(total), 0.02)
}

func TestLocalSelectionFreshness_ConcurrentAndExpiry(t *testing.T) {
	var svc GatewayService
	accounts := []accountWithLoad{
		{account: &Account{ID: 1, Priority: 10, Concurrency: 12}, loadInfo: &AccountLoadInfo{AccountID: 1}},
		{account: &Account{ID: 2, Priority: 10, Concurrency: 12}, loadInfo: &AccountLoadInfo{AccountID: 2}},
		{account: &Account{ID: 3, Priority: 10, Concurrency: 12}, loadInfo: &AccountLoadInfo{AccountID: 3}},
	}

	var nilSelections atomic.Int64
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				sel := svc.selectByCapacityOrLRU(accounts, false)
				if sel == nil {
					nilSelections.Add(1)
					continue
				}
				svc.recordLocalSelection(sel.account.ID)
			}
		}()
	}
	wg.Wait()
	require.Zero(t, nilSelections.Load(), "selectByCapacityOrLRU must never return nil for non-empty candidates")

	// Expired timestamps are ignored immediately and evicted on a new commit.
	var expired localSelectionFreshness
	expired.recordAt(999, time.Now().Add(-(localSelectionFreshnessTTL + time.Minute)))
	_, ok := expired.lookup(999, time.Now())
	require.False(t, ok)
	expired.record(1)
	_, stillPresent := expired.entries[999]
	require.False(t, stillPresent)
}

func TestSelectAccountForModel_CountTokensAndLegacyPathRespectWeightAndFreshness(t *testing.T) {
	ctx := context.Background()

	t.Run("mixed capacity count_tokens avoids pinning all sessions to oldest direct OAuth", func(t *testing.T) {
		groupID := int64(41)
		now := time.Now()
		older := now.Add(-2 * time.Hour)
		accounts := []Account{
			{ID: 1, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Priority: 10, Concurrency: 12, Status: StatusActive, Schedulable: true, LastUsedAt: &older},
			{ID: 19, Platform: PlatformAnthropic, Type: AccountTypeAPIKey, Priority: 10, Concurrency: 360, Status: StatusActive, Schedulable: true, LastUsedAt: &now},
		}
		group := &Group{ID: groupID, Platform: PlatformAnthropic, Status: StatusActive, Hydrated: true}
		svc, _ := newCapacitySchedulingService(accounts, group, nil, nil, nil)

		const total = 3100
		counts := map[int64]int{}
		for i := 0; i < total; i++ {
			acc, err := svc.SelectAccountForModel(ctx, &groupID, "", "claude-sonnet-5")
			require.NoError(t, err)
			require.NotNil(t, acc)
			counts[acc.ID]++
		}
		// Expected: 360/372 = 96.77% vs 12/372 = 3.23%
		require.InDelta(t, 360.0/372.0, float64(counts[19])/float64(total), 0.02)
		require.InDelta(t, 12.0/372.0, float64(counts[1])/float64(total), 0.02)
	})

	t.Run("homogeneous count_tokens rotates via local freshness despite frozen DB LastUsedAt", func(t *testing.T) {
		groupID := int64(42)
		stale := time.Now().Add(-15 * time.Minute)
		accounts := make([]Account, 0, 4)
		for i := int64(1); i <= 4; i++ {
			ts := stale.Add(time.Duration(i) * time.Second)
			accounts = append(accounts, Account{
				ID: i, Platform: PlatformAnthropic, Type: AccountTypeOAuth,
				Priority: 10, Concurrency: 12, Status: StatusActive, Schedulable: true, LastUsedAt: &ts,
			})
		}
		group := &Group{ID: groupID, Platform: PlatformAnthropic, Status: StatusActive, Hydrated: true}
		svc, _ := newCapacitySchedulingService(accounts, group, nil, nil, nil)

		var seq []int64
		for i := 0; i < 8; i++ {
			acc, err := svc.SelectAccountForModel(ctx, &groupID, "", "claude-sonnet-5")
			require.NoError(t, err)
			seq = append(seq, acc.ID)
		}
		require.Equal(t, []int64{1, 2, 3, 4, 1, 2, 3, 4}, seq)
	})

	t.Run("LoadBatchEnabled=false honors weighted capacity and local freshness", func(t *testing.T) {
		groupID := int64(43)
		stale := time.Now().Add(-15 * time.Minute)
		accounts := make([]Account, 0, 3)
		for i := int64(1); i <= 3; i++ {
			ts := stale.Add(time.Duration(i) * time.Second)
			accounts = append(accounts, Account{
				ID: i, Platform: PlatformAnthropic, Type: AccountTypeOAuth,
				Priority: 10, Concurrency: 12, Status: StatusActive, Schedulable: true, LastUsedAt: &ts,
			})
		}
		group := &Group{ID: groupID, Platform: PlatformAnthropic, Status: StatusActive, Hydrated: true}
		svc, _ := newCapacitySchedulingService(accounts, group, nil, nil, nil)
		svc.cfg.Gateway.Scheduling.LoadBatchEnabled = false

		var seq []int64
		for i := 0; i < 6; i++ {
			res, err := svc.SelectAccountWithLoadAwareness(ctx, &groupID, "", "claude-sonnet-5", nil, "", 0)
			require.NoError(t, err)
			seq = append(seq, res.Account.ID)
			if res.ReleaseFunc != nil {
				res.ReleaseFunc()
			}
		}
		require.Equal(t, []int64{1, 2, 3, 1, 2, 3}, seq)

		// Also verify weighted capacity with LoadBatchEnabled=false on single-platform path.
		groupID2 := int64(430)
		now := time.Now()
		older := now.Add(-2 * time.Hour)
		weightedAccounts := []Account{
			{ID: 1, Platform: PlatformOpenAI, Type: AccountTypeOAuth, Priority: 10, Concurrency: 12, Status: StatusActive, Schedulable: true, LastUsedAt: &older},
			{ID: 19, Platform: PlatformOpenAI, Type: AccountTypeAPIKey, Priority: 10, Concurrency: 360, Status: StatusActive, Schedulable: true, LastUsedAt: &now},
		}
		group2 := &Group{ID: groupID2, Platform: PlatformOpenAI, Status: StatusActive, Hydrated: true}
		svc2, _ := newCapacitySchedulingService(weightedAccounts, group2, nil, nil, nil)
		svc2.cfg.Gateway.Scheduling.LoadBatchEnabled = false

		const total = 3100
		counts := map[int64]int{}
		for i := 0; i < total; i++ {
			res, err := svc2.SelectAccountWithLoadAwareness(ctx, &groupID2, "", "gpt-5", nil, "", 0)
			require.NoError(t, err)
			counts[res.Account.ID]++
		}
		require.InDelta(t, 360.0/372.0, float64(counts[19])/float64(total), 0.02)
	})
}

func TestSelectAccountWithLoadAwareness_PreferSoonestResetWithMixedRelays(t *testing.T) {
	ctx := context.Background()
	soon := time.Now().Add(30 * time.Minute)
	later := time.Now().Add(4 * time.Hour)

	t.Run("mixed direct OAuth + unequal-weight APIKey relay is not starved by PreferSoonestReset", func(t *testing.T) {
		groupID := int64(44)
		accounts := []Account{
			{ID: 1, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Priority: 10, Concurrency: 12, Status: StatusActive, Schedulable: true, SessionWindowEnd: &soon},
			{ID: 19, Platform: PlatformAnthropic, Type: AccountTypeAPIKey, Priority: 10, Concurrency: 360, Status: StatusActive, Schedulable: true, SessionWindowEnd: nil},
		}
		loadMap := map[int64]*AccountLoadInfo{1: {AccountID: 1}, 19: {AccountID: 19}}
		group := &Group{ID: groupID, Platform: PlatformAnthropic, Status: StatusActive, Hydrated: true}
		svc, _ := newCapacitySchedulingService(accounts, group, loadMap, nil, nil)
		svc.cfg.Gateway.Scheduling.PreferSoonestReset = true

		const total = 3100
		counts := map[int64]int{}
		for i := 0; i < total; i++ {
			res, err := svc.SelectAccountWithLoadAwareness(ctx, &groupID, "", "claude-sonnet-5", nil, "", 0)
			require.NoError(t, err)
			counts[res.Account.ID]++
		}
		require.InDelta(t, 360.0/372.0, float64(counts[19])/float64(total), 0.02)
	})

	t.Run("mixed direct OAuth + equal-weight APIKey relay is not starved by PreferSoonestReset", func(t *testing.T) {
		groupID := int64(45)
		stale1 := time.Now().Add(-20 * time.Minute)
		stale2 := time.Now().Add(-10 * time.Minute)
		accounts := []Account{
			{ID: 1, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Priority: 80, Concurrency: 8, Status: StatusActive, Schedulable: true, SessionWindowEnd: &soon, LastUsedAt: &stale2},
			{ID: 20, Platform: PlatformAnthropic, Type: AccountTypeAPIKey, Priority: 80, Concurrency: 8, Status: StatusActive, Schedulable: true, SessionWindowEnd: nil, LastUsedAt: &stale1},
		}
		loadMap := map[int64]*AccountLoadInfo{1: {AccountID: 1}, 20: {AccountID: 20}}
		group := &Group{ID: groupID, Platform: PlatformAnthropic, Status: StatusActive, Hydrated: true}
		svc, _ := newCapacitySchedulingService(accounts, group, loadMap, nil, nil)
		svc.cfg.Gateway.Scheduling.PreferSoonestReset = true

		// Both accounts rotate evenly instead of starving APIKey relay id=20.
		res1, err := svc.SelectAccountWithLoadAwareness(ctx, &groupID, "", "claude-sonnet-5", nil, "", 0)
		require.NoError(t, err)
		res2, err := svc.SelectAccountWithLoadAwareness(ctx, &groupID, "", "claude-sonnet-5", nil, "", 0)
		require.NoError(t, err)
		require.Equal(t, []int64{20, 1}, []int64{res1.Account.ID, res2.Account.ID})
	})

	t.Run("pure OAuth homogeneous pool still honors PreferSoonestReset", func(t *testing.T) {
		groupID := int64(46)
		accounts := []Account{
			{ID: 1, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Priority: 10, Concurrency: 12, Status: StatusActive, Schedulable: true, SessionWindowEnd: &later},
			{ID: 2, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Priority: 10, Concurrency: 12, Status: StatusActive, Schedulable: true, SessionWindowEnd: &soon},
		}
		loadMap := map[int64]*AccountLoadInfo{1: {AccountID: 1}, 2: {AccountID: 2}}
		group := &Group{ID: groupID, Platform: PlatformAnthropic, Status: StatusActive, Hydrated: true}
		svc, _ := newCapacitySchedulingService(accounts, group, loadMap, nil, nil)
		svc.cfg.Gateway.Scheduling.PreferSoonestReset = true

		for i := 0; i < 10; i++ {
			res, err := svc.SelectAccountWithLoadAwareness(ctx, &groupID, "", "claude-sonnet-5", nil, "", 0)
			require.NoError(t, err)
			require.Equal(t, int64(2), res.Account.ID)
		}
	})
}

func TestSelectAccountWithLoadAwareness_WaitPlansRespectCapacityAndFreshness(t *testing.T) {
	ctx := context.Background()

	t.Run("Layer 1 routed WaitPlan weights by capacity instead of piling on oldest direct account", func(t *testing.T) {
		groupID := int64(47)
		const model = "claude-fable-5-2"
		older := time.Now().Add(-2 * time.Hour)
		now := time.Now()
		accounts := []Account{
			{ID: 1, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Priority: 80, Concurrency: 8, Status: StatusActive, Schedulable: true, LastUsedAt: &older},
			{ID: 21, Platform: PlatformAnthropic, Type: AccountTypeAPIKey, Priority: 80, Concurrency: 40, Status: StatusActive, Schedulable: true, LastUsedAt: &now},
		}
		loadMap := map[int64]*AccountLoadInfo{1: {AccountID: 1, LoadRate: 0}, 21: {AccountID: 21, LoadRate: 0}}
		acquireResults := map[int64]bool{1: false, 21: false}
		group := &Group{
			ID: groupID, Platform: PlatformAnthropic, Status: StatusActive, Hydrated: true,
			ModelRoutingEnabled: true, ModelRouting: map[string][]int64{model: {1, 21}},
		}
		svc, _ := newCapacitySchedulingService(accounts, group, loadMap, acquireResults, nil)

		const total = 3000
		counts := map[int64]int{}
		for i := 0; i < total; i++ {
			res, err := svc.SelectAccountWithLoadAwareness(ctx, &groupID, "", model, nil, "", 0)
			require.NoError(t, err)
			require.False(t, res.Acquired)
			require.NotNil(t, res.WaitPlan)
			counts[res.WaitPlan.AccountID]++
		}
		// Expected: 40/48 = 83.33% on relay vs 8/48 = 16.67% on direct.
		require.InDelta(t, 40.0/48.0, float64(counts[21])/float64(total), 0.03)
		require.InDelta(t, 8.0/48.0, float64(counts[1])/float64(total), 0.03)
	})

	t.Run("Layer 3 fallback WaitPlan rotates homogeneous waiters and weights heterogeneous waiters", func(t *testing.T) {
		groupID := int64(48)
		stale := time.Now().Add(-15 * time.Minute)
		accounts := make([]Account, 0, 3)
		loadMap := make(map[int64]*AccountLoadInfo, 3)
		for i := int64(1); i <= 3; i++ {
			ts := stale.Add(time.Duration(i) * time.Second)
			accounts = append(accounts, Account{
				ID: i, Platform: PlatformAnthropic, Type: AccountTypeOAuth,
				Priority: 10, Concurrency: 12, Status: StatusActive, Schedulable: true, LastUsedAt: &ts,
			})
			loadMap[i] = &AccountLoadInfo{AccountID: i, LoadRate: 100}
		}
		group := &Group{ID: groupID, Platform: PlatformAnthropic, Status: StatusActive, Hydrated: true}
		svc, _ := newCapacitySchedulingService(accounts, group, loadMap, nil, nil)

		var seq []int64
		for i := 0; i < 6; i++ {
			res, err := svc.SelectAccountWithLoadAwareness(ctx, &groupID, "", "claude-sonnet-5", nil, "", 0)
			require.NoError(t, err)
			require.False(t, res.Acquired)
			require.NotNil(t, res.WaitPlan)
			seq = append(seq, res.WaitPlan.AccountID)
		}
		require.Equal(t, []int64{1, 2, 3, 1, 2, 3}, seq)

		// Heterogeneous Layer 3 WaitPlan weights by capacity even in random mode.
		groupID2 := int64(480)
		older := time.Now().Add(-2 * time.Hour)
		now := time.Now()
		hetAccounts := []Account{
			{ID: 1, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Priority: 10, Concurrency: 12, Status: StatusActive, Schedulable: true, LastUsedAt: &older},
			{ID: 19, Platform: PlatformAnthropic, Type: AccountTypeAPIKey, Priority: 10, Concurrency: 360, Status: StatusActive, Schedulable: true, LastUsedAt: &now},
		}
		hetLoad := map[int64]*AccountLoadInfo{1: {AccountID: 1, LoadRate: 100}, 19: {AccountID: 19, LoadRate: 100}}
		group2 := &Group{ID: groupID2, Platform: PlatformAnthropic, Status: StatusActive, Hydrated: true}
		svc2, _ := newCapacitySchedulingService(hetAccounts, group2, hetLoad, nil, nil)
		svc2.cfg.Gateway.Scheduling.FallbackSelectionMode = "random"

		const total = 3100
		counts := map[int64]int{}
		for i := 0; i < total; i++ {
			res, err := svc2.SelectAccountWithLoadAwareness(ctx, &groupID2, "", "claude-sonnet-5", nil, "", 0)
			require.NoError(t, err)
			require.False(t, res.Acquired)
			require.NotNil(t, res.WaitPlan)
			counts[res.WaitPlan.AccountID]++
		}
		require.InDelta(t, 360.0/372.0, float64(counts[19])/float64(total), 0.02)
	})
}

func TestSelectAccountWithLoadAwareness_DuplicateModelRoutingIDsDoNotMultiplyWeight(t *testing.T) {
	ctx := context.Background()
	groupID := int64(49)
	const model = "claude-fable-5-2"

	// Unequal weights ensure selectByWeightedCapacity is exercised: if ID 1 were
	// NOT deduplicated across 5 copies, ID 1 would get 40/80 (50%) instead of 8/48 (16.7%).
	accounts := []Account{
		{ID: 1, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Priority: 80, Concurrency: 8, Status: StatusActive, Schedulable: true},
		{ID: 21, Platform: PlatformAnthropic, Type: AccountTypeAPIKey, Priority: 80, Concurrency: 40, Status: StatusActive, Schedulable: true},
	}
	loadMap := map[int64]*AccountLoadInfo{1: {AccountID: 1}, 21: {AccountID: 21}}
	group := &Group{
		ID: groupID, Platform: PlatformAnthropic, Status: StatusActive, Hydrated: true,
		ModelRoutingEnabled: true,
		ModelRouting:        map[string][]int64{model: {1, 1, 1, 1, 1, 21}},
	}
	svc, _ := newCapacitySchedulingService(accounts, group, loadMap, nil, nil)

	const total = 3000
	counts := map[int64]int{}
	for i := 0; i < total; i++ {
		res, err := svc.SelectAccountWithLoadAwareness(ctx, &groupID, "", model, nil, "", 0)
		require.NoError(t, err)
		counts[res.Account.ID]++
	}
	require.InDelta(t, 8.0/48.0, float64(counts[1])/float64(total), 0.03)
	require.InDelta(t, 40.0/48.0, float64(counts[21])/float64(total), 0.03)
}

func TestSelectAccountWithLoadAwareness_FailedSessionOrHydrationDoesNotAdvanceFreshness(t *testing.T) {
	ctx := context.Background()

	t.Run("session limit rejection does not bump local freshness", func(t *testing.T) {
		groupID := int64(50)
		t1 := time.Now().Add(-20 * time.Minute)
		t2 := time.Now().Add(-10 * time.Minute)
		accounts := []Account{
			{ID: 1, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Priority: 10, Concurrency: 12, Status: StatusActive, Schedulable: true, LastUsedAt: &t1, Extra: map[string]any{"max_sessions": 5}},
			{ID: 2, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Priority: 10, Concurrency: 12, Status: StatusActive, Schedulable: true, LastUsedAt: &t2, Extra: map[string]any{"max_sessions": 5}},
		}
		loadMap := map[int64]*AccountLoadInfo{1: {AccountID: 1}, 2: {AccountID: 2}}
		group := &Group{ID: groupID, Platform: PlatformAnthropic, Status: StatusActive, Hydrated: true}
		svc, _ := newCapacitySchedulingService(accounts, group, loadMap, nil, nil)
		sessCache := &rejectingSessionLimitCache{rejectIDs: map[int64]bool{1: true}}
		svc.sessionLimitCache = sessCache

		res1, err := svc.SelectAccountWithLoadAwareness(ctx, &groupID, "sess-1", "claude-sonnet-5", nil, "", 0)
		require.NoError(t, err)
		require.Equal(t, int64(2), res1.Account.ID)
		require.Equal(t, 1, sessCache.registerCalls[1], "RegisterSession must have rejected account 1")
		_, recorded1 := svc.selectionFreshness.lookup(1, time.Now())
		require.False(t, recorded1, "session-rejected account must not advance local freshness")

		// Once account 1 allows sessions again, it must still be oldest and selected first.
		sessCache.rejectIDs[1] = false
		res2, err := svc.SelectAccountWithLoadAwareness(ctx, &groupID, "sess-2", "claude-sonnet-5", nil, "", 0)
		require.NoError(t, err)
		require.Equal(t, int64(1), res2.Account.ID)
	})

	t.Run("hydration failure does not bump local freshness", func(t *testing.T) {
		groupID := int64(51)
		t1 := time.Now().Add(-20 * time.Minute)
		t2 := time.Now().Add(-10 * time.Minute)
		hydrateErr := errors.New("hydrate db error")
		accounts := []Account{
			{ID: 1, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Priority: 10, Concurrency: 12, Status: StatusActive, Schedulable: true, LastUsedAt: &t1, Extra: map[string]any{"max_sessions": 1}},
			{ID: 2, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Priority: 10, Concurrency: 12, Status: StatusActive, Schedulable: true, LastUsedAt: &t2},
		}
		loadMap := map[int64]*AccountLoadInfo{1: {AccountID: 1}, 2: {AccountID: 2}}
		group := &Group{ID: groupID, Platform: PlatformAnthropic, Status: StatusActive, Hydrated: true}
		svc, _ := newCapacitySchedulingService(accounts, group, loadMap, nil, nil)
		failRepo := &failingHydrationAccountRepo{
			mockAccountRepoForPlatform: svc.accountRepo.(*mockAccountRepoForPlatform),
			failGetByID:                map[int64]error{1: hydrateErr},
		}
		svc.accountRepo = failRepo
		snapCache := &snapshotHydrationCache{
			snapshot: []*Account{&accounts[0], &accounts[1]},
			accounts: map[int64]*Account{},
		}
		svc.schedulerSnapshot = NewSchedulerSnapshotService(snapCache, nil, failRepo, nil, nil)

		reservations := &recordingSessionReservation{}
		svc.sessionLimitCache = reservations
		_, err := svc.SelectAccountWithLoadAwareness(ctx, &groupID, "session", "claude-sonnet-5", nil, "", 0)
		require.ErrorIs(t, err, hydrateErr)
		require.NotEmpty(t, reservations.reserved)
		require.Equal(t, reservations.reserved, reservations.released)
		require.False(t, reservations.served)
		require.Equal(t, 1, failRepo.getByIDCalls[1], "hydrateSelectedAccount must have invoked GetByID for account 1")

		_, recorded := svc.selectionFreshness.lookup(1, time.Now())
		require.False(t, recorded, "failed hydration must not mark account locally selected")
	})
}

func TestSelectByCapacityOrLRU_PreferOAuthAndNilTransition(t *testing.T) {
	t.Run("equal-weight preferOAuth prefers OAuth on tied LastUsedAt", func(t *testing.T) {
		var svc GatewayService
		accounts := []accountWithLoad{
			{account: &Account{ID: 1, Platform: PlatformGemini, Type: AccountTypeAPIKey, Priority: 10, Concurrency: 12}, loadInfo: &AccountLoadInfo{AccountID: 1}},
			{account: &Account{ID: 2, Platform: PlatformGemini, Type: AccountTypeOAuth, Priority: 10, Concurrency: 12}, loadInfo: &AccountLoadInfo{AccountID: 2}},
		}
		for i := 0; i < 20; i++ {
			sel := svc.selectByCapacityOrLRU(accounts, true)
			require.NotNil(t, sel)
			require.Equal(t, int64(2), sel.account.ID)
		}
	})

	t.Run("nil LastUsedAt transitions cleanly after local selection", func(t *testing.T) {
		var svc GatewayService
		accounts := []accountWithLoad{
			{account: &Account{ID: 1, Priority: 10, Concurrency: 12, LastUsedAt: nil}, loadInfo: &AccountLoadInfo{AccountID: 1}},
			{account: &Account{ID: 2, Priority: 10, Concurrency: 12, LastUsedAt: nil}, loadInfo: &AccountLoadInfo{AccountID: 2}},
		}
		first := svc.selectByCapacityOrLRU(accounts, false)
		require.NotNil(t, first)
		svc.recordLocalSelection(first.account.ID)

		second := svc.selectByCapacityOrLRU(accounts, false)
		require.NotNil(t, second)
		require.NotEqual(t, first.account.ID, second.account.ID, "remaining nil LastUsedAt account must be chosen next")
	})

	t.Run("extreme concurrency values clamp cleanly without int64 overflow", func(t *testing.T) {
		huge := int(^uint(0) >> 1) // math.MaxInt
		accounts := []accountWithLoad{
			{account: &Account{ID: 1, Concurrency: huge}, loadInfo: &AccountLoadInfo{AccountID: 1}},
			{account: &Account{ID: 2, Concurrency: huge}, loadInfo: &AccountLoadInfo{AccountID: 2}},
			{account: &Account{ID: 3, Concurrency: 1}, loadInfo: &AccountLoadInfo{AccountID: 3}},
		}
		for i := 0; i < 50; i++ {
			sel := selectByWeightedCapacity(accounts)
			require.NotNil(t, sel)
		}
	})
}
