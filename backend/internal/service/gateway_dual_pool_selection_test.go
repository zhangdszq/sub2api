//go:build unit

package service

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type recordingDualPoolCache struct {
	*mockConcurrencyCache
	slotLimit   int
	loadFactors map[int64]int
}

func (r *recordingDualPoolCache) AcquireAccountSlot(ctx context.Context, id int64, limit int, requestID string) (bool, error) {
	r.slotLimit = limit
	return r.mockConcurrencyCache.AcquireAccountSlot(ctx, id, limit, requestID)
}

func (r *recordingDualPoolCache) GetAccountsLoadBatch(ctx context.Context, accounts []AccountWithConcurrency) (map[int64]*AccountLoadInfo, error) {
	for _, a := range accounts {
		r.loadFactors[a.ID] = a.MaxConcurrency
	}
	return r.mockConcurrencyCache.GetAccountsLoadBatch(ctx, accounts)
}

func TestDualPoolRoutedStickyUsesModelSlotLimit(t *testing.T) {
	const model = "claude-fable-5-1"
	for _, granted := range []bool{true, false} {
		f := newLoadAwareRestrictionFixture(t, false, map[string]int64{"session": 1}, map[string][]int64{model: {1}})
		f.svc.cfg.Gateway.Scheduling.StickySessionMaxWaiting = 3
		a := &f.svc.accountRepo.(*mockAccountRepoForPlatform).accounts[0]
		a.Concurrency = 8
		a.Extra = map[string]any{"model_concurrency_limits": map[string]any{model: 6}}
		f.concurrencyCache.acquireResults = map[int64]bool{1: granted}
		cache := &recordingDualPoolCache{mockConcurrencyCache: f.concurrencyCache, loadFactors: map[int64]int{}}
		f.svc.concurrencyService = NewConcurrencyService(cache)
		selected, err := f.svc.SelectAccountWithLoadAwareness(f.ctx, &f.groupID, "session", model, nil, "", 0)
		require.NoError(t, err)
		require.Equal(t, int64(1), selected.Account.ID)
		require.Equal(t, 6, cache.slotLimit)
		require.Zero(t, cache.loadBatchCalls)
		require.Equal(t, granted, selected.Acquired)
		if !granted {
			require.Equal(t, 6, selected.WaitPlan.MaxConcurrency)
		}
	}
}

func TestDualPoolSelectionRecordsOnlyObservedCapacityFallback(t *testing.T) {
	const model = "claude-fable-5-1"
	for _, tc := range []struct {
		name     string
		routed   []int64
		proLoad  int
		wantID   int64
		overflow bool
	}{
		{"available primary", nil, 0, 1, false},
		{"primary at capacity", nil, 100, 2, true},
		{"explicit backup only", []int64{2}, 100, 2, false},
		{"routed full primary", []int64{1, 2}, 100, 2, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var routes map[string][]int64
			if tc.routed != nil {
				routes = map[string][]int64{model: tc.routed}
			}
			f := newLoadAwareRestrictionFixture(t, false, nil, routes)
			accounts := f.svc.accountRepo.(*mockAccountRepoForPlatform).accounts
			factor := 32
			accounts[0].Concurrency = 8
			accounts[0].LoadFactor = &factor
			for i, tier := range []string{"PRO", "MAX"} {
				accounts[i].Extra = map[string]any{"anytoken_pool_tier": tier, "anytoken_dual_pool_enabled": true}
			}
			f.concurrencyCache.loadMap = map[int64]*AccountLoadInfo{1: {AccountID: 1, LoadRate: tc.proLoad}}
			cache := &recordingDualPoolCache{mockConcurrencyCache: f.concurrencyCache, loadFactors: map[int64]int{}}
			f.svc.concurrencyService = NewConcurrencyService(cache)
			selected, err := f.svc.SelectAccountWithLoadAwareness(f.ctx, &f.groupID, "", model, nil, "", 0)
			require.NoError(t, err)
			require.Equal(t, tc.wantID, selected.Account.ID)
			require.Equal(t, tc.overflow, selected.ProCapacityFallback)
			if weight, ok := cache.loadFactors[1]; ok {
				require.Equal(t, factor, weight)
			}
		})
	}
}

func TestDualPoolSelectionRecordsSoftSleepAndRateLimitFallback(t *testing.T) {
	future := time.Now().Add(15 * time.Minute)
	for _, tc := range []struct {
		name     string
		model    string
		routed   []int64
		setupPro func(*Account)
		setupMax func(*Account)
		overflow bool
	}{
		{
			name:  "pro soft-sleeping via temp unschedulable overflows to max",
			model: "claude-sonnet-4-6",
			setupPro: func(a *Account) {
				a.TempUnschedulableUntil = &future
			},
			overflow: true,
		},
		{
			name:   "routed pro in 429 cooldown overflows to max",
			model:  "claude-sonnet-4-6",
			routed: []int64{1, 2},
			setupPro: func(a *Account) {
				a.RateLimitResetAt = &future
			},
			overflow: true,
		},
		{
			name:  "manually paused pro does not count as capacity overflow",
			model: "claude-sonnet-4-6",
			setupPro: func(a *Account) {
				a.Schedulable = false
			},
			overflow: false,
		},
		{
			name:  "opus dedicated max lane stays non-overflow even while pro soft-sleeps",
			model: "claude-opus-4-6",
			setupPro: func(a *Account) {
				a.TempUnschedulableUntil = &future
			},
			setupMax: func(a *Account) {
				a.Extra["model_priority_overrides"] = map[string]any{"claude-opus-*": 5}
			},
			overflow: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var routes map[string][]int64
			if tc.routed != nil {
				routes = map[string][]int64{tc.model: tc.routed}
			}
			f := newLoadAwareRestrictionFixture(t, false, nil, routes)
			accounts := f.svc.accountRepo.(*mockAccountRepoForPlatform).accounts
			accounts[0].Priority = 10
			accounts[1].Priority = 80
			for i, tier := range []string{"PRO", "MAX"} {
				accounts[i].Credentials = nil
				accounts[i].AccountGroups = []AccountGroup{{GroupID: f.groupID}}
				accounts[i].Extra = map[string]any{"anytoken_pool_tier": tier, "anytoken_dual_pool_enabled": true}
			}
			if tc.setupPro != nil {
				tc.setupPro(&accounts[0])
			}
			if tc.setupMax != nil {
				tc.setupMax(&accounts[1])
			}
			selected, err := f.svc.SelectAccountWithLoadAwareness(f.ctx, &f.groupID, "", tc.model, nil, "", 0)
			require.NoError(t, err)
			require.Equal(t, int64(2), selected.Account.ID)
			require.Equal(t, tc.overflow, selected.ProCapacityFallback)
		})
	}
}

func TestDualPoolCapacityAttributionRespectsSelectionPath(t *testing.T) {
	const model = "claude-sonnet-4-6"
	for _, batch := range []bool{true, false} {
		for _, tc := range []struct {
			name     string
			sticky   bool
			excluded bool
			routes   []int64
			overflow bool
		}{
			{name: "preferred Pro cooling", overflow: true},
			{name: "sticky Max with healthy Pro", sticky: true},
			{name: "routed sticky Max", sticky: true, routes: []int64{1, 2, 3}},
			{name: "Pro excluded", excluded: true},
			{name: "Max-only route", routes: []int64{2}},
		} {
			t.Run(fmt.Sprintf("batch=%t/%s", batch, tc.name), func(t *testing.T) {
				var session string
				var bindings map[string]int64
				if tc.sticky {
					session = "existing"
					bindings = map[string]int64{session: 2}
				}
				var routing map[string][]int64
				if len(tc.routes) > 0 {
					routing = map[string][]int64{model: tc.routes}
				}
				f := newLoadAwareRestrictionFixture(t, false, bindings, routing)
				f.svc.cfg.Gateway.Scheduling.LoadBatchEnabled = batch
				repo := f.svc.accountRepo.(*mockAccountRepoForPlatform)
				for i, tier := range []string{"PRO", "MAX"} {
					a := &repo.accounts[i]
					a.Credentials = nil
					a.AccountGroups = []AccountGroup{{GroupID: f.groupID}}
					a.GroupIDs = []int64{f.groupID}
					a.Extra = map[string]any{"anytoken_pool_tier": tier, "anytoken_dual_pool_enabled": true}
				}
				future := time.Now().Add(time.Hour)
				repo.accounts[0].Priority = 10
				repo.accounts[0].RateLimitResetAt = &future
				repo.accounts[1].Priority = 80
				if tc.sticky {
					healthy := repo.accounts[0]
					healthy.ID = 3
					healthy.RateLimitResetAt = nil
					repo.accounts = append(repo.accounts, healthy)
					for i := range repo.accounts {
						repo.accountsByID[repo.accounts[i].ID] = &repo.accounts[i]
					}
				}
				var excluded map[int64]struct{}
				if tc.excluded {
					excluded = map[int64]struct{}{1: {}}
				}
				selected, err := f.svc.SelectAccountWithLoadAwareness(f.ctx, &f.groupID, session, model, excluded, "", 0)
				require.NoError(t, err)
				require.Equal(t, int64(2), selected.Account.ID)
				require.Equal(t, tc.overflow, selected.ProCapacityFallback)
			})
		}
	}
}

func TestAdminPolicyUpdatePreservesGatewayUsage(t *testing.T) {
	repo := &updateAccountCredsRepoStub{account: &Account{ID: 1, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Status: StatusActive, Extra: map[string]any{
		ClaudeCredentialHoldKey: true,
		"session_window_utilization": 0.8, "passive_usage_7d_utilization": 0.85, "passive_usage_7d_reset": "2030-01-01T00:00:00Z",
	}}}
	svc := &adminServiceImpl{accountRepo: repo}
	updated, err := svc.UpdateAccount(context.Background(), 1, &UpdateAccountInput{Extra: map[string]any{"account_scheduling_threshold": 75, "passive_usage_7d_utilization": 0.1, "passive_usage_sampled_at": "stale", ClaudeCredentialHoldKey: false}})
	require.NoError(t, err)
	require.Equal(t, true, updated.Extra[ClaudeCredentialHoldKey])
	require.Equal(t, 0.8, updated.Extra["session_window_utilization"])
	require.Equal(t, 0.85, updated.Extra["passive_usage_7d_utilization"])
	require.Equal(t, "2030-01-01T00:00:00Z", updated.Extra["passive_usage_7d_reset"])
	require.NotContains(t, updated.Extra, "passive_usage_sampled_at")
}

type ttlRecordingGatewayCache struct {
	*sentinelMissGatewayCache
	ttl time.Duration
}

func (c *ttlRecordingGatewayCache) SetSessionAccountID(ctx context.Context, groupID int64, key string, id int64, ttl time.Duration) error {
	c.ttl = ttl
	return c.mockGatewayCacheForPlatform.SetSessionAccountID(ctx, groupID, key, id, ttl)
}

func TestAdmittedAccountSessionUsesConfiguredTTL(t *testing.T) {
	groupID := int64(1)
	base := &mockGatewayCacheForPlatform{sessionBindings: map[string]int64{}}
	cache := &ttlRecordingGatewayCache{sentinelMissGatewayCache: &sentinelMissGatewayCache{base}}
	svc := &GatewayService{cache: cache}
	ctx := context.WithValue(context.Background(), openAIProfitControlGateCtxKey{}, &openAIProfitControlGate{groupID: groupID, platform: PlatformAnthropic, threshold: 0.5})
	a := &Account{ID: 12, Extra: map[string]any{"sticky_session_ttl_minutes": 12}}
	require.NoError(t, svc.BindAdmittedAccountSession(ctx, &groupID, "known-ttl", a))
	require.Equal(t, 12*time.Minute, cache.ttl)
	a.Extra = nil
	require.NoError(t, svc.BindAdmittedAccountSession(ctx, &groupID, "default-ttl", a))
	require.Equal(t, stickySessionTTL, cache.ttl)
}

type countingAvailabilityRepo struct {
	*mockAccountRepoForPlatform
	availabilityCalls int
}

func (r *countingAvailabilityRepo) ListModelAvailabilityCandidates(ctx context.Context, groupID *int64, platforms []string, includeGrouped bool) ([]Account, error) {
	r.availabilityCalls++
	return r.mockAccountRepoForPlatform.ListModelAvailabilityCandidates(ctx, groupID, platforms, includeGrouped)
}

func TestDualPoolPrimaryCooldownLookupUsesShortTTLCache(t *testing.T) {
	const model = "claude-sonnet-4-6"
	f := newLoadAwareRestrictionFixture(t, false, nil, nil)
	baseRepo := f.svc.accountRepo.(*mockAccountRepoForPlatform)
	countingRepo := &countingAvailabilityRepo{mockAccountRepoForPlatform: baseRepo}
	f.svc.accountRepo = countingRepo
	f.svc.primaryPoolCandidatesTTL = 5 * time.Second

	future := time.Now().Add(20 * time.Minute)
	baseRepo.accounts[0].Priority = 10
	baseRepo.accounts[0].TempUnschedulableUntil = &future
	baseRepo.accounts[1].Priority = 80
	for i, tier := range []string{"PRO", "MAX"} {
		baseRepo.accounts[i].Credentials = nil
		baseRepo.accounts[i].AccountGroups = []AccountGroup{{GroupID: f.groupID}}
		baseRepo.accounts[i].Extra = map[string]any{"anytoken_pool_tier": tier, "anytoken_dual_pool_enabled": true}
	}

	for i := 0; i < 5; i++ {
		selected, err := f.svc.SelectAccountWithLoadAwareness(f.ctx, &f.groupID, "", model, nil, "", 0)
		require.NoError(t, err)
		require.Equal(t, int64(2), selected.Account.ID)
		require.True(t, selected.ProCapacityFallback)
	}
	require.Equal(t, 1, countingRepo.availabilityCalls, "repeated Max overflow selections within TTL should reuse cached primary pool candidates")
}

func TestDualPoolPrimaryCooldownLookupConcurrentRaceSafe(t *testing.T) {
	const model = "claude-sonnet-4-6"
	f := newLoadAwareRestrictionFixture(t, false, nil, nil)
	baseRepo := f.svc.accountRepo.(*mockAccountRepoForPlatform)
	f.svc.primaryPoolCandidatesTTL = 5 * time.Second

	future := time.Now().Add(20 * time.Minute)
	baseRepo.accounts[0].Priority = 10
	baseRepo.accounts[0].TempUnschedulableUntil = &future
	baseRepo.accounts[0].Credentials = map[string]any{
		"model_mapping": map[string]any{model: model},
	}
	baseRepo.accounts[1].Priority = 80
	baseRepo.accounts[1].Credentials = nil
	for i, tier := range []string{"PRO", "MAX"} {
		baseRepo.accounts[i].AccountGroups = []AccountGroup{{GroupID: f.groupID}}
		baseRepo.accounts[i].Extra = map[string]any{"anytoken_pool_tier": tier, "anytoken_dual_pool_enabled": true}
	}

	var wg sync.WaitGroup
	selectedMax := &baseRepo.accounts[1]
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				require.True(t, f.svc.hasTemporarilyUnavailablePrimaryPool(f.ctx, &f.groupID, PlatformAnthropic, false, model, nil, nil, nil, selectedMax))
			}
		}()
	}
	wg.Wait()
}

func TestDualPoolModelPriorityOverridesSurviveShuffleAndFallback(t *testing.T) {
	const opusModel = "claude-opus-4-5-20251101"
	dedicated := &Account{
		ID:          101,
		Platform:    PlatformAnthropic,
		Type:        AccountTypeOAuth,
		Status:      StatusActive,
		Schedulable: true,
		Priority:    50,
		Extra: map[string]any{
			"anytoken_dual_pool_enabled": true,
			"anytoken_pool_tier":         "MAX",
			"model_priority_overrides":   map[string]any{"claude-opus-*": 5},
		},
	}
	regular := &Account{
		ID:          102,
		Platform:    PlatformAnthropic,
		Type:        AccountTypeOAuth,
		Status:      StatusActive,
		Schedulable: true,
		Priority:    50,
		Extra: map[string]any{
			"anytoken_dual_pool_enabled": true,
			"anytoken_pool_tier":         "MAX",
		},
	}
	proLowerBase := &Account{
		ID:          103,
		Platform:    PlatformAnthropic,
		Type:        AccountTypeOAuth,
		Status:      StatusActive,
		Schedulable: true,
		Priority:    10,
		Extra: map[string]any{
			"anytoken_dual_pool_enabled": true,
			"anytoken_pool_tier":         "PRO",
		},
	}

	// Repeat enough iterations to catch any accidental cross-effective-priority shuffle.
	svc := &GatewayService{}
	for iter := 0; iter < 50; iter++ {
		withLoad := []accountWithLoad{
			{account: dedicated, loadInfo: &AccountLoadInfo{LoadRate: 0}},
			{account: regular, loadInfo: &AccountLoadInfo{LoadRate: 0}},
		}
		shuffleWithinSortGroupsForModel(withLoad, opusModel)
		require.Equal(t, int64(101), withLoad[0].account.ID)

		for _, mode := range []string{"last_used", "random"} {
			candidates := []*Account{proLowerBase, regular, dedicated}
			svc.sortCandidatesForFallback(candidates, false, mode, opusModel)
			require.Equal(t, int64(101), candidates[0].ID, "fallback mode %s must keep Opus override ahead of Pro base priority", mode)
			require.Equal(t, int64(103), candidates[1].ID)
			require.Equal(t, int64(102), candidates[2].ID)
		}
	}

	// Legacy selection path must also respect model_priority_overrides.
	f := newLoadAwareRestrictionFixture(t, false, nil, nil)
	baseRepo := f.svc.accountRepo.(*mockAccountRepoForPlatform)
	dedicatedCopy := *dedicated
	proCopy := *proLowerBase
	dedicatedCopy.AccountGroups = []AccountGroup{{GroupID: f.groupID}}
	proCopy.AccountGroups = []AccountGroup{{GroupID: f.groupID}}
	baseRepo.accounts = []Account{proCopy, dedicatedCopy}
	chosen, err := f.svc.SelectAccountForModelWithExclusions(f.ctx, &f.groupID, "", opusModel, nil)
	require.NoError(t, err)
	require.Equal(t, int64(101), chosen.ID)

	// Random fallback mode must preserve preferOAuth ordering within equal-priority groups.
	oauthAcc := &Account{ID: 201, Platform: PlatformGemini, Type: AccountTypeOAuth, Priority: 50}
	apiKeyAcc := &Account{ID: 202, Platform: PlatformGemini, Type: AccountTypeAPIKey, Priority: 50}
	for iter := 0; iter < 50; iter++ {
		cands := []*Account{apiKeyAcc, oauthAcc}
		svc.sortCandidatesForFallback(cands, true, "random", "gemini-2.5-pro")
		require.Equal(t, int64(201), cands[0].ID, "random fallback mode must keep OAuth ahead when preferOAuth=true")
	}
}

type stickyMetaTestCache struct {
	*sentinelMissGatewayCache
	mu             sync.Mutex
	metas          map[string]*StickySessionMeta
	lastTTL        time.Duration
	refreshTTL     time.Duration
	metaRefreshTTL time.Duration
}

func newStickyMetaTestCache(base *mockGatewayCacheForPlatform) *stickyMetaTestCache {
	return &stickyMetaTestCache{
		sentinelMissGatewayCache: &sentinelMissGatewayCache{base},
		metas:                    map[string]*StickySessionMeta{},
	}
}

func (c *stickyMetaTestCache) UpdateStickySession(_ context.Context, _ int64, key string, fn StickySessionUpdate) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	id := c.sessionBindings[key]
	next, ttl := fn(id, c.metas[key])
	if next == nil {
		return false, nil
	}
	if id == next.AccountID {
		c.refreshTTL = ttl
		c.metaRefreshTTL = ttl
	}
	c.sessionBindings[key] = next.AccountID
	c.metas[key] = next
	c.lastTTL = ttl
	return true, nil
}

func (c *stickyMetaTestCache) SetSessionAccountID(ctx context.Context, groupID int64, sessionHash string, accountID int64, ttl time.Duration) error {
	c.mu.Lock()
	c.lastTTL = ttl
	c.mu.Unlock()
	return c.sentinelMissGatewayCache.SetSessionAccountID(ctx, groupID, sessionHash, accountID, ttl)
}

func (c *stickyMetaTestCache) RefreshSessionTTL(ctx context.Context, groupID int64, sessionHash string, ttl time.Duration) error {
	c.mu.Lock()
	c.refreshTTL = ttl
	c.mu.Unlock()
	return c.sentinelMissGatewayCache.RefreshSessionTTL(ctx, groupID, sessionHash, ttl)
}

func (c *stickyMetaTestCache) DeleteSessionAccountID(ctx context.Context, groupID int64, sessionHash string) error {
	c.mu.Lock()
	delete(c.metas, sessionHash)
	c.mu.Unlock()
	return c.sentinelMissGatewayCache.DeleteSessionAccountID(ctx, groupID, sessionHash)
}

func (c *stickyMetaTestCache) CompareAndBindSessionAccountID(ctx context.Context, groupID int64, sessionHash string, accountID int64, replaceable []int64, ttl time.Duration) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cur := c.sessionBindings[sessionHash]
	if cur == accountID {
		c.refreshTTL = ttl
		c.lastTTL = ttl
		return true, nil
	}
	if cur == 0 {
		c.sessionBindings[sessionHash] = accountID
		c.lastTTL = ttl
		return true, nil
	}
	for _, r := range replaceable {
		if cur == r {
			c.sessionBindings[sessionHash] = accountID
			c.lastTTL = ttl
			return true, nil
		}
	}
	return false, nil
}

func (c *stickyMetaTestCache) CompareAndRefreshSessionAccountID(_ context.Context, _ int64, sessionHash string, accountID int64, ttl time.Duration) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sessionBindings[sessionHash] != accountID {
		return false, nil
	}
	c.refreshTTL = ttl
	return true, nil
}

func (c *stickyMetaTestCache) GetStickySessionMeta(_ context.Context, _ int64, sessionHash string) (*StickySessionMeta, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	m := c.metas[sessionHash]
	if m == nil {
		return nil, nil
	}
	cp := *m
	return &cp, nil
}

func (c *stickyMetaTestCache) SetStickySessionMeta(_ context.Context, _ int64, sessionHash string, meta *StickySessionMeta, _ time.Duration) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if meta == nil {
		delete(c.metas, sessionHash)
		return nil
	}
	cp := *meta
	c.metas[sessionHash] = &cp
	return nil
}

func (c *stickyMetaTestCache) RefreshStickySessionMetaTTL(_ context.Context, _ int64, sessionHash string, ttl time.Duration) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.metas[sessionHash] != nil {
		c.metaRefreshTTL = ttl
	}
	return nil
}

func (c *stickyMetaTestCache) DeleteStickySessionMeta(_ context.Context, _ int64, sessionHash string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.metas, sessionHash)
	return nil
}

func TestResolveEffectiveStickyTTL(t *testing.T) {
	now := time.Now()
	pro := &Account{ID: 1, Extra: map[string]any{"sticky_session_ttl_minutes": 30}}
	maxAcc := &Account{ID: 2, Extra: map[string]any{"sticky_session_ttl_minutes": 12}}

	// Low-cache 5m request on Pro never shrinks below 30m anti-drift floor.
	ttl, cacheSec, tokens := ResolveEffectiveStickyTTL(pro, &ClaudeUsage{CacheReadInputTokens: 200}, nil, now)
	require.Equal(t, 30*time.Minute, ttl)
	require.Equal(t, 300, cacheSec)
	require.Equal(t, 200, tokens)

	// 1h cache creation extends both Pro (30m) and Max (12m) to 65m.
	ttl, cacheSec, tokens = ResolveEffectiveStickyTTL(pro, &ClaudeUsage{
		CacheCreationInputTokens: 12000,
		CacheCreation1hTokens:    12000,
	}, nil, now)
	require.Equal(t, StickyExtended1hSessionTTL, ttl)
	require.Equal(t, 3600, cacheSec)
	require.Equal(t, 12000, tokens)

	ttl, cacheSec, _ = ResolveEffectiveStickyTTL(maxAcc, &ClaudeUsage{
		CacheCreationInputTokens: 8000,
		CacheCreation1hTokens:    8000,
	}, nil, now)
	require.Equal(t, StickyExtended1hSessionTTL, ttl)
	require.Equal(t, 3600, cacheSec)

	// Follow-up turn reading an active 1h cache preserves 65m TTL and 3600s cache TTL.
	prev1h := &StickySessionMeta{
		AccountID:       1,
		CacheTTLSeconds: 3600,
		LastActiveUnix:  now.Add(-20 * time.Minute).Unix(),
	}
	ttl, cacheSec, tokens = ResolveEffectiveStickyTTL(pro, &ClaudeUsage{CacheReadInputTokens: 12000}, prev1h, now)
	require.Equal(t, StickyExtended1hSessionTTL, ttl)
	require.Equal(t, 3600, cacheSec)
	require.Equal(t, 12000, tokens)

	// Once >60m elapsed without new 1h creation, reverts to 5m cache TTL and Pro's 30m floor.
	expired1h := &StickySessionMeta{
		AccountID:       1,
		CacheTTLSeconds: 3600,
		LastActiveUnix:  now.Add(-65 * time.Minute).Unix(),
	}
	ttl, cacheSec, _ = ResolveEffectiveStickyTTL(pro, &ClaudeUsage{CacheReadInputTokens: 12000}, expired1h, now)
	require.Equal(t, 30*time.Minute, ttl)
	require.Equal(t, 300, cacheSec)

	// P0 regression: billing cache_ttl_override="5m" zeroes CacheCreation1hTokens for billing,
	// yet ResolveEffectiveStickyTTL must still observe raw upstream 1h cache creation and extend to 65m.
	injected1h := &ClaudeUsage{
		CacheCreationInputTokens: 10000,
		CacheCreation1hTokens:    10000,
	}
	require.True(t, applyCacheTTLOverride(injected1h, cacheTTLTarget5m))
	require.Equal(t, 0, injected1h.CacheCreation1hTokens, "billing field rewritten to 5m")
	require.Equal(t, 10000, injected1h.EffectiveUpstreamCacheCreation1hTokens())
	ttl, cacheSec, tokens = ResolveEffectiveStickyTTL(maxAcc, injected1h, nil, now)
	require.Equal(t, StickyExtended1hSessionTTL, ttl)
	require.Equal(t, 3600, cacheSec)
	require.Equal(t, 10000, tokens)

	// Converse: billing override="1h" on a real 5m upstream cache must NOT falsely extend sticky TTL to 65m.
	real5mBilled1h := &ClaudeUsage{
		CacheCreationInputTokens: 6000,
		CacheCreation5mTokens:    6000,
		CacheCreation1hTokens:    0,
	}
	require.True(t, applyCacheTTLOverride(real5mBilled1h, cacheTTLTarget1h))
	require.Equal(t, 6000, real5mBilled1h.CacheCreation1hTokens)
	require.Equal(t, 0, real5mBilled1h.EffectiveUpstreamCacheCreation1hTokens())
	ttl, cacheSec, _ = ResolveEffectiveStickyTTL(maxAcc, real5mBilled1h, nil, now)
	require.Equal(t, 12*time.Minute, ttl)
	require.Equal(t, 300, cacheSec)

	// Nil usage on same account preserves previous LastCacheTokens (does not falsely mark low_cache_value).
	prevWarm := &StickySessionMeta{AccountID: 2, StandIn: true, CacheTTLSeconds: 300, LastCacheTokens: 9000, LastActiveUnix: now.Add(-1 * time.Minute).Unix()}
	_, _, tokens = ResolveEffectiveStickyTTL(maxAcc, nil, prevWarm, now)
	require.Equal(t, 9000, tokens)
}

func TestDualPoolStandInBackSwitchAndCacheProtection(t *testing.T) {
	const (
		model   = "claude-sonnet-4-6"
		session = "sess-standin-lifecycle"
	)

	newFixture := func(routes map[string][]int64) (*loadAwareRestrictionFixture, *stickyMetaTestCache, *Account, *Account) {
		f := newLoadAwareRestrictionFixture(t, false, nil, routes)
		metaCache := newStickyMetaTestCache(&mockGatewayCacheForPlatform{sessionBindings: map[string]int64{}})
		f.svc.cache = metaCache
		accounts := f.svc.accountRepo.(*mockAccountRepoForPlatform).accounts
		accounts[0].Priority = 10
		accounts[0].Credentials = nil
		accounts[0].AccountGroups = []AccountGroup{{GroupID: f.groupID}}
		accounts[0].Extra = map[string]any{
			"anytoken_dual_pool_enabled": true,
			"anytoken_pool_tier":         "PRO",
			"sticky_session_ttl_minutes": 30,
		}
		accounts[1].Priority = 80
		accounts[1].Credentials = nil
		accounts[1].AccountGroups = []AccountGroup{{GroupID: f.groupID}}
		accounts[1].Extra = map[string]any{
			"anytoken_dual_pool_enabled": true,
			"anytoken_pool_tier":         "MAX",
			"sticky_session_ttl_minutes": 12,
		}
		return f, metaCache, &accounts[0], &accounts[1]
	}

	t.Run("overflow marks standin, protects hot cache & tool_use, and back-switches on cold cache when Pro has headroom", func(t *testing.T) {
		f, metaCache, pro, maxAcc := newFixture(nil)
		realUserCtx := WithStickyRequestContext(f.ctx, StickyRequestContext{AllowStandInBackSwitch: true})
		toolUseCtx := WithStickyRequestContext(f.ctx, StickyRequestContext{AllowStandInBackSwitch: false})

		// 1. Pro saturated (100% load) -> overflow to Max (ID=2), eager standin=true written.
		f.concurrencyCache.loadMap = map[int64]*AccountLoadInfo{
			1: {AccountID: 1, LoadRate: 100},
			2: {AccountID: 2, LoadRate: 10},
		}
		sel, err := f.svc.SelectAccountWithLoadAwareness(realUserCtx, &f.groupID, session, model, nil, "", 0)
		require.NoError(t, err)
		require.Equal(t, maxAcc.ID, sel.Account.ID)
		require.True(t, sel.ProCapacityFallback)
		require.False(t, sel.StandInBackSwitched)
		eagerMeta := f.svc.GetStickySessionMeta(f.ctx, &f.groupID, session)
		require.NotNil(t, eagerMeta)
		require.True(t, eagerMeta.StandIn)
		require.Equal(t, int64(0), eagerMeta.LastActiveUnix, "in-flight eager bind must not trigger premature back-switch")

		// Complete turn 1 with warm 5m cache (8000 tokens).
		require.NoError(t, f.svc.BindStickySessionAfterForward(
			f.ctx, &f.groupID, session, maxAcc, nil,
			&ClaudeUsage{CacheCreationInputTokens: 8000, CacheCreation5mTokens: 8000},
			true, true,
		))

		// 2. Pro recovers (10% load), but Max 5m cache is hot (only 2m old, 8000 tokens) -> stay on Max.
		f.concurrencyCache.loadMap[1].LoadRate = 10
		metaCache.metas[session].LastActiveUnix = time.Now().Add(-2 * time.Minute).Unix()
		sel, err = f.svc.SelectAccountWithLoadAwareness(realUserCtx, &f.groupID, session, model, nil, "", 0)
		require.NoError(t, err)
		require.Equal(t, maxAcc.ID, sel.Account.ID)
		require.True(t, sel.StickyHonored)
		require.False(t, sel.StandInBackSwitched)

		// Post-forward on sticky hit must preserve StandIn=true on Max.
		require.NoError(t, f.svc.BindStickySessionAfterForward(
			f.ctx, &f.groupID, session, maxAcc, nil,
			&ClaudeUsage{CacheReadInputTokens: 8000},
			false, true,
		))
		require.True(t, metaCache.metas[session].StandIn, "sticky hit on Max stand-in must preserve standin flag")

		// 3. Cache becomes cold (6m idle), BUT request is a tool_result turn -> never back-switch mid-tool-use.
		metaCache.metas[session].LastActiveUnix = time.Now().Add(-6 * time.Minute).Unix()
		sel, err = f.svc.SelectAccountWithLoadAwareness(toolUseCtx, &f.groupID, session, model, nil, "", 0)
		require.NoError(t, err)
		require.Equal(t, maxAcc.ID, sel.Account.ID)
		require.False(t, sel.StandInBackSwitched)

		// 4. Cache is cold (6m idle) + real user turn, BUT Pro load is at 85% (no headroom) -> stay on Max (anti-ping-pong).
		f.concurrencyCache.loadMap[1].LoadRate = StandInBackSwitchMaxLoad
		sel, err = f.svc.SelectAccountWithLoadAwareness(realUserCtx, &f.groupID, session, model, nil, "", 0)
		require.NoError(t, err)
		require.Equal(t, maxAcc.ID, sel.Account.ID)
		require.False(t, sel.StandInBackSwitched)

		// 5. Pro drops to 20% (< 85%) + cold cache + real user turn -> back-switch cleanly to Pro!
		f.concurrencyCache.loadMap[1].LoadRate = 20
		f.svc.concurrencyService = NewConcurrencyService(f.concurrencyCache)
		sel, err = f.svc.SelectAccountWithLoadAwareness(realUserCtx, &f.groupID, session, model, nil, "", 0)
		require.NoError(t, err)
		require.Equal(t, pro.ID, sel.Account.ID)
		require.True(t, sel.StandInBackSwitched)
		require.Equal(t, maxAcc.ID, sel.StickyBoundAccountID)
		require.False(t, sel.StickyHonored)
		// P1 regression: back-switch selection must NOT eagerly clobber Redis before forward succeeds,
		// so a retryable failure on Pro1 keeps Max2's standin binding intact for failover retry.
		require.Equal(t, maxAcc.ID, metaCache.sessionBindings[session])
		require.True(t, metaCache.metas[session].StandIn)

		// Post-forward writeback with replaceable=[maxAcc.ID] commits Pro binding and clears standin.
		require.NoError(t, f.svc.BindStickySessionAfterForward(
			f.ctx, &f.groupID, session, pro, []int64{maxAcc.ID},
			&ClaudeUsage{CacheCreationInputTokens: 3000},
			false, true,
		))
		require.Equal(t, pro.ID, metaCache.sessionBindings[session])
		require.False(t, metaCache.metas[session].StandIn)
		require.Equal(t, 30*time.Minute, metaCache.lastTTL)
	})

	t.Run("low-cache stand-in back-switches quickly while low-cache Pro stays sticky", func(t *testing.T) {
		f, metaCache, pro, maxAcc := newFixture(nil)
		realUserCtx := WithStickyRequestContext(f.ctx, StickyRequestContext{AllowStandInBackSwitch: true})
		f.concurrencyCache.loadMap = map[int64]*AccountLoadInfo{
			1: {AccountID: 1, LoadRate: 10},
			2: {AccountID: 2, LoadRate: 10},
		}

		// Stand-in Max with only 200 cache tokens (30s idle) -> back-switches immediately to Pro.
		metaCache.sessionBindings[session] = maxAcc.ID
		metaCache.metas[session] = &StickySessionMeta{
			AccountID:       maxAcc.ID,
			StandIn:         true,
			CacheTTLSeconds: 300,
			LastCacheTokens: 200,
			LastActiveUnix:  time.Now().Add(-30 * time.Second).Unix(),
		}
		sel, err := f.svc.SelectAccountWithLoadAwareness(realUserCtx, &f.groupID, session, model, nil, "", 0)
		require.NoError(t, err)
		require.Equal(t, pro.ID, sel.Account.ID)
		require.True(t, sel.StandInBackSwitched)

		// Low-cache Pro binding (200 cache tokens, 30s idle) -> stays sticky on Pro (zero IP drift).
		metaCache.sessionBindings[session] = pro.ID
		metaCache.metas[session] = &StickySessionMeta{
			AccountID:       pro.ID,
			StandIn:         false,
			CacheTTLSeconds: 300,
			LastCacheTokens: 200,
			LastActiveUnix:  time.Now().Add(-30 * time.Second).Unix(),
		}
		sel, err = f.svc.SelectAccountWithLoadAwareness(realUserCtx, &f.groupID, session, model, nil, "", 0)
		require.NoError(t, err)
		require.Equal(t, pro.ID, sel.Account.ID)
		require.True(t, sel.StickyHonored)
		require.False(t, sel.StandInBackSwitched)
	})

	t.Run("1h cache on Max stand-in preserves 65m TTL on refresh and waits 60m before back-switch", func(t *testing.T) {
		f, metaCache, pro, maxAcc := newFixture(nil)
		realUserCtx := WithStickyRequestContext(f.ctx, StickyRequestContext{AllowStandInBackSwitch: true})
		f.concurrencyCache.loadMap = map[int64]*AccountLoadInfo{
			1: {AccountID: 1, LoadRate: 5},
			2: {AccountID: 2, LoadRate: 10},
		}

		metaCache.sessionBindings[session] = maxAcc.ID
		metaCache.metas[session] = &StickySessionMeta{
			AccountID:       maxAcc.ID,
			StandIn:         true,
			CacheTTLSeconds: 3600,
			LastCacheTokens: 20000,
			LastActiveUnix:  time.Now().Add(-15 * time.Minute).Unix(),
		}

		// 15m idle is still within 1h cache lifetime -> stay on Max AND refresh TTL must stay 65m (not shrink to 12m).
		sel, err := f.svc.SelectAccountWithLoadAwareness(realUserCtx, &f.groupID, session, model, nil, "", 0)
		require.NoError(t, err)
		require.Equal(t, maxAcc.ID, sel.Account.ID)
		require.True(t, sel.StickyHonored)
		require.Equal(t, StickyExtended1hSessionTTL, metaCache.refreshTTL)
		require.Equal(t, StickyExtended1hSessionTTL, metaCache.metaRefreshTTL)

		// P1 regression: BindAdmittedAccountSession (wait-queue/profit-gate path) preserves 65m TTL while 1h cache is active.
		metaCache.lastTTL = 0
		metaCache.metaRefreshTTL = 0
		require.NoError(t, f.svc.BindAdmittedAccountSession(f.ctx, &f.groupID, session, maxAcc))
		require.Equal(t, StickyExtended1hSessionTTL, metaCache.lastTTL)
		require.Equal(t, StickyExtended1hSessionTTL, metaCache.metaRefreshTTL)

		// P1 regression: thread.continue propagates 65m TTL from msg_1 -> msg_2 and keeps StandIn=false.
		require.NoError(t, f.svc.BindThreadStickySessionAfterForward(
			f.ctx, &f.groupID, session, "thread:msg_2", maxAcc,
			&ClaudeUsage{CacheReadInputTokens: 20000},
		))
		require.Equal(t, StickyExtended1hSessionTTL, metaCache.lastTTL)
		require.NotNil(t, metaCache.metas["thread:msg_2"])
		require.False(t, metaCache.metas["thread:msg_2"].StandIn)
		require.Equal(t, 3600, metaCache.metas["thread:msg_2"].CacheTTLSeconds)

		// After 61m idle -> 1h cache is cold -> back-switches cleanly to Pro (and expired 1h meta no longer extends refresh TTL).
		metaCache.metas[session].LastActiveUnix = time.Now().Add(-61 * time.Minute).Unix()
		ttlExpired, _ := f.svc.resolveStickyRefreshTTL(f.ctx, &f.groupID, session, maxAcc)
		require.Equal(t, 12*time.Minute, ttlExpired, "expired 1h cache must not keep rolling 65m refresh TTL")
		sel, err = f.svc.SelectAccountWithLoadAwareness(realUserCtx, &f.groupID, session, model, nil, "", 0)
		require.NoError(t, err)
		require.Equal(t, pro.ID, sel.Account.ID)
		require.True(t, sel.StandInBackSwitched)
	})

	t.Run("direct non-overflow Max session never back-switches and routed Layer 1 stand-in back-switches", func(t *testing.T) {
		// Direct Max (StandIn=false) stays on Max even when idle > 5m.
		f, metaCache, _, maxAcc := newFixture(nil)
		realUserCtx := WithStickyRequestContext(f.ctx, StickyRequestContext{AllowStandInBackSwitch: true})
		f.concurrencyCache.loadMap = map[int64]*AccountLoadInfo{
			1: {AccountID: 1, LoadRate: 0},
			2: {AccountID: 2, LoadRate: 0},
		}
		metaCache.sessionBindings[session] = maxAcc.ID
		metaCache.metas[session] = &StickySessionMeta{
			AccountID:       maxAcc.ID,
			StandIn:         false,
			CacheTTLSeconds: 300,
			LastCacheTokens: 100,
			LastActiveUnix:  time.Now().Add(-10 * time.Minute).Unix(),
		}
		sel, err := f.svc.SelectAccountWithLoadAwareness(realUserCtx, &f.groupID, session, model, nil, "", 0)
		require.NoError(t, err)
		require.Equal(t, maxAcc.ID, sel.Account.ID)
		require.False(t, sel.StandInBackSwitched)

		// Routed Layer 1 with [1, 2] also performs stand-in back-switch when Pro recovers.
		fRouted, metaRouted, proRouted, maxRouted := newFixture(map[string][]int64{model: {1, 2}})
		fRouted.concurrencyCache.loadMap = map[int64]*AccountLoadInfo{
			1: {AccountID: 1, LoadRate: 10},
			2: {AccountID: 2, LoadRate: 10},
		}
		metaRouted.sessionBindings[session] = maxRouted.ID
		metaRouted.metas[session] = &StickySessionMeta{
			AccountID:       maxRouted.ID,
			StandIn:         true,
			CacheTTLSeconds: 300,
			LastCacheTokens: 5000,
			LastActiveUnix:  time.Now().Add(-6 * time.Minute).Unix(),
		}
		sel, err = fRouted.svc.SelectAccountWithLoadAwareness(
			WithStickyRequestContext(fRouted.ctx, StickyRequestContext{AllowStandInBackSwitch: true}),
			&fRouted.groupID, session, model, nil, "", 0,
		)
		require.NoError(t, err)
		require.Equal(t, proRouted.ID, sel.Account.ID)
		require.True(t, sel.StandInBackSwitched)
	})
}
