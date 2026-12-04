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
