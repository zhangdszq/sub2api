//go:build unit

package service

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/usagestats"
	"github.com/stretchr/testify/require"
)

func proTestAccount(id int64) Account {
	last := time.Unix(id, 0)
	return Account{ID: id, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Concurrency: 6,
		Priority: 10, Status: StatusActive, Schedulable: true, LastUsedAt: &last,
		Extra: map[string]any{"anytoken_pool_tier": "PRO", "anytoken_dual_pool_enabled": true,
			"max_sessions": 5, "session_idle_timeout_seconds": 60}}
}

func proTestSnapshot() *proLoadSnapshot {
	return &proLoadSnapshot{at: time.Now(), accounts: map[int64]proLoad{
		1: {idle: time.Minute, requests: 42, tokens: 3100000},
		2: {idle: time.Minute, requests: 2, tokens: 6000},
		3: {idle: time.Minute, requests: 2, tokens: 1200},
	}}
}

func TestProLoadSelectionAndSticky(t *testing.T) {
	for _, path := range []string{"default", "sticky", "routed", "no-load", "load-error", "retry", "higher-load", "different-priority", "active-sessions", "disabled", "max", "stale", "missing", "idle-changed", "model-lane"} {
		t.Run(path, func(t *testing.T) {
			const model = "claude-sonnet-5-5"
			a := []Account{proTestAccount(1), proTestAccount(2), proTestAccount(3)}
			g := &Group{ID: 12, Platform: PlatformAnthropic, Status: StatusActive, Hydrated: true}
			loads := map[int64]*AccountLoadInfo{1: {AccountID: 1}, 2: {AccountID: 2}, 3: {AccountID: 3}}
			acquire := map[int64]bool{1: true, 2: true, 3: true}
			snap := proTestSnapshot()
			var loadErr error
			want := int64(3)
			switch path {
			case "sticky":
				want = 1
			case "routed":
				g.ModelRoutingEnabled = true
				g.ModelRouting = map[string][]int64{model: {1, 2}}
				want = 2
			case "load-error":
				loadErr = errors.New("load unavailable")
			case "retry":
				acquire[3] = false
				want = 2
			case "higher-load":
				loads[3].LoadRate = 17
				want = 2
			case "different-priority":
				a[0].Priority = 1
				want = 1
			case "active-sessions":
				v := snap.accounts[3]
				v.active = 4
				snap.accounts[3] = v
				want = 2
			case "disabled":
				for i := range a {
					a[i].Extra["anytoken_dual_pool_enabled"] = false
				}
				want = 1
			case "max":
				for i := range a {
					a[i].Extra["anytoken_pool_tier"] = "MAX"
				}
				want = 1
			case "stale":
				snap.at = time.Now().Add(-time.Minute)
				want = 1
			case "missing":
				delete(snap.accounts, 3)
				want = 1
			case "idle-changed":
				a[2].Extra["session_idle_timeout_seconds"] = 0
				want = 1
			case "model-lane":
				a[0].Extra["model_priority_overrides"] = map[string]any{model: 1}
				want = 1
			}
			svc, cache := newCapacitySchedulingService(a, g, loads, acquire, loadErr)
			svc.proLoad.latest = snap
			if path == "sticky" {
				cache.sessionBindings = map[string]int64{"client": 1}
			}
			if path == "no-load" {
				svc.cfg.Gateway.Scheduling.LoadBatchEnabled = false
			}
			result, err := svc.SelectAccountWithLoadAwareness(context.Background(), &g.ID, "client", model, nil, "", 0)
			require.NoError(t, err)
			require.NotNil(t, result)
			if result.ReleaseFunc != nil {
				defer result.ReleaseFunc()
			}
			require.Equal(t, want, result.Account.ID)
			require.Empty(t, svc.selectionFreshness.pending)
		})
	}
}

type proSamplerRepo struct {
	UsageLogRepository
	calls   atomic.Int32
	started chan time.Time
	resume  chan struct{}
}

func (r *proSamplerRepo) GetAccountWindowStatsBatch(ctx context.Context, ids []int64, start time.Time) (map[int64]*usagestats.AccountStats, error) {
	r.calls.Add(1)
	select {
	case r.started <- start:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	select {
	case <-r.resume:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return map[int64]*usagestats.AccountStats{1: {Requests: 42, Tokens: 50000}, 2: {}}, nil
}

type proSamplerSessions struct {
	SessionLimitCache
	calls atomic.Int32
	empty bool
}

func (c *proSamplerSessions) GetActiveSessionCountBatch(_ context.Context, ids []int64, idle map[int64]time.Duration) (map[int64]int, error) {
	c.calls.Add(1)
	if len(ids) != 2 || idle[1] != time.Minute || idle[2] != time.Minute {
		return nil, errors.New("unexpected group")
	}
	if c.empty {
		return map[int64]int{}, nil
	}
	return map[int64]int{1: 2, 2: 0}, nil
}

func TestProLoadStickyDoesNotCountAsNew(t *testing.T) {
	for _, path := range []string{"default", "legacy", "routed", "count-tokens", "db-timestamp", "both-sticky"} {
		t.Run(path, func(t *testing.T) {
			a := []Account{proTestAccount(1), proTestAccount(2)}
			const model = "claude-sonnet-5-5"
			g := &Group{ID: 12, Platform: PlatformAnthropic, Status: StatusActive, Hydrated: true}
			for i := range a {
				a[i].AccountGroups = []AccountGroup{{GroupID: g.ID, AccountID: a[i].ID}}
			}
			if path == "routed" {
				g.ModelRoutingEnabled = true
				g.ModelRouting = map[string][]int64{model: {1, 2}}
			}
			snap := proTestSnapshot()
			if path == "db-timestamp" {
				now := time.Now()
				a[1].LastUsedAt = &now
			}
			svc, cache := newCapacitySchedulingService(a, g, map[int64]*AccountLoadInfo{1: {AccountID: 1}, 2: {AccountID: 2}}, map[int64]bool{1: true, 2: true}, nil)
			svc.cfg.Gateway.Scheduling.LoadBatchEnabled = path != "legacy"
			svc.proLoad.latest = snap
			cache.sessionBindings = map[string]int64{"hot": 1, "light": 2}
			choose := func(key string) int64 {
				t.Helper()
				_, wasBound := cache.sessionBindings[key]
				if path == "count-tokens" {
					account, err := svc.SelectAccountForModel(context.Background(), &g.ID, key, model)
					require.NoError(t, err)
					if wasBound {
						require.True(t, svc.selectionFreshness.entries[account.ID].proAdmission.IsZero())
					}
					return account.ID
				}
				result, err := svc.SelectAccountWithLoadAwareness(context.Background(), &g.ID, key, model, nil, "", 0)
				require.NoError(t, err)
				require.True(t, result.Acquired)
				require.Equal(t, wasBound, result.StickyHonored)
				if result.ReleaseFunc != nil {
					result.ReleaseFunc()
				}
				return result.Account.ID
			}
			if path == "both-sticky" {
				require.EqualValues(t, 1, choose("hot"))
			}
			if path != "db-timestamp" {
				require.EqualValues(t, 2, choose("light"))
			}
			require.EqualValues(t, 2, choose("new"), "sticky activity must not hide the lighter account")
			require.EqualValues(t, 1, choose("next"), "a new binding must influence the next decision before refresh")
		})
	}
}

func TestProLoadUntrackedAccountsUseUsageOnly(t *testing.T) {
	a := []Account{proTestAccount(1), proTestAccount(2)}
	idle := make(map[int64]time.Duration)
	for i := range a {
		delete(a[i].Extra, "max_sessions")
		idle[a[i].ID] = proSessionWindow(&a[i])
	}
	svc := &GatewayService{}
	r := &proSamplerRepo{started: make(chan time.Time, 1), resume: make(chan struct{})}
	close(r.resume)
	sessions := &proSamplerSessions{}
	svc.proLoad.refresh(r, sessions, idle, time.Now())
	require.Zero(t, sessions.calls.Load())
	require.NotNil(t, svc.proLoad.latest)
	items := []accountWithLoad{{account: &a[0]}, {account: &a[1]}}
	require.EqualValues(t, 2, svc.selectByCapacityOrLRU(items, false).account.ID)
}

func TestProLoadStickyAndWaitDoNotAdvanceAdmission(t *testing.T) {
	svc := &GatewayService{}
	a := proTestAccount(1)
	svc.recordGatewaySelection(context.Background(), &a, selectionAdmission)
	before := svc.selectionFreshness.entries[1]
	require.False(t, before.proAdmission.IsZero())
	svc.recordGatewaySelection(context.WithValue(context.Background(), relayStickyKey{}, a.ID), &a, selectionAdmission)
	svc.recordGatewaySelection(context.WithValue(context.Background(), relayStickyKey{}, a.ID), &a, selectionQueued)
	require.True(t, svc.selectionFreshness.entries[1].proQueued.IsZero())
	svc.recordGatewaySelection(context.Background(), &a, selectionQueued)
	after := svc.selectionFreshness.entries[1]
	require.True(t, after.at.After(before.at))
	require.Equal(t, before.proAdmission, after.proAdmission)
	require.Equal(t, after.at, after.proQueued)
}

func TestProLoadWaitPlanRotation(t *testing.T) {
	for _, path := range []string{"fallback", "routed", "legacy"} {
		for _, uneven := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/uneven-active=%t", path, uneven), func(t *testing.T) {
				const model = "claude-sonnet-5-5"
				a := []Account{proTestAccount(1), proTestAccount(2), proTestAccount(3)}
				g := &Group{ID: 12, Platform: PlatformAnthropic, Status: StatusActive, Hydrated: true}
				limit := 100
				if path == "routed" {
					g.ModelRoutingEnabled = true
					g.ModelRouting = map[string][]int64{model: {1, 2, 3}}
					limit = 3
				}
				loads := make(map[int64]*AccountLoadInfo)
				snap := proTestSnapshot()
				for i := range a {
					id := a[i].ID
					a[i].AccountGroups = []AccountGroup{{GroupID: g.ID, AccountID: id}}
					// Routed queues are reached after a slot race on a stale load
					// snapshot. The ordinary fallback sees a fully occupied pool.
					loads[id] = &AccountLoadInfo{AccountID: id}
					if path != "routed" {
						loads[id].LoadRate = 100
					}
					if uneven {
						v := snap.accounts[id]
						v.active = 2 - i
						snap.accounts[id] = v
					}
				}
				acquire := map[int64]bool{1: false, 2: false, 3: false}
				svc, _ := newCapacitySchedulingService(a, g, loads, acquire, nil)
				cfg := &svc.cfg.Gateway.Scheduling
				cfg.LoadBatchEnabled = path != "legacy"
				cfg.FallbackSelectionMode = "last_used"
				cfg.FallbackMaxWaiting = 100
				cfg.StickySessionMaxWaiting = 3
				svc.proLoad.latest = snap
				var got []int64
				for i := 0; i < 6; i++ {
					if i == 2 {
						// A successful refresh must not reset the queue cursor.
						svc.proLoad.latest = &proLoadSnapshot{at: time.Now(), accounts: snap.accounts}
					}
					result, err := svc.SelectAccountWithLoadAwareness(context.Background(), &g.ID, fmt.Sprintf("wait-%d", i), model, nil, "", 0)
					require.NoError(t, err)
					require.False(t, result.Acquired)
					require.False(t, result.StickyHonored)
					require.NotNil(t, result.WaitPlan)
					defer result.WaitPlan.Release()
					require.Equal(t, limit, result.WaitPlan.MaxWaiting)
					got = append(got, result.WaitPlan.AccountID)
					require.True(t, svc.selectionFreshness.entries[result.Account.ID].proAdmission.IsZero())
					require.Empty(t, svc.selectionFreshness.pending)
				}
				require.ElementsMatch(t, []int64{1, 2, 3}, got[:3], "queue choices %v", got)
				require.Equal(t, got[:3], got[3:])
				if !uneven {
					// Move past the cached full-pool observation without a sleep.
					svc.concurrencyService.SetAccountLoadBatchCacheTTL(0)
					for id, load := range loads {
						acquire[id], load.LoadRate = true, 0
					}
					var recovered []int64
					for i := 0; i < 3; i++ {
						result, err := svc.SelectAccountWithLoadAwareness(context.Background(), &g.ID, fmt.Sprintf("ready-%d", i), model, nil, "", 0)
						require.NoError(t, err)
						require.True(t, result.Acquired)
						result.ReleaseFunc()
						recovered = append(recovered, result.Account.ID)
					}
					require.ElementsMatch(t, []int64{1, 2, 3}, recovered)
				}
			})
		}
	}
}

func TestProLoadQueueRotationScope(t *testing.T) {
	a := []Account{proTestAccount(1), proTestAccount(2), proTestAccount(3), proTestAccount(4)}
	a[2].Priority, a[3].Priority = 80, 80
	svc := &GatewayService{}
	snap := proTestSnapshot()
	snap.accounts[1] = proLoad{idle: time.Minute, active: 3}
	snap.accounts[4] = proLoad{idle: time.Minute}
	svc.proLoad.latest = snap
	items := []accountWithLoad{{account: &a[0]}, {account: &a[1]}, {account: &a[2]}, {account: &a[3]}}
	choose := func(mayQueue bool) int64 {
		order := svc.newSchedulingOrder(items, "", schedulingOrderOptions{mayQueue: mayQueue})
		defer order.close()
		return order.next().account.ID
	}
	svc.recordGatewaySelection(context.Background(), &a[1], selectionAdmission)
	require.EqualValues(t, 2, choose(true), "legacy path without waiters still compares active sessions first")
	svc.recordGatewaySelection(context.Background(), &a[2], selectionQueued)
	require.EqualValues(t, 2, choose(true), "different priority must not activate rotation")
	ready := svc.newSchedulingOrder(items, "", schedulingOrderOptions{mayQueue: true})
	defer ready.close()
	svc.recordGatewaySelection(context.Background(), &a[1], selectionQueued)
	require.EqualValues(t, 1, ready.next().account.ID, "see a queue placement committed after this order was prepared")
	ready.close()
	require.EqualValues(t, 1, choose(true))
	require.EqualValues(t, 2, choose(false), "slot-only choices ignore queue placement timestamps")
	svc.recordGatewaySelection(context.Background(), &a[1], selectionAdmission)
	require.EqualValues(t, 2, choose(true), "after recovery an older queue hint no longer steers selection")
}

func TestProLoadMixedSessionTracking(t *testing.T) {
	for _, path := range []string{"disabled", "different-idle", "zero-idle"} {
		t.Run(path, func(t *testing.T) {
			a := []Account{proTestAccount(1), proTestAccount(2)}
			svc := &GatewayService{}
			snap := proTestSnapshot()
			light := snap.accounts[2]
			light.active = 2
			snap.accounts[2] = light
			hot := snap.accounts[1]
			switch path {
			case "disabled":
				delete(a[0].Extra, "max_sessions")
			case "different-idle":
				a[0].Extra["session_idle_timeout_seconds"] = 10
				hot.idle = 10 * time.Second
			case "zero-idle":
				a[0].Extra["session_idle_timeout_seconds"] = 0
				hot.idle = 0
			}
			snap.accounts[1] = hot
			svc.proLoad.latest = snap
			items := []accountWithLoad{{account: &a[0]}, {account: &a[1]}}
			require.EqualValues(t, 2, svc.selectByCapacityOrLRU(items, false).account.ID)
			require.Equal(t, 2, snap.accounts[2].active, "published snapshot must stay immutable")
		})
	}
}

func TestProLoadEmptyRedisBatchKeepsUnexpiredSnapshot(t *testing.T) {
	prev := proTestSnapshot()
	prev.at = time.Now().Add(-5 * time.Second)
	p := &proLoadSampler{busy: true, latest: prev}
	r := &proSamplerRepo{started: make(chan time.Time, 1), resume: make(chan struct{})}
	close(r.resume)
	p.refresh(r, &proSamplerSessions{empty: true}, map[int64]time.Duration{1: time.Minute, 2: time.Minute}, time.Now())
	require.False(t, p.busy)
	require.Same(t, prev, p.latest)
	a, b := proTestAccount(1), proTestAccount(2)
	items := []accountWithLoad{{account: &a}, {account: &b}}
	require.NotNil(t, p.forOrder(items, "", time.Now(), nil))
	require.Nil(t, p.forOrder(items, "", prev.at.Add(proSampleMaxAge+time.Second), nil))
}

func TestProLoadSamplingCoalescesWithoutBlocking(t *testing.T) {
	r := &proSamplerRepo{started: make(chan time.Time, 1), resume: make(chan struct{})}
	sessions := &proSamplerSessions{}
	svc := &GatewayService{usageLogRepo: r, sessionLimitCache: sessions}
	a := []Account{proTestAccount(1), proTestAccount(2), proTestAccount(3)}
	a[2].Type = AccountTypeAPIKey
	items := []accountWithLoad{{account: &a[0]}, {account: &a[1]}}
	before := time.Now()
	svc.observeProAccounts(a)
	var start time.Time
	select {
	case start = <-r.started:
	case <-time.After(2 * time.Second):
		t.Fatal("no background refresh")
	}
	require.WithinDuration(t, before.Add(-30*time.Minute), start, time.Second)
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); svc.observeProAccounts(a) }()
	}
	wg.Wait()
	require.Nil(t, svc.proLoad.forOrder(items, "", time.Now(), nil))
	close(r.resume)
	require.Eventually(t, func() bool { return svc.proLoad.forOrder(items, "", time.Now(), nil) != nil }, 2*time.Second, time.Millisecond)
	snap := svc.proLoad.forOrder(items, "", time.Now(), nil)
	require.Equal(t, proLoad{active: 2, requests: 42, tokens: 50000, idle: time.Minute}, snap.accounts[1])
	require.EqualValues(t, 2, svc.selectByCapacityOrLRU(items, false).account.ID)
	svc.recordGatewaySelection(context.Background(), &a[1], selectionAdmission)
	require.EqualValues(t, 2, svc.selectByCapacityOrLRU(items, false).account.ID, "recent use must not outweigh two active sessions")
	require.Nil(t, svc.proLoad.forOrder(items, "", time.Now().Add(time.Minute), nil))
	svc.observeProAccounts(a)
	require.EqualValues(t, 1, r.calls.Load())
	require.EqualValues(t, 1, sessions.calls.Load())
}

func TestProLoadPendingAndBurstRotation(t *testing.T) {
	svc := &GatewayService{}
	svc.proLoad.latest = proTestSnapshot()
	a := []Account{proTestAccount(1), proTestAccount(2), proTestAccount(3)}
	items := []accountWithLoad{{account: &a[0]}, {account: &a[1]}, {account: &a[2]}}
	// Three outstanding admissions must claim three separate accounts.
	func() {
		for _, id := range []int64{3, 2, 1} {
			order := svc.newSchedulingOrder(items, "", schedulingOrderOptions{})
			defer order.close()
			require.Equal(t, id, order.next().account.ID)
		}
	}()
	require.Empty(t, svc.selectionFreshness.pending)
	for _, id := range []int64{3, 2, 1, 3, 2, 1} {
		require.Equal(t, id, svc.selectByCapacityOrLRU(items, false).account.ID)
		svc.recordGatewaySelection(context.Background(), &a[id-1], selectionAdmission)
	}
	end := time.Now().Add(time.Minute)
	a[0].SessionWindowEnd = &end
	order := svc.newSchedulingOrder(items, "", schedulingOrderOptions{soonestReset: true})
	defer order.close()
	require.EqualValues(t, 1, order.next().account.ID)
}

func TestProLoadIndependentTiers(t *testing.T) {
	svc := &GatewayService{}
	svc.proLoad.latest = proTestSnapshot()
	a := []Account{proTestAccount(1), proTestAccount(2), proTestAccount(4)}
	items := []accountWithLoad{{account: &a[0]}, {account: &a[1]}, {account: &a[2]}}
	a[2].Priority = 80
	require.EqualValues(t, 2, svc.selectByCapacityOrLRU(items, false).account.ID)
	a[2].Priority = 10
	a[2].Type = AccountTypeAPIKey
	require.EqualValues(t, 1, svc.selectByCapacityOrLRU(items, false).account.ID)
	require.Nil(t, svc.newSchedulingOrder(items[:2], "", schedulingOrderOptions{random: true}).proLoad)
}

type failingProSamplerRepo struct{ panicOnRead bool }

func (r failingProSamplerRepo) GetAccountWindowStatsBatch(context.Context, []int64, time.Time) (map[int64]*usagestats.AccountStats, error) {
	if r.panicOnRead {
		panic("sampler failure")
	}
	return nil, context.DeadlineExceeded
}

func TestProLoadFailedRefreshReleasesSampler(t *testing.T) {
	for _, shouldPanic := range []bool{false, true} {
		prev := proTestSnapshot()
		p := &proLoadSampler{busy: true, latest: prev}
		p.refresh(failingProSamplerRepo{shouldPanic}, nil, map[int64]time.Duration{1: time.Minute}, time.Now())
		require.False(t, p.busy)
		require.Same(t, prev, p.latest)
	}
}
