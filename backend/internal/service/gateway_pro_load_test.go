//go:build unit

package service

import (
	"context"
	"errors"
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
}

func (c *proSamplerSessions) GetActiveSessionCountBatch(_ context.Context, ids []int64, idle map[int64]time.Duration) (map[int64]int, error) {
	c.calls.Add(1)
	if len(ids) != 2 || idle[1] != time.Minute || idle[2] != time.Minute {
		return nil, errors.New("unexpected group")
	}
	return map[int64]int{1: 2, 2: 0}, nil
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
	require.Nil(t, svc.proLoad.forOrder(items, "", time.Now()))
	close(r.resume)
	require.Eventually(t, func() bool { return svc.proLoad.forOrder(items, "", time.Now()) != nil }, 2*time.Second, time.Millisecond)
	snap := svc.proLoad.forOrder(items, "", time.Now())
	require.Equal(t, proLoad{active: 2, requests: 42, tokens: 50000, idle: time.Minute}, snap.accounts[1])
	require.EqualValues(t, 2, svc.selectByCapacityOrLRU(items, false).account.ID)
	svc.recordLocalSelection(2)
	require.EqualValues(t, 2, svc.selectByCapacityOrLRU(items, false).account.ID, "recent use must not outweigh two active sessions")
	require.Nil(t, svc.proLoad.forOrder(items, "", time.Now().Add(time.Minute)))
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
		svc.recordLocalSelection(id)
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
