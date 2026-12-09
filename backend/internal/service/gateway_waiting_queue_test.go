//go:build unit

package service

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestDecrementWaitCount_NilCache 确保 nil cache 不会 panic
func TestDecrementWaitCount_NilCache(t *testing.T) {
	svc := &ConcurrencyService{cache: nil}
	// 不应 panic
	svc.DecrementWaitCount(context.Background(), 1)
}

// TestDecrementWaitCount_CacheError 确保 cache 错误不会传播
func TestDecrementWaitCount_CacheError(t *testing.T) {
	cache := &stubConcurrencyCacheForTest{}
	svc := NewConcurrencyService(cache)
	// DecrementWaitCount 使用 background context，错误只记录日志不传播
	svc.DecrementWaitCount(context.Background(), 1)
}

// TestDecrementAccountWaitCount_NilCache 确保 nil cache 不会 panic
func TestDecrementAccountWaitCount_NilCache(t *testing.T) {
	svc := &ConcurrencyService{cache: nil}
	svc.DecrementAccountWaitCount(context.Background(), 1)
}

// TestDecrementAccountWaitCount_CacheError 确保 cache 错误不会传播
func TestDecrementAccountWaitCount_CacheError(t *testing.T) {
	cache := &stubConcurrencyCacheForTest{}
	svc := NewConcurrencyService(cache)
	svc.DecrementAccountWaitCount(context.Background(), 1)
}

// TestWaitingQueueFlow_IncrementThenDecrement 测试完整的等待队列增减流程
func TestWaitingQueueFlow_IncrementThenDecrement(t *testing.T) {
	cache := &stubConcurrencyCacheForTest{waitAllowed: true}
	svc := NewConcurrencyService(cache)

	// 进入等待队列
	allowed, err := svc.IncrementWaitCount(context.Background(), 1, 25)
	require.NoError(t, err)
	require.True(t, allowed)

	// 离开等待队列（不应 panic）
	svc.DecrementWaitCount(context.Background(), 1)
}

// TestWaitingQueueFlow_AccountLevel 测试账号级等待队列流程
func TestWaitingQueueFlow_AccountLevel(t *testing.T) {
	cache := &stubConcurrencyCacheForTest{waitAllowed: true}
	svc := NewConcurrencyService(cache)

	// 进入账号等待队列
	allowed, err := svc.IncrementAccountWaitCount(context.Background(), 42, 10)
	require.NoError(t, err)
	require.True(t, allowed)

	// 离开账号等待队列
	svc.DecrementAccountWaitCount(context.Background(), 42)
}

// TestWaitingQueueFull_Returns429Signal 测试等待队列满时返回 false
func TestWaitingQueueFull_Returns429Signal(t *testing.T) {
	// waitAllowed=false 模拟队列已满
	cache := &stubConcurrencyCacheForTest{waitAllowed: false}
	svc := NewConcurrencyService(cache)

	// 用户级等待队列满
	allowed, err := svc.IncrementWaitCount(context.Background(), 1, 25)
	require.NoError(t, err)
	require.False(t, allowed, "等待队列满时应返回 false（调用方根据此返回 429）")

	// 账号级等待队列满
	allowed, err = svc.IncrementAccountWaitCount(context.Background(), 1, 10)
	require.NoError(t, err)
	require.False(t, allowed, "账号等待队列满时应返回 false")
}

// TestWaitingQueue_FailOpen_OnCacheError 测试 Redis 故障时 fail-open
func TestWaitingQueue_FailOpen_OnCacheError(t *testing.T) {
	cache := &stubConcurrencyCacheForTest{waitErr: errors.New("redis connection refused")}
	svc := NewConcurrencyService(cache)

	// 用户级：Redis 错误时允许通过
	allowed, err := svc.IncrementWaitCount(context.Background(), 1, 25)
	require.NoError(t, err, "Redis 错误不应向调用方传播")
	require.True(t, allowed, "Redis 故障时应 fail-open 放行")

	// 账号级：同样 fail-open
	allowed, err = svc.IncrementAccountWaitCount(context.Background(), 1, 10)
	require.NoError(t, err, "Redis 错误不应向调用方传播")
	require.True(t, allowed, "Redis 故障时应 fail-open 放行")
}

// TestCalculateMaxWait_Scenarios 测试最大等待队列大小计算
func TestCalculateMaxWait_Scenarios(t *testing.T) {
	tests := []struct {
		concurrency int
		expected    int
	}{
		{5, 25},    // 5 + 20
		{10, 30},   // 10 + 20
		{1, 21},    // 1 + 20
		{0, 21},    // min(1) + 20
		{-1, 21},   // min(1) + 20
		{-10, 21},  // min(1) + 20
		{100, 120}, // 100 + 20
	}
	for _, tt := range tests {
		result := CalculateMaxWait(tt.concurrency)
		require.Equal(t, tt.expected, result, "CalculateMaxWait(%d)", tt.concurrency)
	}
}

// queueAdmissionTestCache separates the live Redis counter from cached load
// snapshots and records each admission probe, including rejected probes.
type queueAdmissionTestCache struct {
	*mockConcurrencyCache
	mu           sync.Mutex
	used, probes map[int64]int
	err          error
}

func (c *queueAdmissionTestCache) IncrementAccountWaitCount(_ context.Context, id int64, limit int) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.probes[id]++
	if c.err != nil || c.used[id] >= limit {
		return false, c.err
	}
	c.used[id]++
	return true, nil
}

func (c *queueAdmissionTestCache) DecrementAccountWaitCount(_ context.Context, id int64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.used[id]--
	return nil
}

func (c *queueAdmissionTestCache) count(id int64) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.used[id]
}

func TestGatewayWaitAdmissionUsesLiveCapacity(t *testing.T) {
	const model = "claude-sonnet-5"
	for _, routed := range []bool{false, true} {
		name, load := "fallback", 100
		if routed {
			name, load = "routed", 0
		}
		t.Run(name, func(t *testing.T) {
			group := &Group{ID: 71, Platform: PlatformAnthropic, Status: StatusActive, Hydrated: true}
			if routed {
				group.ModelRoutingEnabled = true
				group.ModelRouting = map[string][]int64{model: {1, 2}}
			}
			for _, full := range []bool{false, true} {
				accounts := []Account{
					{ID: 1, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Priority: 1, Concurrency: 1, Status: StatusActive, Schedulable: true},
					{ID: 2, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Priority: 2, Concurrency: 1, Status: StatusActive, Schedulable: true},
				}
				// The first queue looks empty but is full; the second looks full but may have drained.
				loads := map[int64]*AccountLoadInfo{1: {AccountID: 1, LoadRate: load}, 2: {AccountID: 2, LoadRate: load, WaitingCount: 1}}
				svc, _ := newCapacitySchedulingService(accounts, group, loads, map[int64]bool{1: false, 2: false}, nil)
				svc.cfg.Gateway.Scheduling.FallbackMaxWaiting = 1
				svc.cfg.Gateway.Scheduling.StickySessionMaxWaiting = 1
				c := &queueAdmissionTestCache{mockConcurrencyCache: svc.concurrencyService.cache.(*mockConcurrencyCache), used: map[int64]int{1: 1}, probes: map[int64]int{}}
				if full {
					c.used[2] = 1
				}
				svc.concurrencyService = NewConcurrencyService(c)
				res, err := svc.SelectAccountWithLoadAwareness(context.Background(), &group.ID, "", model, nil, "", 0)
				require.Equal(t, map[int64]int{1: 1, 2: 1}, c.probes, "already-full limits must not be probed again when routed selection falls through")
				if full {
					require.ErrorIs(t, err, ErrAccountWaitQueueFull)
					require.Nil(t, res)
				} else {
					require.NoError(t, err)
					require.Equal(t, int64(2), res.Account.ID)
					require.Equal(t, 1, c.count(2))
					res.WaitPlan.Release()
					res.WaitPlan.Release()
					require.Zero(t, c.count(2))
				}
				require.Equal(t, 1, c.count(1))
			}
		})
	}
}

func TestGatewayWaitReservationCleanup(t *testing.T) {
	account := &Account{ID: 1, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Extra: map[string]any{"max_sessions": 1}}
	newService := func() (*GatewayService, *queueAdmissionTestCache) {
		cache := &queueAdmissionTestCache{used: map[int64]int{}, probes: map[int64]int{}}
		return &GatewayService{concurrencyService: NewConcurrencyService(cache)}, cache
	}
	t.Run("cancellation before handler consumes selection", func(t *testing.T) {
		svc, cache := newService()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var queues accountWaitQueues
		res, err := queues.try(ctx, svc, account, "", "", time.Second, 3, nil)
		require.NoError(t, err)
		require.Equal(t, 1, cache.count(1))
		cancel()
		require.Eventually(t, func() bool { return cache.count(1) == 0 }, time.Second, time.Millisecond)
		res.WaitPlan.Release()
		require.Zero(t, cache.count(1))
	})
	t.Run("redis failure does not decrement an unrelated waiter", func(t *testing.T) {
		svc, cache := newService()
		cache.used[1] = 1
		cache.err = errors.New("redis unavailable")
		var queues accountWaitQueues
		res, err := queues.try(context.Background(), svc, account, "", "", time.Second, 3, nil)
		require.NoError(t, err)
		res.WaitPlan.Release()
		require.Equal(t, 1, cache.count(1))
	})
	t.Run("session rejection releases reservation", func(t *testing.T) {
		svc, cache := newService()
		svc.sessionLimitCache = &rejectingSessionLimitCache{rejectIDs: map[int64]bool{1: true}}
		ctx := context.WithValue(context.Background(), selectionSessionKey{}, &selectionSessionState{})
		var queues accountWaitQueues
		res, err := queues.try(ctx, svc, account, "", "new-session", time.Second, 3, nil)
		require.NoError(t, err)
		require.Nil(t, res)
		require.Zero(t, cache.count(1))
		require.ErrorIs(t, queues.exhausted(), ErrNoAvailableAccounts)
	})
	t.Run("hydration rejection releases reservation", func(t *testing.T) {
		svc, cache := newService()
		repo := &failingHydrationAccountRepo{failGetByID: map[int64]error{account.ID: errors.New("hydration failed")}}
		svc.schedulerSnapshot = NewSchedulerSnapshotService(&snapshotHydrationCache{}, nil, repo, nil, nil)
		var queues accountWaitQueues
		res, err := queues.try(context.Background(), svc, account, "", "", time.Second, 3, nil)
		require.Error(t, err)
		require.Nil(t, res)
		require.Zero(t, cache.count(1))
	})
	t.Run("fallback can use a higher limit", func(t *testing.T) {
		svc, cache := newService()
		cache.used[1] = 2
		var queues accountWaitQueues
		for _, limit := range []int{2, 1, 3} {
			res, err := queues.try(context.Background(), svc, account, "", "", time.Second, limit, nil)
			require.NoError(t, err)
			if limit == 3 {
				require.NotNil(t, res)
				res.WaitPlan.Release()
			} else {
				require.Nil(t, res)
			}
		}
		require.Equal(t, 2, cache.probes[1])
		require.Equal(t, 2, cache.count(1))
	})
}
