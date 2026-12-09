//go:build unit

package service

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type schedulingOrderGroupRepo struct {
	*mockGroupRepoForGateway
}

func (r schedulingOrderGroupRepo) GetByIDLite(_ context.Context, id int64) (*Group, error) {
	return r.groups[id], nil
}

type schedulingSlotBarrier struct {
	mockConcurrencyCache
	attempted chan int64
	release   chan struct{}
	loadErr   error
	rejectID  int64
}

func (b *schedulingSlotBarrier) GetAccountsLoadBatch(context.Context, []AccountWithConcurrency) (map[int64]*AccountLoadInfo, error) {
	return nil, b.loadErr
}

func (b *schedulingSlotBarrier) AcquireAccountSlot(ctx context.Context, id int64, _ int, _ string) (bool, error) {
	if b.rejectID > 0 && b.rejectID == id {
		return false, nil
	}
	b.attempted <- id
	select {
	case <-b.release:
		return true, nil
	case <-ctx.Done():
		return false, ctx.Err()
	}
}

// Freeze every request after it picks its first account. All eight claims must
// be distinct before even one Redis slot acquisition or DB freshness update.
func TestSchedulingOrder_ConcurrentFirstSlot(t *testing.T) {
	for _, path := range []string{"routed", "load-aware", "load-error", "load-disabled", "lower-priority-retry"} {
		t.Run(path, func(t *testing.T) {
			const count = 8
			const model = "claude-sonnet-5"
			group := &Group{ID: 7, Platform: PlatformAnthropic, Status: StatusActive, Hydrated: true}
			accounts := make([]Account, count)
			var ids []int64
			for i := range accounts {
				id := int64(i + 1)
				used := time.Unix(id, 0)
				accounts[i] = Account{ID: id, Platform: PlatformAnthropic, Type: AccountTypeOAuth,
					Concurrency: 12, Status: StatusActive, Schedulable: true, LastUsedAt: &used}
				ids = append(ids, id)
			}
			if path == "lower-priority-retry" {
				accounts = append(accounts, Account{ID: 9, Priority: -1, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Concurrency: 12, Status: StatusActive, Schedulable: true})
			}
			if path == "routed" {
				group.ModelRoutingEnabled = true
				group.ModelRouting = map[string][]int64{model: ids}
			}
			s, _ := newCapacitySchedulingService(accounts, group, nil, nil, nil)
			s.cache = nil
			s.groupRepo = schedulingOrderGroupRepo{s.groupRepo.(*mockGroupRepoForGateway)}
			barrier := &schedulingSlotBarrier{attempted: make(chan int64, count), release: make(chan struct{})}
			if path == "lower-priority-retry" {
				barrier.rejectID = 9
			}
			if path == "load-error" {
				barrier.loadErr = errors.New("load snapshot unavailable")
			}
			if path == "load-disabled" {
				s.cfg.Gateway.Scheduling.LoadBatchEnabled = false
			}
			s.concurrencyService = NewConcurrencyService(barrier)
			ctx, cancel := context.WithTimeout(s.withGroupContext(context.Background(), group), 8*time.Second)
			defer cancel()
			done := make(chan error, count)
			for i := 0; i < count; i++ {
				go func() {
					res, err := s.SelectAccountWithLoadAwareness(ctx, &group.ID, "", model, nil, "", 0)
					if res != nil && res.ReleaseFunc != nil {
						res.ReleaseFunc()
					}
					done <- err
				}()
			}
			seen := map[int64]bool{}
			for i := 0; i < count; i++ {
				select {
				case id := <-barrier.attempted:
					seen[id] = true
				case err := <-done:
					t.Fatalf("selection finished before opening the slot barrier: %v", err)
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			}
			close(barrier.release)
			for i := 0; i < count; i++ {
				require.NoError(t, <-done)
			}
			require.Len(t, seen, count)
			require.Empty(t, s.selectionFreshness.pending)
		})
	}
}

func TestSchedulingOrder_AbortingClaimRestoresLRU(t *testing.T) {
	s := &GatewayService{}
	old := time.Now().Add(-time.Hour)
	items := []accountWithLoad{{account: &Account{ID: 1}}, {account: &Account{ID: 2, LastUsedAt: &old}}}
	a := s.newSchedulingOrder(items, "", schedulingOrderOptions{})
	b := s.newSchedulingOrder(items, "", schedulingOrderOptions{})
	require.EqualValues(t, 1, a.next().account.ID)
	require.EqualValues(t, 2, b.next().account.ID)
	a.close()
	s.recordLocalSelection(2)
	b.close()
	c := s.newSchedulingOrder(items, "", schedulingOrderOptions{})
	defer c.close()
	require.EqualValues(t, 1, c.next().account.ID)
	_, ok := s.selectionFreshness.lookup(1, time.Now())
	require.False(t, ok)
}

func TestSchedulingOrder_RetryRestoresSoonestResetAfterMixedTier(t *testing.T) {
	early, late := time.Now().Add(time.Hour), time.Now().Add(2*time.Hour)
	rows := []accountWithLoad{
		{account: &Account{ID: 1, Priority: 0}},
		{account: &Account{ID: 2, Priority: 1, Concurrency: 7, Type: AccountTypeAPIKey}, loadInfo: &AccountLoadInfo{LoadRate: 0}},
		{account: &Account{ID: 3, Priority: 1, Concurrency: 1, Type: AccountTypeOAuth, SessionWindowEnd: &late}, loadInfo: &AccountLoadInfo{LoadRate: 10}},
		{account: &Account{ID: 4, Priority: 1, Concurrency: 1, Type: AccountTypeOAuth, SessionWindowEnd: &early}, loadInfo: &AccountLoadInfo{LoadRate: 90}},
	}
	s := &GatewayService{}
	order := s.newSchedulingOrder(rows, "", schedulingOrderOptions{soonestReset: true})
	defer order.close()
	var ids []int64
	for item := order.next(); item != nil; item = order.next() {
		ids = append(ids, item.account.ID)
	}
	require.Equal(t, []int64{1, 2, 4, 3}, ids)
}

func TestSchedulingOrder_MixedSoonestResetTierRefreshesPendingOnRetry(t *testing.T) {
	// Alternating OAuth + APIKey accounts in the same equal-weight, equal-load
	// priority tier (where soonestReset does NOT apply) must still refresh live
	// pending claims across the whole tier when concurrent retries enter it.
	t1 := time.Unix(10, 0)
	t2 := time.Unix(20, 0)
	t3 := time.Unix(30, 0)
	t4 := time.Unix(40, 0)
	rows := []accountWithLoad{
		{account: &Account{ID: 1, Priority: 0}},
		{account: &Account{ID: 2, Priority: 1, Concurrency: 5, Type: AccountTypeOAuth, LastUsedAt: &t1}, loadInfo: &AccountLoadInfo{LoadRate: 0}},
		{account: &Account{ID: 3, Priority: 1, Concurrency: 5, Type: AccountTypeAPIKey, LastUsedAt: &t2}, loadInfo: &AccountLoadInfo{LoadRate: 0}},
		{account: &Account{ID: 4, Priority: 1, Concurrency: 5, Type: AccountTypeOAuth, LastUsedAt: &t3}, loadInfo: &AccountLoadInfo{LoadRate: 0}},
		{account: &Account{ID: 5, Priority: 1, Concurrency: 5, Type: AccountTypeAPIKey, LastUsedAt: &t4}, loadInfo: &AccountLoadInfo{LoadRate: 0}},
	}
	s := &GatewayService{}
	o1 := s.newSchedulingOrder(rows, "", schedulingOrderOptions{soonestReset: true})
	defer o1.close()
	o2 := s.newSchedulingOrder(rows, "", schedulingOrderOptions{soonestReset: true})
	defer o2.close()
	o3 := s.newSchedulingOrder(rows, "", schedulingOrderOptions{soonestReset: true})
	defer o3.close()
	o4 := s.newSchedulingOrder(rows, "", schedulingOrderOptions{soonestReset: true})
	defer o4.close()

	// All 4 fail on priority 0 (account 1) and fall over into priority 1 concurrently.
	for _, o := range []*schedulingOrder{o1, o2, o3, o4} {
		require.EqualValues(t, 1, o.next().account.ID)
	}
	seen := map[int64]bool{}
	for _, o := range []*schedulingOrder{o1, o2, o3, o4} {
		picked := o.next()
		require.NotNil(t, picked)
		seen[picked.account.ID] = true
	}
	require.Equal(t, map[int64]bool{2: true, 3: true, 4: true, 5: true}, seen,
		"mixed equal-weight tier with soonestReset=true must spread concurrent retries across all 4 accounts")
}

func BenchmarkSchedulingOrder(b *testing.B) {
	for _, n := range []int{64, 256, 1024, 4096} {
		items := make([]accountWithLoad, n)
		for i := range items {
			last := time.Unix(int64(i), 0)
			items[i] = accountWithLoad{account: &Account{ID: int64(i + 1), Priority: i % 4, Concurrency: 12 * (1 + i%3), LastUsedAt: &last}, loadInfo: &AccountLoadInfo{LoadRate: i % 5}}
		}
		for _, all := range []bool{false, true} {
			name := "first"
			if all {
				name = "exhaust"
			}
			b.Run(fmt.Sprintf("%s/%d", name, n), func(b *testing.B) {
				s := &GatewayService{}
				b.ReportAllocs()
				for b.Loop() {
					order := s.newSchedulingOrder(items, "", schedulingOrderOptions{soonestReset: true})
					_ = order.next()
					if all {
						for order.next() != nil {
						}
					}
					order.close()
				}
			})
		}
	}
}
