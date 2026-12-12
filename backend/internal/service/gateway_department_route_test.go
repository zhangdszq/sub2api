//go:build unit

package service

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestDepartmentModelRoute(t *testing.T) {
	const model = "claude-fable-5-2"
	for _, path := range []string{"batch", "legacy", "direct"} {
		t.Run(path, func(t *testing.T) {
			for _, tc := range []struct {
				name                              string
				requested                         string
				sticky                            int64
				blocked, exclude, empty, ordinary bool
				want                              int64
			}{
				{name: "healthy ignores unlisted sticky", sticky: 1, want: 2},
				{name: "unavailable new", blocked: true},
				{name: "unavailable sticky max", sticky: 2, blocked: true},
				{name: "unavailable sticky pro", sticky: 1, blocked: true},
				{name: "retry excludes last max", sticky: 1, exclude: true},
				{name: "dated", requested: model + "-20261213", blocked: true},
				{name: "long context", requested: model + "[1m]", blocked: true},
				{name: "equivalent name", requested: "CLAUDE-FABLE-5-2-thinking", blocked: true},
				{name: "compound alias", requested: "models/" + model + "-thinking[1m]", blocked: true},
				{name: "empty exact route", empty: true, sticky: 1},
				{name: "unrestricted model", requested: "claude-opus-5-5", blocked: true, want: 1},
				{name: "native route still a preference", ordinary: true, blocked: true, want: 1},
			} {
				t.Run(tc.name, func(t *testing.T) {
					routes := map[string][]int64{model: {2}, model + "-20*": {2}}
					if tc.empty {
						routes[model] = nil
					}
					f := newLoadAwareRestrictionFixture(t, false, map[string]int64{"s": tc.sticky}, routes)
					group := f.svc.groupFromContext(f.ctx, f.groupID)
					if !tc.ordinary {
						group.Name = "dept-mix-test"
					}
					f.svc.cfg.Gateway.Scheduling.LoadBatchEnabled = path == "batch"
					accounts := f.svc.accountRepo.(*mockAccountRepoForPlatform).accounts
					for i, tier := range []string{"PRO", "MAX"} {
						a := &accounts[i]
						a.Type = AccountTypeOAuth
						a.Credentials = nil
						a.AccountGroups = []AccountGroup{{GroupID: f.groupID, AccountID: a.ID}}
						a.Extra = map[string]any{"anytoken_pool_tier": tier, "anytoken_dual_pool_enabled": true}
					}
					until := time.Now().Add(time.Hour)
					if tc.blocked {
						accounts[1].TempUnschedulableUntil = &until
					}
					var excluded map[int64]struct{}
					if tc.exclude {
						excluded = map[int64]struct{}{2: {}}
					}
					request := tc.requested
					if request == "" {
						request = model
					}
					var acc *Account
					var err error
					if path == "direct" {
						acc, err = f.svc.SelectAccountForModelWithExclusions(f.ctx, &f.groupID, "s", request, excluded)
					} else {
						var result *AccountSelectionResult
						result, err = f.svc.SelectAccountWithLoadAwareness(f.ctx, &f.groupID, "s", request, excluded, "", 0)
						if result != nil {
							acc = result.Account
							if result.ReleaseFunc != nil {
								result.ReleaseFunc()
							}
						}
					}
					if tc.want == 0 {
						require.ErrorIs(t, err, ErrNoAvailableAccounts)
						require.Nil(t, acc)
						// Legacy selection clears an unavailable listed sticky account.
						// A binding outside the route must never be touched.
						wantBinding := tc.sticky
						if path != "batch" && tc.blocked && tc.sticky == 2 {
							wantBinding = 0
						}
						require.Equal(t, wantBinding, f.cache.sessionBindings["s"])
						return
					}
					require.NoError(t, err)
					require.NotNil(t, acc)
					require.Equal(t, tc.want, acc.ID)
				})
			}
		})
	}
}

func TestDepartmentRouteUsesOnlyListedAccounts(t *testing.T) {
	const model = "claude-fable-5-2"
	for _, batch := range []bool{true, false} {
		t.Run(fmt.Sprintf("batch=%v", batch), func(t *testing.T) {
			f := newLoadAwareRestrictionFixture(t, false, nil, map[string][]int64{model: {3, 2}})
			f.svc.groupFromContext(f.ctx, f.groupID).Name = "dept-mix-test"
			f.svc.cfg.Gateway.Scheduling.LoadBatchEnabled = batch
			accounts := f.svc.accountRepo.(*mockAccountRepoForPlatform).accounts
			for i := range accounts {
				accounts[i].Credentials = nil
			}
			// All listed accounts are either excluded or at 100% load. The
			// general queue must stay inside the route even with #1 idle.
			f.concurrencyCache.loadMap = map[int64]*AccountLoadInfo{2: {AccountID: 2, LoadRate: 100}}
			f.concurrencyCache.acquireResults = map[int64]bool{2: false}
			f.svc.cfg.Gateway.Scheduling.StickySessionMaxWaiting = 3
			f.svc.cfg.Gateway.Scheduling.FallbackMaxWaiting = 3
			res, err := f.svc.SelectAccountWithLoadAwareness(f.ctx, &f.groupID, "", model, map[int64]struct{}{3: {}}, "", 0)
			require.NoError(t, err)
			require.NotNil(t, res)
			require.NotNil(t, res.WaitPlan)
			require.Equal(t, int64(2), res.Account.ID)
			res.WaitPlan.Release()
			queue := &queueAdmissionTestCache{mockConcurrencyCache: f.concurrencyCache, used: map[int64]int{2: 3}, probes: map[int64]int{}}
			f.svc.concurrencyService = NewConcurrencyService(queue)
			res, err = f.svc.SelectAccountWithLoadAwareness(f.ctx, &f.groupID, "", model, map[int64]struct{}{3: {}}, "", 0)
			require.ErrorIs(t, err, ErrAccountWaitQueueFull)
			require.Nil(t, res)
			require.Equal(t, map[int64]int{2: 1}, queue.probes)
		})
	}
}
