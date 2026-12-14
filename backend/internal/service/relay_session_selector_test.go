//go:build unit

package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

type relayTestStore struct {
	SessionLimitCache
	full  bool
	calls int
}

func (s *relayTestStore) CheckRelaySession(_ context.Context, id int64, _ string, _ bool) (bool, error) {
	s.calls++
	return !s.full || id != 1, nil
}

func TestRelaySessionSelector(t *testing.T) {
	for _, batch := range []bool{true, false} {
		for _, tc := range []struct {
			session string
			full    bool
			want    int64
		}{
			{"new", true, 2}, {"", true, 2}, {"old", true, 1}, {"new", false, 1},
		} {
			f := newLoadAwareRestrictionFixture(t, false, map[string]int64{"old": 1}, nil)
			f.svc.cfg.Gateway.Scheduling.LoadBatchEnabled = batch
			store := &relayTestStore{full: tc.full}
			f.svc.sessionLimitCache = store
			for _, a := range f.svc.accountRepo.(*mockAccountRepoForPlatform).accountsByID {
				a.Type = AccountTypeAPIKey
				a.Extra = map[string]any{"anytoken_relay_node_code": "region"}
				a.AccountGroups = []AccountGroup{{GroupID: f.groupID, AccountID: a.ID}}
			}
			res, err := f.svc.SelectAccountWithLoadAwareness(f.ctx, &f.groupID, tc.session, "claude-fable-5-1", nil, "", 0)
			require.NoError(t, err)
			require.Equal(t, tc.want, res.Account.ID, "batch=%t session=%s full=%t", batch, tc.session, tc.full)
			if tc.session == "old" {
				require.Zero(t, store.calls)
			}
			if res.ReleaseFunc != nil {
				res.ReleaseFunc()
			}
		}
	}
}
