package service

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestRelaySessionClaimsSharedAcrossGateways(t *testing.T) {
	srv := miniredis.RunT(t)
	ctx := context.Background()
	first := redis.NewClient(&redis.Options{Addr: srv.Addr()})
	second := redis.NewClient(&redis.Options{Addr: srv.Addr()})
	defer first.Close()
	defer second.Close()
	report := func(id int64, ts int64, left int) bool {
		ok, err := PublishRelaySessions(ctx, first, RelaySessionSample{id, ts, &left})
		require.NoError(t, err)
		return ok
	}
	claim := func(id int64, session string) bool {
		ok, err := CheckRelaySession(ctx, second, id, session, true)
		require.NoError(t, err)
		return ok
	}
	now := time.Now().UnixMilli()
	require.True(t, claim(42, "ordinary-api-key"))
	require.True(t, report(1, now, 1))
	// A count_tokens preview cannot consume the final inference slot.
	peek, err := CheckRelaySession(ctx, first, 1, "preview", false)
	require.NoError(t, err)
	require.True(t, peek)
	var wg sync.WaitGroup
	var wins, errs atomic.Int32
	for i := range 32 {
		wg.Go(func() {
			client := []*redis.Client{first, second}[i%2]
			ok, err := CheckRelaySession(ctx, client, 1, fmt.Sprint(i), true)
			if err != nil {
				errs.Add(1)
			}
			if ok {
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	require.Zero(t, errs.Load())
	require.EqualValues(t, 1, wins.Load())
	require.False(t, report(1, now-1, 5))
	require.True(t, report(1, now+1, 1))
	require.False(t, claim(1, "new"), "near-simultaneous sample must not resell a slot")
	require.True(t, report(2, now, 1))
	require.True(t, claim(2, "same"))
	require.True(t, claim(2, "same"))
	require.False(t, claim(2, "second"))
	require.True(t, report(2, now+1, 0))
	require.False(t, claim(2, "new"))
	require.True(t, report(3, now-21000, 10))
	require.False(t, claim(3, "stale"))
	require.True(t, report(3, now, -1))
	require.True(t, claim(3, "unlimited"))
	require.True(t, report(4, now, 1))
	require.True(t, claim(4, ""))
	require.False(t, claim(4, ""))
}

func TestEnterprisePolicyPersistence(t *testing.T) {
	repo := &gatewayTTLSettingRepo{}
	first, second := NewSettingService(repo, nil), NewSettingService(repo, nil)
	ctx := context.Background()
	p, err := first.EnterprisePolicy(ctx, false)
	require.NoError(t, err)
	require.False(t, p.BlockFields || p.LimitBody)
	require.Equal(t, 5, p.MaxMiB)
	require.Len(t, p.Fields, 3)
	p.BlockFields = true
	p.LimitBody = true
	p.Fields = []string{"uid"}
	require.NoError(t, first.SaveEnterprisePolicy(ctx, p))
	got, err := second.EnterprisePolicy(ctx, false)
	require.NoError(t, err)
	require.Equal(t, p, got)
	for _, fields := range [][]string{nil, {"uid", "uid"}, {"messages"}, {"UID"}} {
		bad := p
		bad.Fields = fields
		require.Error(t, first.SaveEnterprisePolicy(ctx, bad))
	}
	for _, v := range []int{-1, 0, 33} {
		bad := p
		bad.MaxMiB = v
		require.Error(t, first.SaveEnterprisePolicy(ctx, bad))
	}
	repo.data[enterprisePolicyKey] = "{"
	_, err = first.EnterprisePolicy(ctx, true)
	require.Error(t, err)
	first.enterprisePolicy.until = time.Time{}
	cached, err := first.EnterprisePolicy(ctx, false)
	require.NoError(t, err)
	require.Equal(t, p, cached)
}
