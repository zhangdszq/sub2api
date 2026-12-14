package repository

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestSessionLimitReservationOwnership(t *testing.T) {
	server := miniredis.RunT(t)
	ctx := context.Background()
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	cache := NewSessionLimitCache(client, 1)
	reserve := func(session, owner string, expectedAllowed, expectedPending bool) {
		t.Helper()
		allowed, pending, err := cache.ReserveSession(ctx, 42, session, 1, time.Minute, owner)
		require.NoError(t, err)
		require.Equal(t, expectedAllowed, allowed)
		require.Equal(t, expectedPending, pending)
	}
	finish := func(session, owner string, served bool) {
		t.Helper()
		require.NoError(t, cache.FinishSession(ctx, 42, session, owner, served))
	}
	// Two replicas can reserve the same new session. Both must fail before
	// another session gets the last slot. Redis command replay is idempotent.
	reserve("a", "r1", true, true)
	reserve("a", "r2", true, true)
	reserve("a", "r2", true, true)
	finish("a", "r1", false)
	finish("a", "r1", false)
	reserve("b", "r3", false, false)
	finish("a", "r2", false)
	reserve("b", "r3", true, true)

	// A successful sibling or a rolling-upgrade legacy writer establishes
	// the slot permanently, irrespective of the remaining failure order.
	reserve("b", "r4", true, true)
	finish("b", "r3", true)
	finish("b", "r4", false)
	reserve("b", "r5", true, false)
	reserve("a", "r6", false, false)
	require.NoError(t, cache.UnregisterSession(ctx, 42, "b"))
	reserve("a", "r6", true, true)
	allowed, err := cache.RegisterSession(ctx, 42, "a", 1, time.Minute)
	require.NoError(t, err)
	require.True(t, allowed)
	finish("a", "r6", false)
	reserve("b", "r7", false, false)

	// A stale completion must never remove or commit a newer generation.
	now := time.Now().Add(time.Hour)
	server.SetTime(now)
	reserve("b", "old", true, true)
	server.SetTime(now.Add(time.Minute))
	reserve("b", "new", true, true)
	finish("b", "old", true)
	finish("b", "old", false)
	reserve("a", "r8", false, false)
	finish("b", "new", false)
	reserve("a", "r8", true, true)

	// One gateway disappears while new attempts keep the same session warm.
	// Its orphaned admission cannot pin the last slot past its own deadline.
	server.SetTime(now.Add(90 * time.Second))
	reserve("a", "survivor", true, true)
	server.SetTime(now.Add(130 * time.Second))
	finish("a", "survivor", false)
	reserve("b", "next", true, true)

	// A late-succeeding owner (expiry <= now) in the same generation must commit,
	// never fall into the failure branch and evict a live sibling-refreshed session.
	t0 := now.Add(5 * time.Minute)
	server.SetTime(t0)
	reserve("c", "late-ok", true, true)
	server.SetTime(t0.Add(50 * time.Second))
	reserve("c", "sibling", true, true)
	server.SetTime(t0.Add(55 * time.Second))
	finish("c", "sibling", false)
	server.SetTime(t0.Add(65 * time.Second))
	finish("c", "late-ok", true)
	active, err := cache.IsSessionActive(ctx, 42, "c")
	require.NoError(t, err)
	require.True(t, active, "successful completion must commit and preserve active session")
	reserve("d", "blocked", false, false)

	// RefreshSession preserves provisional .5 state (does not prematurely commit)
	// and never resurrects a lazily-retained expired session.
	t1 := now.Add(10 * time.Minute)
	server.SetTime(t1)
	reserve("d", "prov", true, true)
	server.SetTime(t1.Add(20 * time.Second))
	require.NoError(t, cache.RefreshSession(ctx, 42, "d", time.Minute))
	finish("d", "prov", false)
	active, err = cache.IsSessionActive(ctx, 42, "d")
	require.NoError(t, err)
	require.False(t, active, "RefreshSession must not prematurely commit a provisional session")

	server.SetTime(t1.Add(30 * time.Second))
	reserve("e", "ok", true, true)
	finish("e", "ok", true)
	server.SetTime(t1.Add(95 * time.Second)) // past 60s idle timeout, lazily retained in ZSET
	require.NoError(t, cache.RefreshSession(ctx, 42, "e", time.Minute))
	active, err = cache.IsSessionActive(ctx, 42, "e")
	require.NoError(t, err)
	require.False(t, active, "RefreshSession must not resurrect a lazily-retained expired session")
}

func TestTimedSessionOnlyReleasesLastOwner(t *testing.T) {
	server := miniredis.RunT(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	defer client.Close()
	cache := NewSessionLimitCache(client, 5).(*sessionLimitCache)
	now := time.Unix(1800000000, 0)
	server.SetTime(now)
	reserve := func(s, owner string, idle time.Duration, expected bool) func(context.Context, bool) error {
		t.Helper()
		ok, finish, err := cache.ReserveTimedSession(ctx, 42, s, 1, idle, owner)
		require.NoError(t, err)
		require.Equal(t, expected, ok)
		if !expected {
			require.Nil(t, finish)
		}
		return finish
	}
	check := func(idle time.Duration, want int) {
		t.Helper()
		result, err := cache.GetActiveSessionCountBatch(ctx, []int64{42}, map[int64]time.Duration{42: idle})
		require.NoError(t, err)
		require.Contains(t, result, int64(42))
		require.Equal(t, want, result[42])
	}
	first := reserve("same", "a", 0, true)
	second := reserve("same", "b", 0, true)
	require.NoError(t, first(ctx, true))
	check(0, 1)
	token, err := cache.PrepareStandInRelease(ctx, 42, "same", "token", 0)
	require.NoError(t, err)
	require.Empty(t, token)
	reserve("other", "c", 0, false)
	require.NoError(t, second(ctx, false))
	check(0, 0)
	next := reserve("same", "d", 0, true)
	require.NoError(t, second(ctx, true))
	check(0, 1)
	require.NoError(t, next(ctx, true))
	check(0, 0)
	failed := reserve("retry", "fail", time.Minute, true)
	require.NoError(t, failed(ctx, false))
	check(time.Minute, 0)

	// A long stream outlives both the 60s idle period and an initial lease.
	stream := reserve("stream", "live", time.Minute, true)
	keys := sessionReservationKeys(42, "stream")
	renew := func(want int) {
		t.Helper()
		n, err := renewTimedSessionScript.Run(ctx, client, keys, "stream", "live", sessionLeaseSeconds, 60).Int()
		require.NoError(t, err)
		require.Equal(t, want, n)
	}
	server.SetTime(now.Add(75 * time.Second))
	renew(1)
	server.SetTime(now.Add(110 * time.Second))
	sibling := reserve("stream", "second", time.Minute, true)
	require.NoError(t, sibling(ctx, true))
	reserve("other", "blocked", time.Minute, false)
	server.SetTime(now.Add(150 * time.Second))
	require.NoError(t, stream(ctx, false))
	renew(0)
	check(0, 0)
	server.SetTime(now.Add(209 * time.Second))
	check(time.Minute, 1)
	reserve("other", "blocked2", time.Minute, false)
	server.SetTime(now.Add(210 * time.Second))
	check(time.Minute, 0)
	last := reserve("other", "accepted", time.Minute, true)
	require.NoError(t, last(ctx, true))
	check(time.Minute, 1)

	// Switching from a nonzero policy to immediate ignores already idle slots.
	gone := reserve("crash", "old", 0, true)
	server.SetTime(now.Add(301 * time.Second))
	check(0, 0)
	replacement := reserve("crash", "new", 0, true)
	require.NoError(t, gone(ctx, true))
	check(0, 1)
	require.NoError(t, replacement(ctx, true))
	check(0, 0)
}

func TestSessionIdleSecondsInSchedulerMetadata(t *testing.T) {
	for _, v := range []int{0, 30, 60, 123, 86400} {
		extra := filterSchedulerExtra(map[string]any{"session_idle_timeout_seconds": v})
		require.Equal(t, v, extra["session_idle_timeout_seconds"])
	}
}
