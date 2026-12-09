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
}
