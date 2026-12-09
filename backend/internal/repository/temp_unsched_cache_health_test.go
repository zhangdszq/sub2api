package repository

import (
	"context"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestOpenAIAPIKeyHealthCacheTripsWithinRollingWindow(t *testing.T) {
	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	store, ok := NewTempUnschedCache(client).(service.OpenAIAPIKeyHealthCache)
	require.True(t, ok)

	ctx := context.Background()
	for attempt := 1; attempt <= 3; attempt++ {
		count, tripped, err := store.RecordOpenAIAPIKeyHealthFailure(ctx, 42, 1, 3)
		require.NoError(t, err)
		require.EqualValues(t, attempt, count)
		require.Equal(t, attempt == 3, tripped)
	}
}

func TestOpenAIAPIKeyHealthCacheDropsFailuresOutsideRollingWindow(t *testing.T) {
	server := miniredis.RunT(t)
	now := time.Unix(1_700_000_000, 0)
	server.SetTime(now)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	store, ok := NewTempUnschedCache(client).(service.OpenAIAPIKeyHealthCache)
	require.True(t, ok)

	ctx := context.Background()
	count, tripped, err := store.RecordOpenAIAPIKeyHealthFailure(ctx, 42, 1, 3)
	require.NoError(t, err)
	require.EqualValues(t, 1, count)
	require.False(t, tripped)

	server.SetTime(now.Add(61 * time.Second))
	count, tripped, err = store.RecordOpenAIAPIKeyHealthFailure(ctx, 42, 1, 3)
	require.NoError(t, err)
	require.EqualValues(t, 1, count)
	require.False(t, tripped)
}

func TestOverloadStreakSharedAcrossWorkers(t *testing.T) {
	server := miniredis.RunT(t)
	worker := func() *tempUnschedCache {
		client := redis.NewClient(&redis.Options{Addr: server.Addr()})
		t.Cleanup(func() { _ = client.Close() })
		return &tempUnschedCache{rdb: client}
	}
	a, b := worker(), worker()
	ctx := context.Background()
	windows := []time.Duration{time.Minute, 2 * time.Minute}
	next := func(w *tempUnschedCache, scope string) int {
		n, err := w.IncrementOverloadStreak(ctx, 42, scope, windows)
		require.NoError(t, err)
		return n
	}
	require.Equal(t, 1, next(a, "opus"))
	require.Equal(t, 2, next(b, "opus"))
	require.Equal(t, 1, next(a, "sonnet"))
	require.Equal(t, 1, next(b, ""))
	require.NoError(t, b.ClearOverloadStreak(ctx, 42, "opus"))
	require.Equal(t, 1, next(a, "opus"))
	require.Equal(t, 1, next(b, ""))
	require.Equal(t, 2, next(a, "sonnet"))
	server.FastForward(3 * time.Minute)
	require.Equal(t, 1, next(b, "sonnet"))
}

func TestForbiddenCounterUndoesOnlyMatchingIncrement(t *testing.T) {
	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	c := &openAI403CounterCache{rdb: client}
	ctx := context.Background()
	_, err := c.IncrementOpenAI403Count(ctx, 1, 5)
	require.NoError(t, err)
	n, err := c.IncrementTracked403(ctx, 1, 5, "first")
	require.NoError(t, err)
	require.EqualValues(t, 2, n)
	require.NoError(t, c.UndoTracked403(ctx, 1, "first"))
	n, err = c.IncrementTracked403(ctx, 1, 5, "second")
	require.NoError(t, err)
	require.EqualValues(t, 2, n)
	_, err = c.IncrementOpenAI403Count(ctx, 1, 5)
	require.NoError(t, err)
	require.NoError(t, c.UndoTracked403(ctx, 1, "second"))
	n, err = c.IncrementOpenAI403Count(ctx, 1, 5)
	require.NoError(t, err)
	require.EqualValues(t, 4, n, "leave newer increments intact")
}

func TestForbiddenCounterRepairsTTLLessKey(t *testing.T) {
	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	c := &openAI403CounterCache{rdb: client}
	ctx := context.Background()

	// Seed a counter key with no TTL (-1); IncrementTracked403 must repair its TTL and keep receipt alive.
	require.NoError(t, server.Set("openai_403_count:account:9", "1"))
	n, err := c.IncrementTracked403(ctx, 9, 5, "rcpt-9")
	require.NoError(t, err)
	require.EqualValues(t, 2, n)
	require.Greater(t, server.TTL("openai_403_count:account:9"), time.Minute)
	require.Greater(t, server.TTL("{openai_403_count:account:9}:receipt"), time.Minute)
	require.NoError(t, c.UndoTracked403(ctx, 9, "rcpt-9"))
	val, err := server.Get("openai_403_count:account:9")
	require.NoError(t, err)
	require.Equal(t, "1", val)
}

func TestOverloadStreakHandlesEmptyAndSubsecondWindows(t *testing.T) {
	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	c := &tempUnschedCache{rdb: client}
	ctx := context.Background()

	n, err := c.IncrementOverloadStreak(ctx, 77, "opus", nil)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	n, err = c.IncrementOverloadStreak(ctx, 77, "opus", []time.Duration{100 * time.Millisecond})
	require.NoError(t, err)
	require.Equal(t, 2, n)
	require.GreaterOrEqual(t, server.TTL(overloadStreakRedisKey(77, "opus")), time.Second)
}
