//go:build unit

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

func newMinuteLimitCache(t *testing.T) (*apiKeyCache, *miniredis.Miniredis) {
	t.Helper()
	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	return NewAPIKeyCache(client).(*apiKeyCache), server
}

func TestAPIKeyMinuteLimitCache_RPMUsesNaturalMinuteWindow(t *testing.T) {
	cache, server := newMinuteLimitCache(t)
	ctx := context.Background()
	start := time.Date(2026, 12, 13, 10, 0, 5, 0, time.UTC)
	server.SetTime(start)

	for want := int64(1); want <= 3; want++ {
		got, err := cache.IncrementAPIKeyRPM(ctx, 9)
		require.NoError(t, err)
		require.Equal(t, want, got)
	}
	key := apiKeyRPMKey(9, start.Unix()/60)
	require.Equal(t, apiKeyMinuteLimitKeyTTL, server.TTL(key))

	// 下一自然分钟重新计数（固定窗口，不是滑动窗口）。
	server.SetTime(start.Add(55 * time.Second))
	got, err := cache.IncrementAPIKeyRPM(ctx, 9)
	require.NoError(t, err)
	require.Equal(t, int64(1), got)
}

func TestAPIKeyMinuteLimitCache_TPMAccumulatesPerMinute(t *testing.T) {
	cache, server := newMinuteLimitCache(t)
	ctx := context.Background()
	start := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	server.SetTime(start)

	used, err := cache.GetAPIKeyTPM(ctx, 9)
	require.NoError(t, err)
	require.Zero(t, used)
	require.NoError(t, cache.AddAPIKeyTPM(ctx, 9, 120))
	require.NoError(t, cache.AddAPIKeyTPM(ctx, 9, 30))
	require.NoError(t, cache.AddAPIKeyTPM(ctx, 9, 0))
	used, err = cache.GetAPIKeyTPM(ctx, 9)
	require.NoError(t, err)
	require.Equal(t, int64(150), used)
	require.Equal(t, apiKeyMinuteLimitKeyTTL, server.TTL(apiKeyTPMKey(9, start.Unix()/60)))

	server.SetTime(start.Add(time.Minute))
	used, err = cache.GetAPIKeyTPM(ctx, 9)
	require.NoError(t, err)
	require.Zero(t, used)
}

func TestAPIKeyMinuteLimitCache_ImplementsServiceCapability(t *testing.T) {
	cache, _ := newMinuteLimitCache(t)
	var _ service.APIKeyMinuteLimitCache = cache
}
