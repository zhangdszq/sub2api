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

func TestGatewayCacheCompareAndBindSessionAccountID(t *testing.T) {
	const (
		groupID    = int64(7)
		session    = "cas-session"
		account    = int64(9401)
		other      = int64(9499)
		neither    = int64(8123)
		bindTTL    = 10 * time.Minute
		initialTTL = 2 * time.Minute
	)
	for _, tt := range []struct {
		name        string
		current     int64 // 0 = 键不存在
		replaceable []int64
		write       bool
		// refresh keeps the value and only renews the TTL.
		refresh   bool
		wantValue int64
	}{
		{name: "missing key is written", write: true, wantValue: account},
		{name: "account itself only refreshes", current: account, refresh: true, wantValue: account},
		{name: "replaceable account is replaced", current: other, replaceable: []int64{neither, other}, write: true, wantValue: account},
		{name: "third account is left alone", current: other, replaceable: []int64{neither}, wantValue: other},
		{name: "third account without replaceables is left alone", current: other, wantValue: other},
	} {
		t.Run(tt.name, func(t *testing.T) {
			mr := miniredis.RunT(t)
			client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
			t.Cleanup(func() { _ = client.Close() })
			cache := NewGatewayCache(client)
			comparable, ok := cache.(service.GatewayStickySessionCompareCache)
			require.True(t, ok, "the Redis cache must expose the compare capability")
			ctx := context.Background()
			if tt.current != 0 {
				require.NoError(t, cache.SetSessionAccountID(ctx, groupID, session, tt.current, initialTTL))
			}

			bound, err := comparable.CompareAndBindSessionAccountID(ctx, groupID, session, account, tt.replaceable, bindTTL)
			require.NoError(t, err)
			require.Equal(t, tt.write || tt.refresh, bound, "the write must be decided on the current value alone")

			got, err := cache.GetSessionAccountID(ctx, groupID, session)
			require.NoError(t, err)
			require.Equal(t, tt.wantValue, got)
			ttl := mr.TTL(buildSessionKey(groupID, session))
			if tt.write || tt.refresh {
				require.Greater(t, ttl, bindTTL-time.Minute, "a write must carry the new TTL")
				require.LessOrEqual(t, ttl, bindTTL)
				return
			}
			require.Greater(t, ttl, initialTTL-time.Minute, "a left-alone key keeps its TTL")
			require.LessOrEqual(t, ttl, initialTTL)
		})
	}
}

func TestGatewayCacheStickySessionMetaLifecycle(t *testing.T) {
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })

	cache := NewGatewayCache(client)
	metaCache, ok := cache.(service.GatewayStickySessionMetaCache)
	require.True(t, ok, "Redis gatewayCache must expose sticky session metadata capability")

	ctx := context.Background()
	const (
		groupID = int64(11)
		session = "meta-session-1"
	)

	// Missing meta returns nil, nil (fail-open).
	got, err := metaCache.GetStickySessionMeta(ctx, groupID, session)
	require.NoError(t, err)
	require.Nil(t, got)

	// Set sticky account + meta and verify round-trip and TTL.
	want := &service.StickySessionMeta{
		AccountID:       202,
		StandIn:         true,
		CacheTTLSeconds: 3600,
		LastCacheTokens: 15000,
		LastActiveUnix:  1796800000,
	}
	require.NoError(t, cache.SetSessionAccountID(ctx, groupID, session, 202, 65*time.Minute))
	require.NoError(t, metaCache.SetStickySessionMeta(ctx, groupID, session, want, 65*time.Minute))

	got, err = metaCache.GetStickySessionMeta(ctx, groupID, session)
	require.NoError(t, err)
	require.Equal(t, want, got)
	require.Greater(t, mr.TTL(buildSessionMetaKey(groupID, session)), 60*time.Minute)

	// RefreshStickySessionMetaTTL updates TTL via EXPIRE without mutating value.
	require.NoError(t, metaCache.RefreshStickySessionMetaTTL(ctx, groupID, session, 20*time.Minute))
	require.LessOrEqual(t, mr.TTL(buildSessionMetaKey(groupID, session)), 20*time.Minute)
	got, err = metaCache.GetStickySessionMeta(ctx, groupID, session)
	require.NoError(t, err)
	require.Equal(t, want, got)

	// CompareAndRefreshSessionAccountID atomically refreshes only when accountID matches.
	refreshCache, ok := cache.(service.GatewayStickySessionCompareRefreshCache)
	require.True(t, ok, "Redis gatewayCache must expose compare-and-refresh capability")
	refreshed, err := refreshCache.CompareAndRefreshSessionAccountID(ctx, groupID, session, 999, 10*time.Minute)
	require.NoError(t, err)
	require.False(t, refreshed, "mismatched accountID must not refresh TTL")
	refreshed, err = refreshCache.CompareAndRefreshSessionAccountID(ctx, groupID, session, 202, 15*time.Minute)
	require.NoError(t, err)
	require.True(t, refreshed, "matching accountID must refresh TTL")
	require.LessOrEqual(t, mr.TTL(buildSessionKey(groupID, session)), 15*time.Minute)

	// DeleteSessionAccountID clears both primary sticky key and sidecar meta key via separate single-key DELs.
	require.NoError(t, cache.DeleteSessionAccountID(ctx, groupID, session))
	_, err = cache.GetSessionAccountID(ctx, groupID, session)
	require.ErrorIs(t, err, service.ErrStickySessionNotFound)
	got, err = metaCache.GetStickySessionMeta(ctx, groupID, session)
	require.NoError(t, err)
	require.Nil(t, got)

	// Malformed JSON fails open to nil, nil instead of breaking scheduling.
	require.NoError(t, client.Set(ctx, buildSessionMetaKey(groupID, session), "{corrupt", time.Minute).Err())
	got, err = metaCache.GetStickySessionMeta(ctx, groupID, session)
	require.NoError(t, err)
	require.Nil(t, got)
}
