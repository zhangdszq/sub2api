package repository

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestStickyAtomicInterleaving(t *testing.T) {
	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	cache := NewGatewayCache(client).(*gatewayCache)
	ctx := context.Background()
	const key = "atomic"
	const group = 42
	const proID = int64(9007199254740993)
	primary, side := buildSessionKey(group, key), buildSessionMetaKey(group, key)
	require.NoError(t, cache.SetSessionAccountID(ctx, group, key, 2, time.Minute))
	// Legacy metadata must survive the first turn after an upgrade.
	require.NoError(t, client.Set(ctx, fmt.Sprintf("%s%d:%s", stickySessionMetaPrefix, group, key), `{"account_id":2,"standin":true}`, time.Minute).Err())
	wrote, err := cache.UpdateStickySession(ctx, group, key, func(id int64, m *service.StickySessionMeta) (*service.StickySessionMeta, time.Duration) {
		if id != 2 {
			return nil, 0
		}
		require.NotNil(t, m)
		require.True(t, m.StandIn)
		// Pro commits while the old Max request still holds its snapshot.
		success, err := cache.UpdateStickySession(ctx, group, key, func(int64, *service.StickySessionMeta) (*service.StickySessionMeta, time.Duration) {
			return &service.StickySessionMeta{AccountID: proID, CacheTTLSeconds: 3600}, 65 * time.Minute
		})
		require.NoError(t, err)
		require.True(t, success)
		return m, 12 * time.Minute
	})
	require.NoError(t, err)
	require.False(t, wrote)
	id, err := cache.GetSessionAccountID(ctx, group, key)
	require.NoError(t, err)
	require.Equal(t, proID, id)
	deleted, err := cache.DeleteStickySessionIfBound(ctx, group, key, 2)
	require.NoError(t, err)
	require.False(t, deleted)
	m, err := cache.GetStickySessionMeta(ctx, group, key)
	require.NoError(t, err)
	require.Equal(t, proID, m.AccountID)
	require.Equal(t, 3600, m.CacheTTLSeconds)
	require.Equal(t, 65*time.Minute, server.TTL(primary))
	require.Equal(t, server.TTL(primary), server.TTL(side))
	// A same-account conflict must recompute against the latest cache evidence.
	passes := 0
	wrote, err = cache.UpdateStickySession(ctx, group, key, func(id int64, m *service.StickySessionMeta) (*service.StickySessionMeta, time.Duration) {
		passes++
		if passes == 1 {
			newer := *m
			newer.LastCacheTokens = 8192
			require.NoError(t, cache.SetStickySessionMeta(ctx, group, key, &newer, 65*time.Minute))
		}
		return m, 65 * time.Minute
	})
	require.NoError(t, err)
	require.True(t, wrote)
	require.Equal(t, 2, passes)
	m, err = cache.GetStickySessionMeta(ctx, group, key)
	require.NoError(t, err)
	require.Equal(t, 8192, m.LastCacheTokens)
}

func TestStickyStandInReleaseFence(t *testing.T) {
	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	cache := NewSessionLimitCache(client, 5).(*sessionLimitCache)
	ctx := context.Background()
	const id = 2
	const key = "session"
	reserve := func(owner string) {
		t.Helper()
		allowed, pending, err := cache.ReserveStandInSession(ctx, id, key, 1, time.Minute, owner)
		require.NoError(t, err)
		require.True(t, allowed)
		require.True(t, pending)
	}
	prepare := func(token string) string {
		t.Helper()
		result, err := cache.PrepareStandInRelease(ctx, id, key, token, time.Minute)
		require.NoError(t, err)
		return result
	}
	reserve("a")
	require.Empty(t, prepare("provisional"))
	reserve("b")
	require.NoError(t, cache.FinishSession(ctx, id, key, "a", true))
	require.Empty(t, prepare("busy"))
	require.NoError(t, cache.FinishSession(ctx, id, key, "b", true))
	require.Equal(t, "first", prepare("first"))
	reserve("newer")
	require.NoError(t, cache.FinishSession(ctx, id, key, "newer", true))
	require.NoError(t, cache.ReleaseStandIn(ctx, id, key, "first"))
	active, err := cache.IsSessionActive(ctx, id, key)
	require.NoError(t, err)
	require.True(t, active)
	require.Equal(t, "second", prepare("second"))
	require.NoError(t, cache.ReleaseStandIn(ctx, id, key, "second"))
	active, err = cache.IsSessionActive(ctx, id, key)
	require.NoError(t, err)
	require.False(t, active)
}

func TestStickyClusterKeyAffinity(t *testing.T) {
	// Redis hashes a nonempty first tag or, without one, the entire key.
	slot := func(key string) uint16 {
		if i := strings.IndexByte(key, '{'); i >= 0 {
			if n := strings.IndexByte(key[i+1:], '}'); n > 0 {
				key = key[i+1 : i+1+n]
			}
		}
		var crc uint16
		for _, b := range []byte(key) {
			crc ^= uint16(b) << 8
			for range 8 {
				if crc&0x8000 != 0 {
					crc = crc<<1 ^ 0x1021
				} else {
					crc <<= 1
				}
			}
		}
		return crc % 16384
	}
	for _, session := range []string{"plain", "a{tag}b", "a}b", "a{}b", "a{b", "a{}{b}"} {
		primary := buildSessionKey(12, session)
		side := buildSessionMetaKey(12, session)
		require.NotEqual(t, primary, side)
		require.Equal(t, slot(primary), slot(side), session)
	}
}

func TestStickyReadErrorCannotClearStandIn(t *testing.T) {
	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	cache := NewGatewayCache(client).(*gatewayCache)
	ctx := context.Background()
	write := func(id int64, previous *service.StickySessionMeta) (*service.StickySessionMeta, time.Duration) {
		return &service.StickySessionMeta{AccountID: 2, StandIn: true, CacheTTLSeconds: 3600}, 65 * time.Minute
	}
	_, err := cache.UpdateStickySession(ctx, 42, "read", write)
	require.NoError(t, err)
	server.SetError("ERR unavailable")
	_, err = cache.UpdateStickySession(ctx, 42, "read", func(int64, *service.StickySessionMeta) (*service.StickySessionMeta, time.Duration) {
		t.Fatal("a failed read must not be interpreted as an empty session")
		return nil, 0
	})
	require.Error(t, err)
	server.SetError("")
	meta, err := cache.GetStickySessionMeta(ctx, 42, "read")
	require.NoError(t, err)
	require.NotNil(t, meta)
	require.True(t, meta.StandIn)
	require.Equal(t, 3600, meta.CacheTTLSeconds)
}
