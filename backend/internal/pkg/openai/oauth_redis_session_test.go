//go:build unit

package openai

import (
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestRedisSessionStore_ExchangeWorksAcrossInstancesAndRestarts(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr(), MaxRetries: -1})
	t.Cleanup(func() { _ = rdb.Close() })

	instanceA := NewRedisSessionStore(rdb)
	defer instanceA.Stop()
	instanceA.Set("sid", &OAuthSession{State: "st", CodeVerifier: "cv", ProxyURL: "http://p:1", RedirectURI: "http://localhost:1455/auth/callback", CreatedAt: time.Now()})
	require.Equal(t, SessionTTL, mr.TTL("oauth:session:openai:sid"))

	// 另一个实例（或重启后的新进程）只有 Redis 里的副本。
	instanceB := NewRedisSessionStore(rdb)
	defer instanceB.Stop()
	got, ok := instanceB.Get("sid")
	require.True(t, ok)
	require.Equal(t, "cv", got.CodeVerifier)
	require.Equal(t, "http://p:1", got.ProxyURL)
	require.Equal(t, "http://localhost:1455/auth/callback", got.RedirectURI)

	instanceB.Delete("sid")
	_, ok = instanceA.Get("sid")
	require.False(t, ok, "a session consumed on another instance must not be revived from local memory")
}

func TestRedisSessionStore_FallsBackToMemoryWhenRedisIsDown(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr(), MaxRetries: -1})
	t.Cleanup(func() { _ = rdb.Close() })
	store := NewRedisSessionStore(rdb)
	defer store.Stop()
	mr.Close()

	store.Set("sid", &OAuthSession{State: "st", CreatedAt: time.Now()})
	got, ok := store.Get("sid")

	require.True(t, ok)
	require.Equal(t, "st", got.State)
}
