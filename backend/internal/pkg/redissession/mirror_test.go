//go:build unit

package redissession

import (
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

type mirrorTestSession struct {
	State string `json:"state"`
}

func newMirrorTestRedis(t *testing.T) (*miniredis.Miniredis, *redis.Client) {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr(), MaxRetries: -1})
	t.Cleanup(func() { _ = rdb.Close() })
	return mr, rdb
}

func TestMirror_SharesSessionsAcrossInstancesWithTTL(t *testing.T) {
	mr, rdb := newMirrorTestRedis(t)
	instanceA := NewMirror[mirrorTestSession](rdb, "oauth:session:test", 30*time.Minute, "test")
	instanceB := NewMirror[mirrorTestSession](rdb, "oauth:session:test", 30*time.Minute, "test")

	instanceA.Save("sid", &mirrorTestSession{State: "st"})

	require.Equal(t, 30*time.Minute, mr.TTL("oauth:session:test:sid"))
	got, found, useLocal := instanceB.Load("sid")
	require.False(t, useLocal)
	require.True(t, found)
	require.Equal(t, "st", got.State)

	instanceB.Delete("sid")
	_, found, useLocal = instanceA.Load("sid")
	require.False(t, useLocal, "a Redis miss is authoritative: the session was consumed elsewhere")
	require.False(t, found)
}

func TestMirror_FallsBackToLocalWhenRedisIsDown(t *testing.T) {
	mr, rdb := newMirrorTestRedis(t)
	mirror := NewMirror[mirrorTestSession](rdb, "oauth:session:test", time.Minute, "test")
	mirror.Save("before-outage", &mirrorTestSession{State: "a"})
	mr.Close()

	_, _, useLocal := mirror.Load("before-outage")
	require.True(t, useLocal, "read failure must let the caller use its local copy")

	mirror.Save("during-outage", &mirrorTestSession{State: "b"})
	_, _, useLocal = mirror.Load("during-outage")
	require.True(t, useLocal)

	mirror.Delete("during-outage")
	require.False(t, mirror.isLocalOnly("during-outage"))
}

func TestMirror_NilMeansLocalOnly(t *testing.T) {
	var mirror *Mirror[mirrorTestSession]
	require.Nil(t, NewMirror[mirrorTestSession](nil, "p", time.Minute, "test"))
	mirror.Save("sid", &mirrorTestSession{})
	mirror.Delete("sid")
	_, _, useLocal := mirror.Load("sid")
	require.True(t, useLocal)
}
