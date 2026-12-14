package service

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSessionIdleTimeoutLegacyAndSeconds(t *testing.T) {
	a := Account{}
	d, timed := a.SessionIdleTimeout()
	require.False(t, timed)
	require.Equal(t, 5*time.Minute, d)
	a.Extra = map[string]any{"session_idle_timeout_minutes": 9}
	for _, v := range []any{nil, -1, 86401, true, "wrong", 1.5} {
		a.Extra["session_idle_timeout_seconds"] = v
		d, timed = a.SessionIdleTimeout()
		require.False(t, timed)
		require.Equal(t, 9*time.Minute, d)
	}
	for _, v := range []struct {
		raw     any
		seconds int
	}{{0, 0}, {float64(0), 0}, {"30", 30}, {float64(60), 60}, {86400, 86400}} {
		a.Extra["session_idle_timeout_seconds"] = v.raw
		d, timed = a.SessionIdleTimeout()
		require.True(t, timed)
		require.Equal(t, time.Duration(v.seconds)*time.Second, d)
	}
}

type timedSessionTestCache struct {
	SessionLimitCache
	idle    time.Duration
	settled []bool
}

func (c *timedSessionTestCache) ReserveTimedSession(_ context.Context, _ int64, _ string, _ int, d time.Duration, _ string) (bool, func(context.Context, bool) error, error) {
	c.idle = d
	return true, func(_ context.Context, served bool) error { c.settled = append(c.settled, served); return nil }, nil
}
func TestTimedSessionSelectionSettlesOnce(t *testing.T) {
	for _, tier := range []string{"PRO", "MAX"} {
		cache := &timedSessionTestCache{idle: -1}
		svc := &GatewayService{sessionLimitCache: cache}
		a := &Account{ID: 42, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Extra: map[string]any{"anytoken_dual_pool_enabled": true, "anytoken_pool_tier": tier, "max_sessions": 2, "session_idle_timeout_seconds": 0}}
		state := &selectionSessionState{}
		ctx := context.WithValue(context.Background(), selectionSessionKey{}, state)
		require.True(t, svc.checkAndRegisterSession(ctx, a, "s"))
		require.Zero(t, cache.idle)
		require.True(t, svc.checkAndRegisterSession(ctx, a, "s"))
		require.Equal(t, []bool{false}, cache.settled)
		result := AccountSelectionResult{sessionReservation: state.pending}
		result.FinishSession(true)
		result.FinishSession(false)
		require.Equal(t, []bool{false, true}, cache.settled)
	}
}
