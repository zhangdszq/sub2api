package replaytrial

import (
	"context"
	"net/http"
	"sync/atomic"
	"time"
)

type timingKey struct{}

// Track only timing, not the capture or request body, on detached upstream contexts.
type attemptClock struct {
	last atomic.Pointer[atomic.Int64]
}

// BeginUpstream measures the last POST attempt, including response streaming.
// A late close of an earlier attempt must never overwrite a retry's measurement.
func BeginUpstream(req *http.Request) func() {
	if req.Method != http.MethodPost {
		return nil
	}
	clock, _ := req.Context().Value(timingKey{}).(*attemptClock)
	if clock == nil {
		return nil
	}
	elapsed := new(atomic.Int64)
	clock.last.Store(elapsed)
	start := time.Now()
	return func() {
		elapsed.CompareAndSwap(0, max(1, time.Since(start).Milliseconds()))
	}
}

func withAttemptClock(ctx context.Context, clock *attemptClock) context.Context {
	return context.WithValue(ctx, timingKey{}, clock)
}
