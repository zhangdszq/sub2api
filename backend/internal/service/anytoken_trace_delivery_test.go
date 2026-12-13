//go:build unit

package service

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

var shortAnyTokenRetryBackoffs = []time.Duration{
	5 * time.Millisecond, 10 * time.Millisecond, 15 * time.Millisecond, 20 * time.Millisecond, 25 * time.Millisecond,
}

// flakyTraceBridge answers with failStatus for the first failures requests, then 200.
func flakyTraceBridge(t *testing.T, failures int32, failStatus int) (*httptest.Server, *atomic.Int32, chan string) {
	t.Helper()
	var hits atomic.Int32
	delivered := make(chan string, 8)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) <= failures {
			w.WriteHeader(failStatus)
			return
		}
		delivered <- r.Header.Get(anyTokenBridgeHeader)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits, delivered
}

func newShortRetryEmitter(t *testing.T, endpoint string, client *http.Client, sink anyTokenTraceSink) *anyTokenTraceEmitter {
	t.Helper()
	e := newAnyTokenTraceEmitterWithSink(endpoint, "tok", client, sink)
	e.retryBackoffs = shortAnyTokenRetryBackoffs
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		e.shutdown(ctx)
	})
	return e
}

func TestAnyTokenTraceDeliveryRetriesTransientHTTPFailuresInBackground(t *testing.T) {
	for _, status := range []int{http.StatusServiceUnavailable, http.StatusTooManyRequests} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			srv, hits, delivered := flakyTraceBridge(t, 4, status)
			e := newShortRetryEmitter(t, srv.URL, srv.Client(), nil)
			e.ch <- AnyTokenTracePayload{TraceID: "retry-me", StatusCode: 200}
			select {
			case token := <-delivered:
				require.Equal(t, "tok", token)
				require.Equal(t, int32(5), hits.Load(), "four failed rounds, delivered on the fifth")
			case <-time.After(2 * time.Second):
				t.Fatalf("trace not redelivered after %d attempts", hits.Load())
			}
		})
	}
}

func TestAnyTokenTraceDeliveryGivesUpAfterSixRoundsAndSkipsClientErrors(t *testing.T) {
	srv, hits, _ := flakyTraceBridge(t, 100, http.StatusBadGateway)
	e := newShortRetryEmitter(t, srv.URL, srv.Client(), nil)
	e.ch <- AnyTokenTracePayload{TraceID: "always-502"}
	require.Eventually(t, func() bool { return hits.Load() == 6 }, 2*time.Second, 5*time.Millisecond)
	time.Sleep(100 * time.Millisecond)
	require.Equal(t, int32(6), hits.Load(), "six delivery rounds in total")

	badSrv, badHits, _ := flakyTraceBridge(t, 100, http.StatusBadRequest)
	bad := newShortRetryEmitter(t, badSrv.URL, badSrv.Client(), nil)
	bad.ch <- AnyTokenTracePayload{TraceID: "rejected"}
	require.Eventually(t, func() bool { return badHits.Load() == 1 }, time.Second, 5*time.Millisecond)
	time.Sleep(100 * time.Millisecond)
	require.Equal(t, int32(1), badHits.Load(), "a 4xx rejection is not retried")
}

func TestAnyTokenTraceRocketMQOnlyRetriesUnavailableBrokerInBackground(t *testing.T) {
	sink := &stubRocketMQSink{
		sent:    make(chan AnyTokenTracePayload, 1),
		failErr: fmt.Errorf("%w: reconnect cooling down", errRocketMQFastFail),
	}
	sink.failCount.Store(3)
	newShortRetryEmitter(t, "", nil, sink).ch <- AnyTokenTracePayload{TraceID: "mq-only"}
	select {
	case got := <-sink.sent:
		require.Equal(t, "mq-only", got.TraceID)
		require.Equal(t, int32(4), sink.sendCalled.Load())
	case <-time.After(2 * time.Second):
		t.Fatal("RocketMQ-only mode must retry an unavailable broker instead of dropping the trace")
	}
}

func TestAnyTokenTraceRocketMQFailureFallsBackToHTTPWithRetries(t *testing.T) {
	sink := &stubRocketMQSink{
		sent:    make(chan AnyTokenTracePayload, 1),
		failErr: fmt.Errorf("%w: sink closed", errRocketMQFastFail),
	}
	sink.failCount.Store(100)
	srv, hits, delivered := flakyTraceBridge(t, 1, http.StatusInternalServerError)
	newShortRetryEmitter(t, srv.URL, srv.Client(), sink).ch <- AnyTokenTracePayload{TraceID: "mq-then-http"}
	select {
	case <-delivered:
		require.Equal(t, int32(2), hits.Load())
	case <-time.After(2 * time.Second):
		t.Fatal("RocketMQ failure must fall back to HTTP delivery")
	}
}

func TestAnyTokenTraceShutdownFlushesPendingRetries(t *testing.T) {
	srv, hits, delivered := flakyTraceBridge(t, 1, http.StatusServiceUnavailable)
	e := newAnyTokenTraceEmitterWithSink(srv.URL, "tok", srv.Client(), nil)
	e.retryBackoffs = []time.Duration{time.Hour}
	e.ch <- AnyTokenTracePayload{TraceID: "pending-at-shutdown"}
	require.Eventually(t, func() bool {
		e.retryMu.Lock()
		defer e.retryMu.Unlock()
		return len(e.retryTimers) == 1
	}, time.Second, 5*time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	e.shutdown(ctx)
	select {
	case <-delivered:
		require.Equal(t, int32(2), hits.Load())
	default:
		t.Fatal("shutdown must make a last delivery attempt for traces waiting on a retry")
	}
}

func TestAnyTokenTraceRetryHonorsRetryAfterOn429(t *testing.T) {
	require.Equal(t, 2*time.Second, parseAnyTokenTraceRetryAfter("2"))
	require.Equal(t, anyTokenTraceMaxRetryAfter, parseAnyTokenTraceRetryAfter("120"))
	for _, invalid := range []string{"", "soon", "-1", "0", "Wed, 21 Oct 2015 07:28:00 GMT"} {
		require.Zero(t, parseAnyTokenTraceRetryAfter(invalid), invalid)
	}

	var hits atomic.Int32
	var firstAt, secondAt atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch hits.Add(1) {
		case 1:
			firstAt.Store(time.Now().UnixNano())
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
		default:
			secondAt.Store(time.Now().UnixNano())
			w.WriteHeader(http.StatusOK)
		}
	}))
	t.Cleanup(srv.Close)
	e := newShortRetryEmitter(t, srv.URL, srv.Client(), nil)
	e.ch <- AnyTokenTracePayload{TraceID: "backpressure"}
	require.Eventually(t, func() bool { return hits.Load() == 2 }, 3*time.Second, 10*time.Millisecond)
	waited := time.Duration(secondAt.Load() - firstAt.Load())
	require.GreaterOrEqual(t, waited, 950*time.Millisecond, "the retry must wait for Retry-After, not the 5ms backoff")
	require.Less(t, waited, 2*time.Second)

	// A 429 without a usable Retry-After falls back to the regular backoff.
	fallbackSrv, fallbackHits, delivered := flakyTraceBridge(t, 1, http.StatusTooManyRequests)
	newShortRetryEmitter(t, fallbackSrv.URL, fallbackSrv.Client(), nil).ch <- AnyTokenTracePayload{TraceID: "no-header"}
	select {
	case <-delivered:
		require.Equal(t, int32(2), fallbackHits.Load())
	case <-time.After(500 * time.Millisecond):
		t.Fatal("a 429 without Retry-After must retry on the regular backoff")
	}
}
