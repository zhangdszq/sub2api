package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	rmq_client "github.com/apache/rocketmq-clients/golang/v5"
	v2 "github.com/apache/rocketmq-clients/golang/v5/protocol/v2"
	"github.com/stretchr/testify/require"
)

type stubRocketMQSink struct {
	sent       chan AnyTokenTracePayload
	gate       chan struct{} // optional gate to hold Send() in-flight for drain/timeout tests
	failCount  atomic.Int32
	failErr    error
	closed     atomic.Bool
	inFlight   sync.WaitGroup
	sendCalled atomic.Int32
}

func (s *stubRocketMQSink) Send(ctx context.Context, payload AnyTokenTracePayload, _ []byte) error {
	s.inFlight.Add(1)
	defer s.inFlight.Done()
	s.sendCalled.Add(1)
	if s.gate != nil {
		select {
		case <-s.gate:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if s.failCount.Add(-1) >= 0 {
		if s.failErr != nil {
			return s.failErr
		}
		return errors.New("temporary broker timeout")
	}
	s.sent <- payload
	return nil
}

func (s *stubRocketMQSink) Close(_ context.Context) error {
	s.inFlight.Wait()
	s.closed.Store(true)
	return nil
}

func TestAnyTokenTraceEmitter_RocketMQPrimaryAndQueuedShutdownDrain(t *testing.T) {
	gate := make(chan struct{})
	sink := &stubRocketMQSink{
		sent: make(chan AnyTokenTracePayload, 16),
		gate: gate,
	}
	sink.failCount.Store(1) // first attempt fails transiently, second succeeds

	var httpHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	emitter := newAnyTokenTraceEmitterWithSink(srv.URL+"/api/internal/traces/ingest", "tok", srv.Client(), sink)

	for i := 0; i < 6; i++ {
		emitter.ch <- AnyTokenTracePayload{TraceID: fmt.Sprintf("rmq-drain-%d", i), StatusCode: 200}
	}
	time.Sleep(50 * time.Millisecond)

	var shutdownWg sync.WaitGroup
	shutdownWg.Add(1)
	go func() {
		defer shutdownWg.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		emitter.shutdown(ctx)
	}()

	time.Sleep(50 * time.Millisecond)
	close(gate)
	shutdownWg.Wait()

	require.True(t, sink.closed.Load())
	require.Equal(t, 6, len(sink.sent), "all 6 queued traces must drain into RocketMQ before shutdown finishes")
	require.Equal(t, int32(0), httpHits.Load(), "HTTP fallback must not fire when RocketMQ succeeds")
}

func TestAnyTokenTraceEmitter_FastFailImmediateHTTPFallbackWithoutSleep(t *testing.T) {
	sink := &stubRocketMQSink{
		sent:    make(chan AnyTokenTracePayload, 1),
		failErr: fmt.Errorf("%w: reconnect cooling down", errRocketMQFastFail),
	}
	sink.failCount.Store(100)

	httpReceived := make(chan AnyTokenTracePayload, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p AnyTokenTracePayload
		require.NoError(t, json.NewDecoder(r.Body).Decode(&p))
		httpReceived <- p
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	emitter := newAnyTokenTraceEmitterWithSink(srv.URL+"/api/internal/traces/ingest", "tok", srv.Client(), sink)
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		emitter.shutdown(ctx)
	}()

	start := time.Now()
	emitter.ch <- AnyTokenTracePayload{TraceID: "rmq-fast-fallback-1", StatusCode: 503}

	select {
	case got := <-httpReceived:
		elapsed := time.Since(start)
		require.Equal(t, "rmq-fast-fallback-1", got.TraceID)
		require.Equal(t, 503, got.StatusCode)
		require.Less(t, elapsed, 500*time.Millisecond, "fast-fail must fall back to HTTP immediately without retry sleep")
		require.Equal(t, int32(1), sink.sendCalled.Load(), "fast-fail must not retry RocketMQ")
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for immediate HTTP fallback delivery")
	}
}

func TestAnyTokenTraceEmitter_RocketMQOnlyRetriesThroughColdStart(t *testing.T) {
	sink := &stubRocketMQSink{
		sent:    make(chan AnyTokenTracePayload, 1),
		failErr: errRocketMQStarting,
	}
	sink.failCount.Store(1) // first attempt sees starting, second succeeds

	emitter := newAnyTokenTraceEmitterWithSink("", "", nil, sink)
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		emitter.shutdown(ctx)
	}()

	emitter.ch <- AnyTokenTracePayload{TraceID: "rmq-coldstart-1", StatusCode: 200}

	select {
	case got := <-sink.sent:
		require.Equal(t, "rmq-coldstart-1", got.TraceID)
		require.Equal(t, int32(2), sink.sendCalled.Load())
	case <-time.After(2 * time.Second):
		t.Fatal("RocketMQ-only mode must retry across brief cold-start handshake")
	}
}

func TestAnyTokenTraceEmitter_ShutdownTimeoutWithBlockedSendIsRaceFree(t *testing.T) {
	gate := make(chan struct{})
	sink := &stubRocketMQSink{
		sent: make(chan AnyTokenTracePayload, 1),
		gate: gate,
	}

	emitter := newAnyTokenTraceEmitterWithSink("", "", nil, sink)
	emitter.ch <- AnyTokenTracePayload{TraceID: "rmq-blocked-send", StatusCode: 200}

	require.Eventually(t, func() bool { return sink.sendCalled.Load() >= 1 }, time.Second, 10*time.Millisecond)

	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	emitter.shutdown(ctx)

	require.True(t, sink.closed.Load())
	require.Less(t, time.Since(start), 2*time.Second, "shutdown must cancel blocked worker and return promptly")
}

func TestRocketMQSDKConfigRpcLoggerInjectionErrorClassificationAndEndpointParsing(t *testing.T) {
	// 1. Verify applyRocketMQSDKConfig sets EnableSsl directly and wraps NewRpcClient to inject WithZapLogger
	prevSSL := rmq_client.EnableSsl
	prevNewRpcClient := rmq_client.NewRpcClient
	t.Cleanup(func() {
		rmq_client.EnableSsl = prevSSL
		rmq_client.NewRpcClient = prevNewRpcClient
	})
	t.Setenv(rmq_client.CLIENT_ENABLE_SSL, "")

	var capturedConnOpts int
	rmq_client.NewRpcClient = func(target string, opts ...rmq_client.RpcClientOption) (rmq_client.RpcClient, error) {
		capturedConnOpts = len(opts)
		return nil, errors.New("stubbed")
	}
	applyRocketMQSDKConfig(false)
	require.False(t, rmq_client.EnableSsl, "applyRocketMQSDKConfig must directly update rmq_client.EnableSsl")
	_, _ = rmq_client.NewRpcClient("127.0.0.1:8080")
	require.GreaterOrEqual(t, capturedConnOpts, 1, "NewRpcClient wrapper must prepend WithRpcClientConnOption(WithZapLogger(nop))")

	// 2. Verify RocketMQ v2 error code classification (42900 & 40800 are retryable; auth/topic/key are not)
	require.False(t, isNonRetryableRocketMQError(&rmq_client.ErrRpcStatus{Code: int32(v2.Code_TOO_MANY_REQUESTS)}))
	require.False(t, isNonRetryableRocketMQError(&rmq_client.ErrRpcStatus{Code: int32(v2.Code_REQUEST_TIMEOUT)}))
	require.True(t, isNonRetryableRocketMQError(&rmq_client.ErrRpcStatus{Code: int32(v2.Code_UNAUTHORIZED)}))
	require.True(t, isNonRetryableRocketMQError(&rmq_client.ErrRpcStatus{Code: int32(v2.Code_TOPIC_NOT_FOUND)}))
	require.True(t, isNonRetryableRocketMQError(&rmq_client.ErrRpcStatus{Code: int32(v2.Code_ILLEGAL_MESSAGE_KEY)}))
	require.True(t, isNonRetryableRocketMQError(&rmq_client.ErrRpcStatus{Code: int32(v2.Code_LITE_TOPIC_QUOTA_EXCEEDED)}))

	// 3. Verify URL-scheme and ip:/// endpoint normalization for TCP probing
	require.Equal(t, []string{"rmq.example.com:8080"}, extractRocketMQTCPTargets("https://rmq.example.com:8080"))
	require.Equal(t, []string{"127.0.0.1:8081"}, extractRocketMQTCPTargets("http://127.0.0.1:8081"))
	require.Equal(t, []string{"10.1.0.1:8080", "10.1.1.1:8080"}, extractRocketMQTCPTargets("ip:///10.1.0.1:8080;10.1.1.1:8080"))

	// Verify probe succeeds against a live local listener using http:// scheme
	liveLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = liveLn.Close() }()
	require.NoError(t, probeRocketMQEndpointTCP(context.Background(), "http://"+liveLn.Addr().String(), time.Second))
}

func TestRocketMQConfigKeySanitizationCredentialsAndTCPProbeFastFail(t *testing.T) {
	t.Setenv(anyTokenRocketMQEndpointEnv, "127.0.0.1:1")
	t.Setenv(anyTokenRocketMQTopicEnv, "custom_traces")
	t.Setenv(anyTokenRocketMQSSLEnabledEnv, "false")
	t.Setenv(anyTokenRocketMQAccessKeyEnv, "")
	t.Setenv(anyTokenRocketMQSecretKeyEnv, "")

	cfg := loadRocketMQTraceConfigFromEnv()
	require.NotNil(t, cfg)
	require.Equal(t, "127.0.0.1:1", cfg.Endpoint)
	require.Equal(t, "custom_traces", cfg.Topic)
	require.False(t, cfg.SSLEnabled)

	sink := &rocketMQTraceSink{cfg: *cfg, currentBackoff: rmqInitialBackoff}
	require.Nil(t, sink.buildSessionCredentials())

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	closedAddr := ln.Addr().String()
	require.NoError(t, ln.Close())

	sink.cfg.Endpoint = closedAddr
	err = sink.Send(context.Background(), AnyTokenTracePayload{TraceID: "tcp-fail-1"}, []byte(`{}`))
	require.ErrorIs(t, err, errRocketMQFastFail)

	start := time.Now()
	err = sink.Send(context.Background(), AnyTokenTracePayload{TraceID: "tcp-fail-2"}, []byte(`{}`))
	require.ErrorIs(t, err, errRocketMQFastFail)
	require.Less(t, time.Since(start), 50*time.Millisecond)

	require.Equal(t, "req_abc-123:456", sanitizeRocketMQMessageKey(" req_abc-123:456\n\t "))
	require.Equal(t, "ab", sanitizeRocketMQMessageKey("a 中文\x00 b"))
	require.Len(t, sanitizeRocketMQMessageKey(strings.Repeat("x", 200)), rmqMaxMessageKeyBytes)
}

func TestAnyTokenTraceTagClassification(t *testing.T) {
	require.Equal(t, "usage", anyTokenTraceTag(AnyTokenTracePayload{StatusCode: 200}))
	require.Equal(t, "error", anyTokenTraceTag(AnyTokenTracePayload{StatusCode: 400}))
	require.Equal(t, "error", anyTokenTraceTag(AnyTokenTracePayload{StatusCode: 503}))
	require.Equal(t, "error", anyTokenTraceTag(AnyTokenTracePayload{GatewayValidationRejected: true}))
	require.Equal(t, "blocked", anyTokenTraceTag(AnyTokenTracePayload{RiskGateBlocked: true, StatusCode: 403}))
}
