package service

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	anyTokenBridgeURLEnv          = "ANYTOKEN_BRIDGE_URL"
	anyTokenBridgeTokenEnv        = "ANYTOKEN_BRIDGE_TOKEN"
	anyTokenBridgeHeader          = "X-AnyToken-Bridge-Token"
	AnyTokenRelaySourceMetaHeader = "X-AnyToken-Source-Meta"
	AnyTokenTraceIDHeader         = "X-AnyToken-Trace-Id"
	AnyTokenAccountCodeHeader     = "X-AnyToken-Account-Code"
	AnyTokenUpstreamCfRayHeader   = "X-Upstream-Cf-Ray"
	AnyTokenRelayRL5hUtilHeader   = "X-AnyToken-Source-Rl-5h-Util"
	AnyTokenRelayRL5hResetHeader  = "X-AnyToken-Source-Rl-5h-Reset"
	AnyTokenRelayRL7dUtilHeader   = "X-AnyToken-Source-Rl-7d-Util"
	AnyTokenRelayRL7dResetHeader  = "X-AnyToken-Source-Rl-7d-Reset"
	AnyTokenRequestMessages       = "messages"
	AnyTokenRequestCountTokens    = "count_tokens"
	anyTokenIngressTraceKey       = "anytoken_ingress_trace"
	anyTokenRelaySourceGinKey     = "anytoken_relay_source_meta"
	anyTokenStickyTraceGinKey     = "anytoken_sticky_trace_meta"
	anyTokenQueueSize             = 16384
	anyTokenWorkerCount           = 8
	maxAnyTokenUpstreamID         = 128
	maxAnyTokenRelaySourceHeader  = 4096
)

type anyTokenTraceEmitter struct {
	endpoint    string
	token       string
	client      *http.Client
	rmqSink     anyTokenTraceSink
	ch          chan AnyTokenTracePayload
	stopCh      chan struct{}
	drainCtx    context.Context
	drainCancel context.CancelFunc
	stopOnce    sync.Once
	wg          sync.WaitGroup

	// Background redelivery of transiently failed traces (see anytoken_trace_delivery.go).
	retryCh       chan *anyTokenTraceRetry
	retryBackoffs []time.Duration
	retryMu       sync.Mutex
	retryTimers   map[*anyTokenTraceRetry]*time.Timer
	stopping      bool
}

var (
	anyTokenEmitterOnce     sync.Once
	anyTokenEmitterInst     *anyTokenTraceEmitter
	anyTokenEmitterShutdown bool
	anyTokenEmitterMu       sync.RWMutex
)

// InitAnyTokenTraceEmitter eagerly initializes the trace emitter (and RocketMQ SDK globals)
// during single-threaded server startup before HTTP or background workers begin emitting traces.
func InitAnyTokenTraceEmitter() {
	_ = getAnyTokenEmitter()
}

func getAnyTokenEmitter() *anyTokenTraceEmitter {
	anyTokenEmitterMu.RLock()
	if anyTokenEmitterShutdown {
		anyTokenEmitterMu.RUnlock()
		return nil
	}
	inst := anyTokenEmitterInst
	anyTokenEmitterMu.RUnlock()
	if inst != nil {
		return inst
	}

	anyTokenEmitterOnce.Do(initAnyTokenEmitterFromEnv)

	anyTokenEmitterMu.RLock()
	defer anyTokenEmitterMu.RUnlock()
	if anyTokenEmitterShutdown {
		return nil
	}
	return anyTokenEmitterInst
}

// initAnyTokenEmitterFromEnv builds the singleton emitter from environment configuration.
// It runs at most once (guarded by anyTokenEmitterOnce) and is a no-op when no sink is configured.
func initAnyTokenEmitterFromEnv() {
	rmqCfg := loadRocketMQTraceConfigFromEnv()
	baseURL := strings.TrimRight(strings.TrimSpace(os.Getenv(anyTokenBridgeURLEnv)), "/")
	if rmqCfg == nil && baseURL == "" {
		return
	}
	var rmqSink anyTokenTraceSink
	if rmqCfg != nil {
		rmqSink = newRocketMQTraceSink(*rmqCfg)
	}
	httpEndpoint := ""
	if baseURL != "" {
		httpEndpoint = baseURL + "/api/internal/traces/ingest"
	}
	token := strings.TrimSpace(os.Getenv(anyTokenBridgeTokenEnv))
	e := newAnyTokenTraceEmitterWithSink(httpEndpoint, token, nil, rmqSink)
	anyTokenEmitterMu.Lock()
	if anyTokenEmitterShutdown {
		anyTokenEmitterMu.Unlock()
		stopCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		e.shutdown(stopCtx)
		return
	}
	anyTokenEmitterInst = e
	anyTokenEmitterMu.Unlock()
	slog.Info("anytoken trace emitter enabled",
		"rocketmq_enabled", rmqCfg != nil,
		"http_fallback_enabled", httpEndpoint != "",
		"workers", anyTokenWorkerCount,
		"queue_size", anyTokenQueueSize,
	)
}

// ShutdownAnyTokenTraceEmitter drains queued traces and gracefully closes any RocketMQ producer.
// Also prevents lazy initialization of a new emitter after shutdown has started.
func ShutdownAnyTokenTraceEmitter(ctx context.Context) {
	anyTokenEmitterMu.Lock()
	anyTokenEmitterShutdown = true
	e := anyTokenEmitterInst
	anyTokenEmitterMu.Unlock()
	if e != nil {
		e.shutdown(ctx)
	}
}

func newAnyTokenTraceEmitter(endpoint, token string, client *http.Client) *anyTokenTraceEmitter {
	return newAnyTokenTraceEmitterWithSink(endpoint, token, client, nil)
}

func newAnyTokenTraceEmitterWithSink(endpoint, token string, client *http.Client, rmqSink anyTokenTraceSink) *anyTokenTraceEmitter {
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	drainCtx, drainCancel := context.WithCancel(context.Background())
	e := &anyTokenTraceEmitter{
		endpoint:    endpoint,
		token:       token,
		client:      client,
		rmqSink:     rmqSink,
		ch:          make(chan AnyTokenTracePayload, anyTokenQueueSize),
		stopCh:      make(chan struct{}),
		drainCtx:    drainCtx,
		drainCancel: drainCancel,

		retryCh:       make(chan *anyTokenTraceRetry, anyTokenQueueSize),
		retryBackoffs: anyTokenTraceRetryBackoffs,
		retryTimers:   make(map[*anyTokenTraceRetry]*time.Timer),
	}
	for range anyTokenWorkerCount {
		e.wg.Add(1)
		go e.worker()
	}
	return e
}

// EmitAnyTokenTrace asynchronously pushes a completed UsageLog to AnyToken's
// end-to-end trace ingestion endpoint. No-op when ANYTOKEN_BRIDGE_URL is unset.
func EmitAnyTokenTrace(log *UsageLog) {
	EmitAnyTokenTraceWithContext(context.Background(), log)
}

// EmitAnyTokenTraceWithContext is like EmitAnyTokenTrace and enriches the
// payload with dual-pool scheduling telemetry from ctx when present.
func EmitAnyTokenTraceWithContext(ctx context.Context, log *UsageLog) {
	if log == nil {
		return
	}
	e := getAnyTokenEmitter()
	if e == nil {
		return
	}
	payload := buildAnyTokenTracePayloadWithContext(ctx, log)
	select {
	case e.ch <- payload:
	default:
		slog.Warn("anytoken trace queue full, dropping trace", "trace_id", payload.TraceID)
	}
}
