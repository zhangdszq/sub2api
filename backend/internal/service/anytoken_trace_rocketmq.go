package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	rmq_client "github.com/apache/rocketmq-clients/golang/v5"
	"github.com/apache/rocketmq-clients/golang/v5/credentials"
	v2 "github.com/apache/rocketmq-clients/golang/v5/protocol/v2"
	"go.uber.org/zap"
)

const (
	anyTokenRocketMQEndpointEnv   = "ANYTOKEN_ROCKETMQ_ENDPOINT"
	anyTokenRocketMQTopicEnv      = "ANYTOKEN_ROCKETMQ_TOPIC"
	anyTokenRocketMQAccessKeyEnv  = "ANYTOKEN_ROCKETMQ_ACCESS_KEY"
	anyTokenRocketMQSecretKeyEnv  = "ANYTOKEN_ROCKETMQ_SECRET_KEY"
	anyTokenRocketMQSSLEnabledEnv = "ANYTOKEN_ROCKETMQ_SSL_ENABLED"
	defaultAnyTokenRocketMQTopic  = "anytoken_api_traces"

	rmqMaxMessageKeyBytes         = 128
	rmqTCPProbeTimeout            = 2 * time.Second
	rmqStartTimeout               = 10 * time.Second
	rmqInitialBackoff             = 5 * time.Second
	rmqMaxBackoff                 = 5 * time.Minute
	rmqConsecutiveErrsBeforeReset = 10
	rmqMinResetInterval           = 60 * time.Second
)

var (
	// errRocketMQFastFail indicates the RocketMQ sink is currently unavailable, cooling down,
	// closed, or rejected with a non-retryable broker error; callers skip retries/sleeps and
	// immediately fall back to HTTP if configured.
	errRocketMQFastFail = errors.New("rocketmq trace sink fast-fail")

	// errRocketMQStarting indicates another worker is currently initializing the producer.
	// When HTTP fallback is enabled callers fail over immediately; in RocketMQ-only mode
	// callers retry briefly to ride out the cold-start handshake without dropping bursts.
	errRocketMQStarting = errors.New("rocketmq trace producer starting")

	rocketMQSDKInitOnce sync.Once
)

type anyTokenTraceSink interface {
	Send(ctx context.Context, payload AnyTokenTracePayload, body []byte) error
	Close(ctx context.Context) error
}

type rocketMQTraceConfig struct {
	Endpoint   string
	Topic      string
	AccessKey  string
	SecretKey  string
	SSLEnabled bool
}

func loadRocketMQTraceConfigFromEnv() *rocketMQTraceConfig {
	endpoint := strings.TrimSpace(os.Getenv(anyTokenRocketMQEndpointEnv))
	if endpoint == "" {
		return nil
	}
	topic := strings.TrimSpace(os.Getenv(anyTokenRocketMQTopicEnv))
	if topic == "" {
		topic = defaultAnyTokenRocketMQTopic
	}
	sslEnabled := true
	if rawSSL := strings.TrimSpace(os.Getenv(anyTokenRocketMQSSLEnabledEnv)); rawSSL != "" {
		sslEnabled = !strings.EqualFold(rawSSL, "false") && rawSSL != "0"
	}
	return &rocketMQTraceConfig{
		Endpoint:   endpoint,
		Topic:      topic,
		AccessKey:  strings.TrimSpace(os.Getenv(anyTokenRocketMQAccessKeyEnv)),
		SecretKey:  strings.TrimSpace(os.Getenv(anyTokenRocketMQSecretKeyEnv)),
		SSLEnabled: sslEnabled,
	}
}

// configureRocketMQSDK applies process-level SDK settings once during startup before any
// producer dials:
//   - Directly assigns rmq_client.EnableSsl (the SDK only reads rocketmq.client.enableSsl in init())
//   - Wraps rmq_client.NewRpcClient (invoked dynamically by client_manager.go) to prepend
//     WithRpcClientConnOption(WithZapLogger(zap.NewNop())), preventing the SDK's gRPC interceptor
//     from writing synchronous logs and full error payloads to /tmp/rocketmq-logger.log
//   - Silences the SDK's file/console logger noise via ResetLogger()
func configureRocketMQSDK(sslEnabled bool) {
	rocketMQSDKInitOnce.Do(func() {
		applyRocketMQSDKConfig(sslEnabled)
	})
}

func applyRocketMQSDKConfig(sslEnabled bool) {
	if strings.TrimSpace(os.Getenv(rmq_client.CLIENT_ENABLE_SSL)) == "" {
		rmq_client.EnableSsl = sslEnabled
	}
	origNewRpcClient := rmq_client.NewRpcClient
	nopLogger := zap.NewNop()
	rmq_client.NewRpcClient = func(target string, opts ...rmq_client.RpcClientOption) (rmq_client.RpcClient, error) {
		wrapped := make([]rmq_client.RpcClientOption, 0, len(opts)+1)
		wrapped = append(wrapped, rmq_client.WithRpcClientConnOption(rmq_client.WithZapLogger(nopLogger)))
		wrapped = append(wrapped, opts...)
		return origNewRpcClient(target, wrapped...)
	}
	if os.Getenv("mq.consoleAppender.enabled") == "" {
		_ = os.Setenv("mq.consoleAppender.enabled", "false")
	}
	if os.Getenv("rocketmq.client.logLevel") == "" {
		_ = os.Setenv("rocketmq.client.logLevel", "warn")
	}
	if os.Getenv("rocketmq.client.logRoot") == "" {
		_ = os.Setenv("rocketmq.client.logRoot", os.TempDir())
	}
	rmq_client.ResetLogger()
}

type managedRocketMQProducer struct {
	producer rmq_client.Producer
	inFlight sync.WaitGroup
	stopOnce sync.Once
}

func (m *managedRocketMQProducer) closeAsync(ctx context.Context) {
	m.stopOnce.Do(func() {
		done := make(chan struct{})
		go func() {
			// Wait for all active Send() calls on this producer to exit before calling GracefulStop()
			// to avoid the SDK's unsynchronized clientMeter data race.
			m.inFlight.Wait()
			_ = m.producer.GracefulStop()
			close(done)
		}()
		select {
		case <-done:
		case <-ctx.Done():
		}
	})
}

type rocketMQTraceSink struct {
	cfg rocketMQTraceConfig

	mu                    sync.Mutex
	active                *managedRocketMQProducer
	starting              bool
	closed                bool
	nextInitAt            time.Time
	currentBackoff        time.Duration
	lastResetAt           time.Time
	consecutiveSendErrors atomic.Int32
}

func newRocketMQTraceSink(cfg rocketMQTraceConfig) *rocketMQTraceSink {
	configureRocketMQSDK(cfg.SSLEnabled)
	return &rocketMQTraceSink{
		cfg:            cfg,
		currentBackoff: rmqInitialBackoff,
	}
}

func (s *rocketMQTraceSink) buildSessionCredentials() *credentials.SessionCredentials {
	if s.cfg.AccessKey == "" && s.cfg.SecretKey == "" {
		return nil
	}
	return &credentials.SessionCredentials{
		AccessKey:    s.cfg.AccessKey,
		AccessSecret: s.cfg.SecretKey,
	}
}

// acquireProducer returns an active producer with its inFlight WaitGroup already incremented,
// or returns a sentinel error without holding s.mu across any network I/O.
func (s *rocketMQTraceSink) acquireProducer(ctx context.Context) (*managedRocketMQProducer, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: sink closed", errRocketMQFastFail)
	}
	if s.active != nil {
		m := s.active
		m.inFlight.Add(1)
		s.mu.Unlock()
		return m, nil
	}
	now := time.Now()
	if s.starting {
		s.mu.Unlock()
		return nil, errRocketMQStarting
	}
	if !s.nextInitAt.IsZero() && now.Before(s.nextInitAt) {
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: reconnect cooling down", errRocketMQFastFail)
	}
	s.starting = true
	s.mu.Unlock()

	// Initialize outside s.mu so concurrent workers never block on a slow dial or stalled
	// telemetry handshake and Close() never deadlocks.
	created, err := s.startProducerWithProbe(ctx)

	s.mu.Lock()
	s.starting = false
	if err != nil {
		s.recordInitFailureLocked()
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: %v", errRocketMQFastFail, err)
	}
	if s.closed {
		s.mu.Unlock()
		go func() {
			_ = created.GracefulStop()
		}()
		return nil, fmt.Errorf("%w: sink closed during startup", errRocketMQFastFail)
	}
	m := &managedRocketMQProducer{producer: created}
	m.inFlight.Add(1)
	s.active = m
	s.currentBackoff = rmqInitialBackoff
	s.nextInitAt = time.Time{}
	s.consecutiveSendErrors.Store(0)
	s.mu.Unlock()

	slog.Info("anytoken rocketmq trace producer connected",
		"endpoint", s.cfg.Endpoint,
		"topic", s.cfg.Topic,
		"ssl", rmq_client.EnableSsl,
	)
	return m, nil
}

func (s *rocketMQTraceSink) recordInitFailureLocked() {
	wait := s.currentBackoff
	if wait <= 0 {
		wait = rmqInitialBackoff
	}
	s.nextInitAt = time.Now().Add(wait)
	next := wait * 2
	if next > rmqMaxBackoff {
		next = rmqMaxBackoff
	}
	s.currentBackoff = next
}

// startProducerWithProbe runs a lightweight TCP reachability probe before invoking the SDK
// (preventing SDK v5.1.4 from leaking 4 background ticker goroutines per unreachable attempt),
// and bounds p.Start() with a hard timeout so stalled telemetry handshakes cannot hang forever.
func (s *rocketMQTraceSink) startProducerWithProbe(ctx context.Context) (rmq_client.Producer, error) {
	if err := probeRocketMQEndpointTCP(ctx, s.cfg.Endpoint, rmqTCPProbeTimeout); err != nil {
		return nil, fmt.Errorf("rocketmq tcp probe failed: %w", err)
	}

	p, err := rmq_client.NewProducer(
		&rmq_client.Config{
			Endpoint:    s.cfg.Endpoint,
			Credentials: s.buildSessionCredentials(),
		},
		rmq_client.WithTopics(s.cfg.Topic),
		rmq_client.WithMaxAttempts(1),
	)
	if err != nil {
		return nil, fmt.Errorf("create rocketmq producer: %w", err)
	}

	type startRes struct{ err error }
	ch := make(chan startRes, 1)
	go func() {
		ch <- startRes{err: p.Start()}
	}()

	timer := time.NewTimer(rmqStartTimeout)
	defer timer.Stop()
	select {
	case res := <-ch:
		if res.err != nil {
			// p.Start() already calls GracefulStop() on error.
			return nil, fmt.Errorf("start rocketmq producer: %w", res.err)
		}
		return p, nil
	case <-ctx.Done():
		go func() {
			if res := <-ch; res.err == nil {
				_ = p.GracefulStop()
			}
		}()
		return nil, ctx.Err()
	case <-timer.C:
		go func() {
			if res := <-ch; res.err == nil {
				_ = p.GracefulStop()
			}
		}()
		return nil, fmt.Errorf("start rocketmq producer timed out after %s", rmqStartTimeout)
	}
}

func (s *rocketMQTraceSink) Send(ctx context.Context, payload AnyTokenTracePayload, body []byte) error {
	m, err := s.acquireProducer(ctx)
	if err != nil {
		return err
	}
	defer m.inFlight.Done()

	msg := &rmq_client.Message{
		Topic: s.cfg.Topic,
		Body:  body,
	}
	if key := sanitizeRocketMQMessageKey(payload.TraceID); key != "" {
		msg.SetKeys(key)
	}
	msg.SetTag(anyTokenTraceTag(payload))

	sendCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	_, err = m.producer.Send(sendCtx, msg)
	if err != nil {
		s.maybeResetProducerOnError(m, err)
		if isNonRetryableRocketMQError(err) {
			return fmt.Errorf("%w: %v", errRocketMQFastFail, err)
		}
		return err
	}
	s.consecutiveSendErrors.Store(0)
	return nil
}

func (s *rocketMQTraceSink) maybeResetProducerOnError(failed *managedRocketMQProducer, err error) {
	if isNonRetryableRocketMQError(err) {
		return
	}
	streak := s.consecutiveSendErrors.Add(1)
	stopped := strings.Contains(strings.ToLower(err.Error()), "producer is not running")
	if stopped || streak >= rmqConsecutiveErrsBeforeReset {
		s.maybeResetProducer(failed, fmt.Sprintf("consecutive_errors=%d stopped=%v", streak, stopped))
	}
}

func (s *rocketMQTraceSink) maybeResetProducer(failed *managedRocketMQProducer, reason string) {
	s.mu.Lock()
	if s.active != failed {
		s.mu.Unlock()
		return
	}
	if !s.lastResetAt.IsZero() && time.Since(s.lastResetAt) < rmqMinResetInterval {
		s.mu.Unlock()
		return
	}
	s.active = nil
	s.lastResetAt = time.Now()
	s.nextInitAt = time.Now().Add(rmqInitialBackoff)
	s.consecutiveSendErrors.Store(0)
	s.mu.Unlock()

	slog.Warn("resetting rocketmq trace producer for reconnect", "reason", reason)
	go func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		failed.closeAsync(stopCtx)
	}()
}

func (s *rocketMQTraceSink) Close(ctx context.Context) error {
	s.mu.Lock()
	s.closed = true
	m := s.active
	s.active = nil
	s.mu.Unlock()
	if m != nil {
		m.closeAsync(ctx)
	}
	return nil
}

// extractRocketMQTCPTargets normalizes RocketMQ 5.x endpoint strings (matching SDK
// pkg/utils.ParseTarget: bare host:port, semicolon/comma lists, ip:///host:port, and
// http(s)://host:port URLs) into host:port dial targets.
func extractRocketMQTCPTargets(rawEndpoints string) []string {
	cleaned := strings.TrimSpace(rawEndpoints)
	cleaned = strings.TrimPrefix(cleaned, "ip:///")
	parts := strings.FieldsFunc(cleaned, func(r rune) bool {
		return r == ';' || r == ','
	})
	targets := make([]string, 0, len(parts))
	for _, raw := range parts {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		if strings.Contains(item, "://") {
			if u, err := url.Parse(item); err == nil && u.Host != "" {
				host := u.Host
				if !strings.Contains(host, ":") {
					if strings.EqualFold(u.Scheme, "https") {
						host += ":443"
					} else {
						host += ":80"
					}
				}
				targets = append(targets, host)
				continue
			}
		}
		targets = append(targets, item)
	}
	return targets
}

func probeRocketMQEndpointTCP(ctx context.Context, rawEndpoints string, timeout time.Duration) error {
	targets := extractRocketMQTCPTargets(rawEndpoints)
	if len(targets) == 0 {
		return fmt.Errorf("empty rocketmq endpoint")
	}
	dialer := &net.Dialer{Timeout: timeout}
	var lastErr error
	for _, addr := range targets {
		probeCtx, cancel := context.WithTimeout(ctx, timeout)
		conn, err := dialer.DialContext(probeCtx, "tcp", addr)
		cancel()
		if err == nil {
			_ = conn.Close()
			return nil
		}
		lastErr = err
	}
	return lastErr
}

// sanitizeRocketMQMessageKey ensures the key contains only printable non-whitespace ASCII
// characters and fits within RocketMQ 5.x broker limits so malformed IDs never trigger
// ILLEGAL_MESSAGE_KEY and isolate healthy brokers.
func sanitizeRocketMQMessageKey(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(trimmed), rmqMaxMessageKeyBytes))
	for i := 0; i < len(trimmed) && b.Len() < rmqMaxMessageKeyBytes; i++ {
		c := trimmed[i]
		if c >= 0x21 && c <= 0x7e {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func isNonRetryableRocketMQError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, errRocketMQFastFail) || errors.Is(err, context.Canceled) {
		return true
	}
	if rpcErr, ok := rmq_client.AsErrRpcStatus(err); ok {
		code := rpcErr.GetCode()
		// RocketMQ 5.x gRPC status codes in 40000..49999 are client/auth/topic/key/size errors,
		// except 42900 (TOO_MANY_REQUESTS) and 40800 (REQUEST_TIMEOUT) which are transient.
		if code >= 40000 && code < 50000 &&
			code != int32(v2.Code_TOO_MANY_REQUESTS) &&
			code != int32(v2.Code_REQUEST_TIMEOUT) {
			return true
		}
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "exceeds the threshold") ||
		strings.Contains(msg, "message type not match") ||
		strings.Contains(msg, "illegal_message_key") ||
		strings.Contains(msg, "unauthorized") ||
		strings.Contains(msg, "topic_not_found")
}

func anyTokenTraceTag(payload AnyTokenTracePayload) string {
	if payload.RiskGateBlocked {
		return "blocked"
	}
	if payload.GatewayValidationRejected || payload.StatusCode >= 400 {
		return "error"
	}
	return "usage"
}
