package service

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	rmq_client "github.com/apache/rocketmq-clients/golang/v5"
	"github.com/apache/rocketmq-clients/golang/v5/credentials"
)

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
	return s.finishProducerStart(created, err)
}

// finishProducerStart records the outcome of a producer start attempt under s.mu and, on
// success, publishes the new producer with its inFlight WaitGroup already incremented.
func (s *rocketMQTraceSink) finishProducerStart(created rmq_client.Producer, err error) (*managedRocketMQProducer, error) {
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
