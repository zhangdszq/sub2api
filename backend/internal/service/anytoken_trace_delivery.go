package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// anyTokenTraceRetryBackoffs are the waits before each background redelivery round, giving
// six delivery rounds in total. Retries never block the request path or a worker.
var anyTokenTraceRetryBackoffs = []time.Duration{
	300 * time.Millisecond, time.Second, 3 * time.Second, 7 * time.Second, 15 * time.Second,
}

// anyTokenTraceMaxRetryAfter caps a bridge-requested Retry-After so one overloaded
// control plane cannot park traces for long.
const anyTokenTraceMaxRetryAfter = 5 * time.Second

// anyTokenTraceRetryAfterError carries the Retry-After delay of a 429 bridge response.
type anyTokenTraceRetryAfterError struct {
	err   error
	after time.Duration
}

func (e *anyTokenTraceRetryAfterError) Error() string { return e.err.Error() }
func (e *anyTokenTraceRetryAfterError) Unwrap() error { return e.err }

// parseAnyTokenTraceRetryAfter reads an integer-seconds Retry-After header, capped at
// anyTokenTraceMaxRetryAfter; it returns 0 when the header is missing or invalid.
func parseAnyTokenTraceRetryAfter(raw string) time.Duration {
	seconds, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || seconds <= 0 {
		return 0
	}
	if after := time.Duration(seconds) * time.Second; after < anyTokenTraceMaxRetryAfter {
		return after
	}
	return anyTokenTraceMaxRetryAfter
}

// anyTokenTraceRetry is a trace waiting for another delivery round.
type anyTokenTraceRetry struct {
	payload AnyTokenTracePayload
	body    []byte
	// failures is the number of delivery rounds that already failed.
	failures int
}

func (e *anyTokenTraceEmitter) worker() {
	defer e.wg.Done()
	ctx := e.drainCtx
	if ctx == nil {
		ctx = context.Background()
	}
	for {
		select {
		case payload := <-e.ch:
			e.deliver(ctx, payload)
		case job := <-e.retryCh:
			e.deliverRound(ctx, job)
		case <-e.stopCh:
			e.drainQueues(ctx)
			return
		}
	}
}

func (e *anyTokenTraceEmitter) drainQueues(ctx context.Context) {
	for ctx.Err() == nil {
		select {
		case payload := <-e.ch:
			e.deliver(ctx, payload)
		case job := <-e.retryCh:
			e.deliverRound(ctx, job)
		default:
			return
		}
	}
}

func (e *anyTokenTraceEmitter) shutdown(ctx context.Context) {
	e.stopOnce.Do(func() {
		e.flushPendingRetries()
		if e.stopCh != nil {
			close(e.stopCh)
		}
	})
	done := make(chan struct{})
	go func() {
		e.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		// Cancel in-flight worker sleeps/sends so they exit promptly before closing the sink.
		if e.drainCancel != nil {
			e.drainCancel()
		}
		select {
		case <-done:
		case <-time.After(500 * time.Millisecond):
		}
	}
	if e.drainCancel != nil {
		e.drainCancel()
	}
	if e.rmqSink != nil {
		closeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := e.rmqSink.Close(closeCtx); err != nil {
			slog.Warn("anytoken rocketmq trace sink close failed", "error", err)
		}
	}
}

func (e *anyTokenTraceEmitter) deliver(ctx context.Context, payload AnyTokenTracePayload) {
	body, err := json.Marshal(payload)
	if err != nil {
		slog.Warn("anytoken trace marshal failed", "trace_id", payload.TraceID, "error", err)
		return
	}
	e.deliverRound(ctx, &anyTokenTraceRetry{payload: payload, body: body})
}

// deliverRound makes one delivery attempt and schedules a background retry for
// transient failures (HTTP 429/5xx, network errors, RocketMQ unavailability).
func (e *anyTokenTraceEmitter) deliverRound(ctx context.Context, job *anyTokenTraceRetry) {
	retryable, err := e.deliverOnce(ctx, job.payload, job.body)
	if err == nil {
		return
	}
	job.failures++
	if !retryable || ctx.Err() != nil {
		slog.Warn("anytoken trace delivery failed", "trace_id", job.payload.TraceID, "attempts", job.failures, "error", err)
		return
	}
	e.scheduleRetry(job, err)
}

// deliverOnce sends the trace through RocketMQ when configured, falling back to the HTTP
// bridge when RocketMQ fails and HTTP is configured.
func (e *anyTokenTraceEmitter) deliverOnce(ctx context.Context, payload AnyTokenTracePayload, body []byte) (bool, error) {
	if e.rmqSink != nil {
		mqErr := e.deliverViaRocketMQ(ctx, payload, body)
		if mqErr == nil {
			return false, nil
		}
		if e.endpoint == "" {
			return isRetryableAnyTokenRocketMQError(mqErr), mqErr
		}
		slog.Warn("anytoken rocketmq trace delivery failed, falling back to http bridge", "trace_id", payload.TraceID, "error", mqErr)
	}
	if e.endpoint == "" {
		return false, errors.New("no anytoken trace sink configured")
	}
	return e.deliverViaHTTP(ctx, payload, body)
}

func isRetryableAnyTokenRocketMQError(err error) bool {
	if errors.Is(err, context.Canceled) {
		return false
	}
	return errors.Is(err, errRocketMQFastFail) || errors.Is(err, errRocketMQStarting) || !isNonRetryableRocketMQError(err)
}

func (e *anyTokenTraceEmitter) scheduleRetry(job *anyTokenTraceRetry, cause error) {
	backoffs := e.retryBackoffs
	if job.failures > len(backoffs) {
		slog.Warn("anytoken trace delivery failed, retries exhausted", "trace_id", job.payload.TraceID, "attempts", job.failures, "error", cause)
		return
	}
	delay := backoffs[job.failures-1]
	var retryAfter *anyTokenTraceRetryAfterError
	if errors.As(cause, &retryAfter) && retryAfter.after > 0 {
		delay = retryAfter.after
	}
	e.retryMu.Lock()
	defer e.retryMu.Unlock()
	if e.stopping {
		slog.Warn("anytoken trace delivery failed during shutdown, dropping", "trace_id", job.payload.TraceID, "attempts", job.failures, "error", cause)
		return
	}
	e.retryTimers[job] = time.AfterFunc(delay, func() {
		e.retryMu.Lock()
		delete(e.retryTimers, job)
		e.retryMu.Unlock()
		e.enqueueRetry(job)
	})
}

func (e *anyTokenTraceEmitter) enqueueRetry(job *anyTokenTraceRetry) {
	select {
	case e.retryCh <- job:
	default:
		slog.Warn("anytoken trace retry queue full, dropping trace", "trace_id", job.payload.TraceID, "attempts", job.failures)
	}
}

// flushPendingRetries hands every retry still waiting on its backoff timer to the workers,
// so shutdown makes one last delivery attempt instead of silently losing them.
func (e *anyTokenTraceEmitter) flushPendingRetries() {
	e.retryMu.Lock()
	e.stopping = true
	pending := make([]*anyTokenTraceRetry, 0, len(e.retryTimers))
	for job, timer := range e.retryTimers {
		if timer.Stop() {
			pending = append(pending, job)
		}
		delete(e.retryTimers, job)
	}
	e.retryMu.Unlock()
	for _, job := range pending {
		e.enqueueRetry(job)
	}
}

func (e *anyTokenTraceEmitter) deliverViaRocketMQ(ctx context.Context, payload AnyTokenTracePayload, body []byte) error {
	// With an HTTP fallback, ride out one brief broker hiccup before falling back.
	// RocketMQ-only mode relies on background retries instead of blocking the worker.
	backoffs := []time.Duration{0}
	if e.endpoint != "" {
		backoffs = []time.Duration{0, 250 * time.Millisecond}
	}
	var lastErr error
	for _, wait := range backoffs {
		if wait > 0 && !anyTokenSleepWithContext(ctx, wait) {
			return ctx.Err()
		}
		err := e.rmqSink.Send(ctx, payload, body)
		if err == nil {
			return nil
		}
		lastErr = err
		// Fall back to HTTP immediately while the producer is cold-starting or cooling down.
		if errors.Is(err, errRocketMQStarting) || isNonRetryableRocketMQError(err) {
			return err
		}
	}
	return lastErr
}

// deliverViaHTTP makes one POST to the bridge, bounded by a 5s timeout. 429, 5xx and
// network errors are retryable; a 429 carries the bridge's Retry-After delay.
func (e *anyTokenTraceEmitter) deliverViaHTTP(parentCtx context.Context, payload AnyTokenTracePayload, body []byte) (bool, error) {
	ctx, cancel := context.WithTimeout(parentCtx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.endpoint, bytes.NewReader(body))
	if err != nil {
		return false, fmt.Errorf("build trace request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if e.token != "" {
		req.Header.Set(anyTokenBridgeHeader, e.token)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return parentCtx.Err() == nil, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return false, nil
	}
	statusErr := fmt.Errorf("trace bridge returned status %d for %s", resp.StatusCode, payload.TraceID)
	if resp.StatusCode == http.StatusTooManyRequests {
		// Honor the control plane's ingest backpressure; without a usable header the
		// regular backoff applies.
		return true, &anyTokenTraceRetryAfterError{err: statusErr, after: parseAnyTokenTraceRetryAfter(resp.Header.Get("Retry-After"))}
	}
	return resp.StatusCode >= 500, statusErr
}

func anyTokenSleepWithContext(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}
