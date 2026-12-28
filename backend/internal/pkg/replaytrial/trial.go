// Package replaytrial captures a time-limited, server-only diagnostic replay.
package replaytrial

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
)

const configFile = "/run/anytoken-replay/trial.json"
const keep = time.Hour
const bodyLimit = 2 << 20
const replyLimit = 512 << 10
const slots = 12

type settings struct {
	Start int64  `json:"start"`
	Key   []byte `json:"key"`
}

type capture struct {
	mu                     sync.Mutex
	finished               bool
	Trace                  string         `json:"trace_id"`
	User                   int64          `json:"tenant_user_id"`
	Route                  string         `json:"route"`
	Start                  time.Time      `json:"started_at"`
	Status                 int            `json:"status"`
	RequestBytes           int            `json:"request_bytes"`
	ResponseBytes          int            `json:"response_bytes"`
	Stream                 bool           `json:"stream"`
	Interrupted            bool           `json:"interrupted"`
	Partial                bool           `json:"response_partial"`
	Request                any            `json:"request"`
	Response               any            `json:"response"`
	ForwardObserved        bool           `json:"forward_observed"`
	ForwardChanged         map[string]any `json:"forward_changed,omitempty"`
	ForwardRemoved         []string       `json:"forward_removed,omitempty"`
	input, output, forward []byte
	generation             string
	deadline               time.Time
	upstreamID             string
	upstreamMs, totalMs    int64
}

type Trial struct {
	rolling                         bool
	slsMode                         string
	putReplay                       func(time.Time, map[string]string) error
	generation                      atomic.Pointer[string]
	start, stop                     time.Time
	prefix                          string
	aead                            cipher.AEAD
	save                            func(context.Context, *capture, []byte) (bool, error)
	permits                         chan struct{}
	queue                           chan *capture
	recorded, busy, limited, failed atomic.Uint64
	partial, bodyTooLarge           atomic.Uint64
}

// Arm enables dynamic activation only on selected ingress processes. Operators
// publish the same timestamp after all nodes have drained and passed readiness.
func Arm(client *redis.Client) func() *Trial {
	if _, err := os.Stat(rollingConfig); err == nil {
		return armRolling()
	}
	if _, err := os.Stat("/run/anytoken-replay/armed"); err != nil || client == nil {
		return nil
	}
	var active atomic.Pointer[Trial]
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		timeout := time.NewTimer(30 * time.Minute)
		defer timeout.Stop()
		for {
			if _, err := os.Stat(configFile); err == nil {
				active.Store(load(client))
				return
			}
			select {
			case <-timeout.C:
				return
			case <-ticker.C:
			}
		}
	}()
	return active.Load
}
func load(client *redis.Client) *Trial {
	data, err := os.ReadFile(configFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	var cfg settings
	if err != nil || json.Unmarshal(data, &cfg) != nil || len(cfg.Key) != 32 || client == nil {
		slog.Warn("replay trial disabled: invalid configuration")
		return nil
	}
	start := time.Unix(cfg.Start, 0)
	if !time.Now().Before(start.Add(keep)) || start.After(time.Now().Add(keep)) {
		return nil
	}
	block, err := aes.NewCipher(cfg.Key)
	if err != nil {
		return nil
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil
	}
	t := &Trial{start: start, stop: start.Add(keep), prefix: "{anytoken:replay:" + strconv.FormatInt(cfg.Start, 10) + "}:", aead: aead, permits: make(chan struct{}, slots), queue: make(chan *capture, slots)}
	// A separate connection pool prevents slow diagnostics from occupying business connections.
	opts := *client.Options()
	opts.PoolSize = 1
	opts.MinIdleConns = 0
	opts.MaxActiveConns = 1
	opts.MaxRetries = -1
	opts.DialTimeout = 300 * time.Millisecond
	opts.ReadTimeout = 500 * time.Millisecond
	opts.WriteTimeout = 500 * time.Millisecond
	opts.PoolTimeout = 100 * time.Millisecond
	opts.ContextTimeoutEnabled = true
	sink := redis.NewClient(&opts)
	t.save = t.redisStore(sink)
	go func() { defer sink.Close(); t.work() }()
	return t
}

func (t *Trial) Active() bool {
	if t == nil {
		return false
	}
	if t.rolling {
		return t.generation.Load() != nil
	}
	now := time.Now()
	return !now.Before(t.start) && now.Before(t.stop)
}

type replyWriter struct {
	gin.ResponseWriter
	rec      *capture
	deadline time.Time
}

func (w *replyWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *replyWriter) remaining(n int, err error) int {
	if w.rec.finished {
		return 0
	}
	r := w.rec
	r.ResponseBytes += n
	if err != nil {
		r.Interrupted = true
	}
	if r.Partial {
		return 0
	}
	if !time.Now().Before(w.deadline) {
		r.Partial = true
		return 0
	}
	take := min(n, replyLimit-len(r.output))
	if take < n {
		r.Partial = true
	}
	return take
}
func (w *replyWriter) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	w.rec.mu.Lock()
	defer w.rec.mu.Unlock()
	k := w.remaining(n, err)
	if k > 0 {
		w.rec.output = append(w.rec.output, p[:k]...)
	}
	return n, err
}
func (w *replyWriter) WriteString(s string) (int, error) {
	n, err := w.ResponseWriter.WriteString(s)
	w.rec.mu.Lock()
	defer w.rec.mu.Unlock()
	k := w.remaining(n, err)
	if k > 0 {
		w.rec.output = append(w.rec.output, s[:k]...)
	}
	return n, err
}

func (t *Trial) Observe(c *gin.Context, body []byte, trace string, start time.Time, user int64) func() {
	if !t.Active() || (!t.rolling && (start.Before(t.start) || !start.Before(t.stop))) || c.Request.Method != http.MethodPost {
		return nil
	}
	var generation string
	if t.rolling {
		g := t.generation.Load()
		if g == nil {
			return nil
		}
		generation = *g
	}
	select {
	case t.permits <- struct{}{}:
	default:
		t.busy.Add(1)
		return nil
	}
	r := &capture{generation: generation, Trace: trace, User: user, Route: c.FullPath(), Start: start.UTC(), RequestBytes: len(body)}
	if t.rolling && len(body) > bodyLimit {
		t.bodyTooLarge.Add(1)
	}
	if len(body) <= bodyLimit && !strings.HasPrefix(c.ContentType(), "multipart/") {
		r.input = bytes.Clone(body)
	}
	orig := c.Writer
	deadline := start.Add(keep)
	if !t.rolling {
		deadline = minTime(deadline, t.stop)
	}
	w := &replyWriter{ResponseWriter: orig, rec: r, deadline: deadline}
	c.Writer = w
	r.deadline = w.deadline
	var clock *attemptClock
	if t.rolling {
		clock = new(attemptClock)
		c.Request = c.Request.WithContext(withAttemptClock(c.Request.Context(), clock))
	} else {
		c.Set(forwardKey, r)
	}
	return func() {
		if clock != nil {
			if last := clock.last.Load(); last != nil {
				r.upstreamMs = last.Load()
			}
			r.totalMs = max(1, time.Since(start).Milliseconds())
		}
		c.Writer = orig
		c.Set(forwardKey, (*capture)(nil))
		r.mu.Lock()
		r.finished = true
		r.Status = w.Status()
		r.Stream = strings.HasPrefix(w.Header().Get("Content-Type"), "text/event-stream")
		r.Interrupted = r.Interrupted || c.Request.Context().Err() != nil
		r.upstreamID = w.Header().Get("request-id")
		if r.upstreamID == "" {
			r.upstreamID = w.Header().Get("x-request-id")
		}
		r.mu.Unlock()
		if !time.Now().Before(start.Add(keep)) {
			<-t.permits
			return
		}
		// Every queued or active record owns a permit, so this send always has room.
		select {
		case t.queue <- r:
		default:
			<-t.permits
			t.busy.Add(1)
		}
	}
}
func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func (t *Trial) work() {
	timer := time.NewTimer(time.Until(t.stop.Add(keep)))
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	defer timer.Stop()
	defer func() { t.aead = nil }()
	report := func() {
		slog.Info("gateway replay trial counters", "start", t.start.Unix(), "stop", t.stop.Unix(), "saved", t.recorded.Load(), "busy", t.busy.Load(), "budget", t.limited.Load(), "failed", t.failed.Load())
	}
	for {
		select {
		case <-timer.C:
			report()
			return
		case <-tick.C:
			report()
		case r := <-t.queue:
			if time.Now().Before(r.Start.Add(keep)) {
				t.store(r)
			}
			<-t.permits
		}
	}
}

func (t *Trial) store(r *capture) {
	buf, err := encode(r)
	if err != nil {
		t.failed.Add(1)
		return
	}
	sealed := t.aead.Seal(nil, nil, buf, []byte(t.prefix+r.Trace))
	ctx, cancel := context.WithTimeout(context.Background(), 750*time.Millisecond)
	defer cancel()
	stored, err := t.save(ctx, r, sealed)
	if err != nil {
		t.failed.Add(1)
	} else if !stored {
		t.limited.Add(1)
	} else {
		t.recorded.Add(1)
	}
}

const forwardKey = "anytoken.replay.forward"

func ObserveForward(c *gin.Context, body []byte) {
	if c == nil {
		return
	}
	v, ok := c.Get(forwardKey)
	if !ok {
		return
	}
	r, _ := v.(*capture)
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.finished || !time.Now().Before(r.deadline) {
		return
	}
	r.ForwardObserved = len(body) <= bodyLimit
	r.forward = nil
	if r.ForwardObserved {
		r.forward = bytes.Clone(body)
	}
}
