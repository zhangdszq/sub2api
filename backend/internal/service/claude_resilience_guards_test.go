package service

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/pkg/tlsfingerprint"
	"github.com/stretchr/testify/require"
)

type canaryUpstreamFunc func(req *http.Request, proxyURL string, accountID int64) (*http.Response, error)

func (f canaryUpstreamFunc) Do(req *http.Request, proxyURL string, accountID int64, _ int) (*http.Response, error) {
	return f(req, proxyURL, accountID)
}

func (f canaryUpstreamFunc) DoWithTLS(req *http.Request, proxyURL string, accountID int64, _ int, _ *tlsfingerprint.Profile) (*http.Response, error) {
	return f(req, proxyURL, accountID)
}

type resilienceAccountRepoStub struct {
	AccountRepository
	mu                 sync.Mutex
	accounts           map[int64]*Account
	setErrorCalls      int
	clearErrorCalls    []int64
	tempUnschedCalls   []int64
	clearTempCalls     []int64
	modelRateLimits    map[int64]map[string]time.Time
	overloadGlobalCall int
}

func (r *resilienceAccountRepoStub) GetByID(_ context.Context, id int64) (*Account, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if acc, ok := r.accounts[id]; ok {
		cp := *acc
		return &cp, nil
	}
	return nil, ErrAccountNotFound
}

func (r *resilienceAccountRepoStub) SetError(_ context.Context, id int64, msg string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.setErrorCalls++
	if acc, ok := r.accounts[id]; ok {
		acc.Status = StatusError
		acc.ErrorMessage = msg
	}
	return nil
}

func (r *resilienceAccountRepoStub) ClearError(_ context.Context, id int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.clearErrorCalls = append(r.clearErrorCalls, id)
	if acc, ok := r.accounts[id]; ok {
		acc.Status = StatusActive
		acc.ErrorMessage = ""
	}
	return nil
}

func (r *resilienceAccountRepoStub) SetTempUnschedulable(_ context.Context, id int64, until time.Time, reason string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.tempUnschedCalls = append(r.tempUnschedCalls, id)
	if acc, ok := r.accounts[id]; ok {
		u := until
		acc.TempUnschedulableUntil = &u
		acc.TempUnschedulableReason = reason
	}
	return nil
}

func (r *resilienceAccountRepoStub) ClearTempUnschedulable(_ context.Context, id int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.clearTempCalls = append(r.clearTempCalls, id)
	if acc, ok := r.accounts[id]; ok {
		acc.TempUnschedulableUntil = nil
		acc.TempUnschedulableReason = ""
	}
	return nil
}

func (r *resilienceAccountRepoStub) SetModelRateLimit(_ context.Context, id int64, scope string, resetAt time.Time, _ ...string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.modelRateLimits == nil {
		r.modelRateLimits = map[int64]map[string]time.Time{}
	}
	if r.modelRateLimits[id] == nil {
		r.modelRateLimits[id] = map[string]time.Time{}
	}
	r.modelRateLimits[id][scope] = resetAt
	return nil
}

func (r *resilienceAccountRepoStub) ApplyForbiddenPenalty(_ context.Context, p ForbiddenPenalty) (time.Time, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	a := r.accounts[p.AccountID]
	if a == nil || !a.Schedulable || a.Status != StatusActive {
		return time.Time{}, nil
	}
	a.UpdatedAt = time.Now()
	if p.Until == nil {
		a.Status, a.Schedulable, a.ErrorMessage = StatusError, false, p.Reason
	} else {
		a.TempUnschedulableUntil, a.TempUnschedulableReason = p.Until, p.Reason
	}
	return a.UpdatedAt, nil
}
func (r *resilienceAccountRepoStub) RevertForbiddenPenalty(_ context.Context, p ForbiddenPenalty) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	a := r.accounts[p.AccountID]
	if a == nil || !a.UpdatedAt.Equal(p.Version) {
		return false, nil
	}
	if p.Until == nil {
		if a.Status != StatusError || a.ErrorMessage != p.Reason {
			return false, nil
		}
		a.Status, a.Schedulable, a.ErrorMessage = StatusActive, true, ""
	} else {
		if a.Status != StatusActive || a.TempUnschedulableReason != p.Reason {
			return false, nil
		}
		a.TempUnschedulableUntil, a.TempUnschedulableReason = nil, ""
	}
	return true, nil
}

// Match the production store's atomic maximum with a shared locked map.
func (r *resilienceAccountRepoStub) ExtendOverloadDeadline(_ context.Context, id int64, scope string, until time.Time) (time.Time, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if scope == "" {
		r.overloadGlobalCall++
	}
	if r.modelRateLimits == nil {
		r.modelRateLimits = map[int64]map[string]time.Time{}
	}
	if r.modelRateLimits[id] == nil {
		r.modelRateLimits[id] = map[string]time.Time{}
	}
	if prev := r.modelRateLimits[id][scope]; prev.After(until) {
		return prev, nil
	}
	r.modelRateLimits[id][scope] = until
	return until, nil
}

func (r *resilienceAccountRepoStub) SetOverloaded(_ context.Context, _ int64, _ time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.overloadGlobalCall++
	return nil
}

func TestAnthropicEgressCanary_GeoBlockAndZeroCredentials(t *testing.T) {
	canary := newAnthropicEgressCanary()
	now := time.Date(2026, 12, 9, 18, 0, 0, 0, time.UTC)
	canary.now = func() time.Time { return now }

	var traceCalls, apiCalls atomic.Int32
	var seenAuthOnTrace string

	upstream := canaryUpstreamFunc(func(req *http.Request, proxyURL string, _ int64) (*http.Response, error) {
		if strings.HasSuffix(req.URL.Path, "/cdn-cgi/trace") {
			traceCalls.Add(1)
			seenAuthOnTrace = req.Header.Get("Authorization")
			body := "fl=123f45\nh=api.anthropic.com\nip=1.2.3.4\nts=1796800000\nloc=HK\ncolo=HKG\n"
			if strings.Contains(proxyURL, "us-proxy") {
				body = "fl=123f45\nh=api.anthropic.com\nip=5.6.7.8\nts=1796800000\nloc=US\ncolo=SJC\n"
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
		}
		apiCalls.Add(1)
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"id":"msg_ok"}`))}, nil
	})

	repo := &resilienceAccountRepoStub{
		accounts: map[int64]*Account{
			1: {ID: 1, Name: "acc-hk", Platform: PlatformAnthropic, Type: AccountTypeOAuth, Status: StatusActive, Schedulable: true},
			2: {ID: 2, Name: "acc-us", Platform: PlatformAnthropic, Type: AccountTypeOAuth, Status: StatusActive, Schedulable: true},
		},
	}
	svc := &GatewayService{
		accountRepo:  repo,
		httpUpstream: upstream,
		egressCanary: canary,
	}

	// 1. Drifted HK proxy: blocked locally BEFORE sending OAuth token to /v1/messages!
	hkReq, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, claudeAPIURL, strings.NewReader(`{}`))
	hkReq.Header.Set("Authorization", "Bearer secret-oauth-token")
	resp, err := svc.sendAnthropicRequest(hkReq, "http://user:pass@hk-proxy:8080", repo.accounts[1], nil)
	require.Nil(t, resp)
	var geoErr *EgressGeoBlockedError
	require.ErrorAs(t, err, &geoErr)
	require.Equal(t, "HK", geoErr.Country)
	require.Equal(t, "hk-proxy:8080", geoErr.ProxyHost, "must strip proxy credentials from error")
	require.Empty(t, seenAuthOnTrace, "cdn-cgi/trace probe must carry zero credentials")
	require.Equal(t, int32(0), apiCalls.Load(), "OAuth token must NEVER be sent on blocked geo")
	require.Equal(t, int32(1), traceCalls.Load())

	// Second call within 30s hits blocked cache (0 extra probes, still 0 API calls).
	_, err2 := svc.sendAnthropicRequest(hkReq, "http://user:pass@hk-proxy:8080", repo.accounts[1], nil)
	require.ErrorAs(t, err2, &geoErr)
	require.Equal(t, int32(1), traceCalls.Load())
	require.Equal(t, int32(0), apiCalls.Load())

	// handleUpstreamTransportError holds account 60s (TempUnschedulable, NOT SetError) and fails over.
	failErr := svc.handleUpstreamTransportError(context.Background(), nil, repo.accounts[1], err, OpsUpstreamErrorEvent{})
	var failover *UpstreamFailoverError
	require.ErrorAs(t, failErr, &failover)
	require.Equal(t, egressGeoBlockedReason, failover.Reason)
	require.Equal(t, 0, repo.setErrorCalls, "geo drift must not permanently SetError the account")
	require.Equal(t, []int64{1}, repo.tempUnschedCalls)

	// 2. Healthy US proxy: passes, caches 30s, forwards /v1/messages cleanly.
	usReq, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, claudeAPIURL, strings.NewReader(`{}`))
	usReq.Header.Set("Authorization", "Bearer secret-oauth-token")
	respOK, errOK := svc.sendAnthropicRequest(usReq, "http://us-proxy:8080", repo.accounts[2], nil)
	require.NoError(t, errOK)
	require.Equal(t, http.StatusOK, respOK.StatusCode)
	_ = respOK.Body.Close()
	require.Equal(t, int32(2), traceCalls.Load())
	require.Equal(t, int32(1), apiCalls.Load())

	// Cached US hit within 30s: no extra probe.
	respOK2, errOK2 := svc.sendAnthropicRequest(usReq, "http://us-proxy:8080", repo.accounts[2], nil)
	require.NoError(t, errOK2)
	_ = respOK2.Body.Close()
	require.Equal(t, int32(2), traceCalls.Load())
	require.Equal(t, int32(2), apiCalls.Load())
}

func TestAnthropicEgressCanary_FailOpenAndGlobalCircuitBreakerWhenTraceDown(t *testing.T) {
	canary := newAnthropicEgressCanary()
	now := time.Date(2026, 12, 9, 18, 0, 0, 0, time.UTC)
	canary.now = func() time.Time { return now }

	var traceCalls, apiCalls atomic.Int32
	traceHealthy := atomic.Bool{}

	upstream := canaryUpstreamFunc(func(req *http.Request, _ string, _ int64) (*http.Response, error) {
		if strings.HasSuffix(req.URL.Path, "/cdn-cgi/trace") {
			traceCalls.Add(1)
			if !traceHealthy.Load() {
				return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: io.NopCloser(strings.NewReader("edge unavailable"))}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("fl=123\nh=api.anthropic.com\nip=9.9.9.9\nloc=US\ncolo=SJC\n")),
			}, nil
		}
		apiCalls.Add(1)
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"id":"msg_ok"}`))}, nil
	})

	acc := &Account{ID: 10, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Status: StatusActive, Schedulable: true}
	svc := &GatewayService{httpUpstream: upstream, egressCanary: canary}

	// 3 distinct proxies see cdn-cgi/trace 503 -> ALL fail open (business requests succeed!), and 3rd trips 5m circuit.
	for i := 1; i <= 3; i++ {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, claudeAPIURL, strings.NewReader(`{}`))
		resp, err := svc.sendAnthropicRequest(req, "http://proxy-"+string(rune('0'+i))+":8080", acc, nil)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		_ = resp.Body.Close()
	}
	require.Equal(t, int32(3), traceCalls.Load())
	require.Equal(t, int32(3), apiCalls.Load())

	// 4th proxy while circuit is open: ZERO cdn-cgi/trace calls (0ms latency impact), business request succeeds!
	req4, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, claudeAPIURL, strings.NewReader(`{}`))
	resp4, err4 := svc.sendAnthropicRequest(req4, "http://proxy-4:8080", acc, nil)
	require.NoError(t, err4)
	_ = resp4.Body.Close()
	require.Equal(t, int32(3), traceCalls.Load(), "global circuit breaker must skip cdn-cgi/trace completely")
	require.Equal(t, int32(4), apiCalls.Load())

	// Advance past 5m cooldown and restore cdn-cgi/trace -> half-open probe succeeds and closes circuit.
	now = now.Add(egressCanaryCircuitOpenTTL + time.Second)
	traceHealthy.Store(true)
	req5, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, claudeAPIURL, strings.NewReader(`{}`))
	resp5, err5 := svc.sendAnthropicRequest(req5, "http://proxy-5:8080", acc, nil)
	require.NoError(t, err5)
	_ = resp5.Body.Close()
	require.Equal(t, int32(4), traceCalls.Load())
	require.Equal(t, int32(5), apiCalls.Load())
}

func TestAnthropicEgressCanary_ProxyLocalConnectErrorDoesNotTripGlobalCircuit(t *testing.T) {
	canary := newAnthropicEgressCanary()
	var traceCalls atomic.Int32
	upstream := canaryUpstreamFunc(func(req *http.Request, proxyURL string, _ int64) (*http.Response, error) {
		if strings.HasSuffix(req.URL.Path, "/cdn-cgi/trace") {
			traceCalls.Add(1)
			if strings.Contains(proxyURL, "dead") {
				return nil, errors.New("dial tcp 10.0.0.1:8080: connect: connection refused")
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("fl=1\nh=api.anthropic.com\nip=1.1.1.1\nloc=HK\n")),
			}, nil
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{}`))}, nil
	})
	acc := &Account{ID: 11, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Status: StatusActive, Schedulable: true}

	// 4 dead proxies failing local TCP connect fail open locally, must NOT open global circuit.
	for i := 1; i <= 4; i++ {
		err := canary.check(context.Background(), upstream, "http://dead-"+string(rune('0'+i))+":8080", acc, nil)
		require.NoError(t, err)
	}
	// Another proxy drifting to HK is STILL detected and blocked!
	err := canary.check(context.Background(), upstream, "http://drifted-hk:8080", acc, nil)
	var geoErr *EgressGeoBlockedError
	require.ErrorAs(t, err, &geoErr)
	require.Equal(t, int32(5), traceCalls.Load())
}

func TestAnthropicEgressCanary_SingleflightDedup(t *testing.T) {
	canary := newAnthropicEgressCanary()
	var traceCalls atomic.Int32
	gate := make(chan struct{})
	upstream := canaryUpstreamFunc(func(req *http.Request, _ string, _ int64) (*http.Response, error) {
		traceCalls.Add(1)
		<-gate
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader("fl=1\nh=api.anthropic.com\nip=8.8.8.8\nloc=US\n")),
		}, nil
	})
	acc := &Account{ID: 12, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Status: StatusActive, Schedulable: true}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			require.NoError(t, canary.check(context.Background(), upstream, "http://shared-proxy:8080", acc, nil))
		}()
	}
	time.Sleep(25 * time.Millisecond)
	close(gate)
	wg.Wait()
	require.Equal(t, int32(1), traceCalls.Load(), "concurrent callers on same proxy must share one singleflight probe")
}

func TestAnthropicEgressCanary_SingleflightCallerCancelAndPanicSafety(t *testing.T) {
	canary := newAnthropicEgressCanary()
	started := make(chan struct{})
	release := make(chan struct{})
	upstream := canaryUpstreamFunc(func(req *http.Request, _ string, _ int64) (*http.Response, error) {
		close(started)
		select {
		case <-release:
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("fl=1\nh=api.anthropic.com\nip=1.2.3.4\nloc=HK\n")),
			}, nil
		case <-req.Context().Done():
			return nil, req.Context().Err()
		}
	})

	accA := &Account{ID: 101, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Status: StatusActive, Schedulable: true}
	accB := &Account{ID: 202, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Status: StatusActive, Schedulable: true}

	ctxA, cancelA := context.WithCancel(context.Background())
	errACh := make(chan error, 1)
	go func() {
		errACh <- canary.check(ctxA, upstream, "http://shared-cancel-proxy:8080", accA, nil)
	}()

	<-started
	errBCh := make(chan error, 1)
	go func() {
		errBCh <- canary.check(context.Background(), upstream, "http://shared-cancel-proxy:8080", accB, nil)
	}()
	time.Sleep(15 * time.Millisecond)

	// Caller A cancels early -> must NOT poison caller B's shared probe!
	cancelA()
	require.ErrorIs(t, <-errACh, context.Canceled)

	close(release)
	errB := <-errBCh
	var geoErr *EgressGeoBlockedError
	require.ErrorAs(t, errB, &geoErr)
	require.Equal(t, "HK", geoErr.Country)
	require.Equal(t, int64(202), geoErr.AccountID, "caller B must receive its own account ID on shared verdict")

	// Panic inside upstream probe during half-open must recover cleanly and fail open without sticking halfOpenProbing.
	canary2 := newAnthropicEgressCanary()
	now := time.Date(2026, 12, 9, 18, 0, 0, 0, time.UTC)
	canary2.now = func() time.Time { return now }
	canary2.circuitOpenUntil = now.Add(-time.Second)

	panickingUpstream := canaryUpstreamFunc(func(_ *http.Request, _ string, _ int64) (*http.Response, error) {
		panic("boom")
	})
	require.NoError(t, canary2.check(context.Background(), panickingUpstream, "http://panic-proxy:8080", accA, nil))

	canary2.mu.Lock()
	require.False(t, canary2.halfOpenProbing, "halfOpenProbing must be cleared after probe panic")
	require.Empty(t, canary2.inflight, "inflight map must be cleaned up after probe panic")
	canary2.mu.Unlock()
}

func TestAnthropicEgressCanary_SoftTTLAsyncRefreshZeroTTFTAndHardTTLSyncBlock(t *testing.T) {
	canary := newAnthropicEgressCanary()
	var clockMu sync.Mutex
	now := time.Date(2026, 12, 9, 21, 0, 0, 0, time.UTC)
	canary.now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	var traceCalls atomic.Int32
	var loc atomic.Value
	loc.Store("US")
	refreshStarted := make(chan struct{}, 4)
	refreshGate := make(chan struct{})
	gateActive := atomic.Bool{}

	upstream := canaryUpstreamFunc(func(req *http.Request, _ string, _ int64) (*http.Response, error) {
		traceCalls.Add(1)
		if gateActive.Load() {
			refreshStarted <- struct{}{}
			<-refreshGate
		}
		country := loc.Load().(string)
		body := "fl=1\nh=api.anthropic.com\nip=5.6.7.8\nloc=" + country + "\ncolo=SJC\n"
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
	})

	acc := &Account{ID: 301, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Status: StatusActive, Schedulable: true}
	const proxy = "http://steady-proxy:8080"

	// 1. Cold start: synchronous probe populates OK entry (soft=20s, hard=60s).
	require.NoError(t, canary.check(context.Background(), upstream, proxy, acc, nil))
	require.Equal(t, int32(1), traceCalls.Load())

	// 2. Within soft TTL (15s): pure cache hit, 0 extra probes.
	advance(15 * time.Second)
	require.NoError(t, canary.check(context.Background(), upstream, proxy, acc, nil))
	require.Equal(t, int32(1), traceCalls.Load())

	// 3. Inside [SoftTTL=20s, HardTTL=60s) window (at 25s): MUST return nil immediately (0ms)
	// while triggering a single async background probe that detects drift to HK.
	advance(10 * time.Second) // t=25s
	loc.Store("HK")
	gateActive.Store(true)

	start := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			require.NoError(t, canary.check(context.Background(), upstream, proxy, acc, nil))
		}()
	}
	wg.Wait()
	require.Less(t, time.Since(start), 100*time.Millisecond, "soft-TTL refresh must not block steady-state callers")

	<-refreshStarted
	require.Equal(t, int32(2), traceCalls.Load(), "concurrent callers in soft-TTL window must trigger only one background probe")

	// Let async refresh complete -> cache now holds Blocked(HK), so next call blocks immediately at 0ms.
	close(refreshGate)
	require.Eventually(t, func() bool {
		canary.mu.Lock()
		defer canary.mu.Unlock()
		e := canary.entries[proxy]
		return e != nil && e.verdict == egressVerdictBlocked && len(canary.inflight) == 0
	}, time.Second, 5*time.Millisecond)

	err := canary.check(context.Background(), upstream, proxy, acc, nil)
	var geoErr *EgressGeoBlockedError
	require.ErrorAs(t, err, &geoErr)
	require.Equal(t, "HK", geoErr.Country)
	require.Equal(t, int32(2), traceCalls.Load(), "blocked entry served from cache without extra probe")

	// 4. After blocked TTL expires and proxy recovers to US, then idles past HardTTL (65s) and drifts to HK:
	// hard-TTL expiry MUST block synchronously BEFORE returning.
	gateActive.Store(false)
	loc.Store("US")
	advance(egressCanaryBlockedTTL + time.Second)
	require.NoError(t, canary.check(context.Background(), upstream, proxy, acc, nil))
	require.Equal(t, int32(3), traceCalls.Load())

	loc.Store("HK")
	advance(egressCanaryOKTTL + time.Second) // idle > 60s hard TTL
	errHard := canary.check(context.Background(), upstream, proxy, acc, nil)
	require.ErrorAs(t, errHard, &geoErr)
	require.Equal(t, "HK", geoErr.Country)
	require.Equal(t, int32(4), traceCalls.Load())

	// 5. Soft-TTL window while global circuit breaker is open must NOT spawn background probes.
	loc.Store("US")
	advance(egressCanaryBlockedTTL + time.Second)
	require.NoError(t, canary.check(context.Background(), upstream, proxy, acc, nil))
	require.Equal(t, int32(5), traceCalls.Load())

	canary.mu.Lock()
	canary.circuitOpenUntil = canary.now().Add(egressCanaryCircuitOpenTTL)
	canary.mu.Unlock()

	advance(egressCanaryOKSoftTTL + time.Second) // inside [20s, 60s), circuit open
	require.NoError(t, canary.check(context.Background(), upstream, proxy, acc, nil))
	require.Equal(t, int32(5), traceCalls.Load(), "open circuit breaker must skip background soft-TTL probes")
}

type runtimeBlockerStub struct {
	mu      sync.Mutex
	blocked []int64
	cleared []int64
}

func (r *runtimeBlockerStub) BlockAccountScheduling(account *Account, _ time.Time, _ string) {
	if account == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.blocked = append(r.blocked, account.ID)
}

func (r *runtimeBlockerStub) ClearAccountSchedulingBlock(accountID int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cleared = append(r.cleared, accountID)
}

func TestPoisonForbiddenGuard_NormalizeAndSafeRecovery(t *testing.T) {
	// Identical generic 403s with different request IDs/UUIDs normalize identically.
	s1 := NormalizeForbiddenSignature(http.StatusForbidden, []byte(`{"type":"error","error":{"type":"permission_error","message":"Request not allowed (req_011AAA, 11111111-1111-4111-8111-111111111111)"}}`))
	s2 := NormalizeForbiddenSignature(http.StatusForbidden, []byte(`{"type":"error","error":{"type":"permission_error","message":"request not allowed (req_011BBB, 22222222-2222-4222-8222-222222222222)"}}`))
	require.NotEmpty(t, s1)
	require.Equal(t, s1, s2)

	// Explicit account ban messages must return empty signature (never falsely unforbid banned accounts).
	for _, body := range []string{
		`{"type":"error","error":{"type":"permission_error","message":"Your organization has been disabled."}}`,
		`{"type":"error","error":{"type":"permission_error","message":"OAuth token has been revoked"}}`,
		`{"type":"error","error":{"type":"permission_error","message":"Account has been suspended"}}`,
		`<html><body>403 Forbidden</body></html>`,
	} {
		require.Empty(t, NormalizeForbiddenSignature(http.StatusForbidden, []byte(body)), body)
	}

	ctx := WithForbiddenPenaltyTracking(context.Background())
	repo := &resilienceAccountRepoStub{accounts: map[int64]*Account{}}
	blocker := &runtimeBlockerStub{}
	rl := NewRateLimitService(repo, nil, &config.Config{}, nil, nil)
	rl.runtimeBlocker = blocker
	gw := &GatewayService{rateLimitService: rl}
	for _, id := range []int64{1, 2, 3} {
		acc := &Account{ID: id, Platform: PlatformAnthropic, Status: StatusActive, Schedulable: true}
		repo.accounts[id] = acc
		require.True(t, rl.handle403(ctx, acc, "permission denied", []byte("permission denied")))
		require.Equal(t, StatusError, acc.Status)
	}
	require.Equal(t, []int64{1, 2, 3}, blocker.blocked, "403 penalty must immediately register runtime scheduling block")

	// User intervention and a separately re-armed error must survive recovery.
	repo.accounts[2].Status = StatusDisabled
	repo.accounts[2].UpdatedAt = repo.accounts[2].UpdatedAt.Add(time.Second)
	repo.accounts[3].UpdatedAt = repo.accounts[3].UpdatedAt.Add(time.Second)
	gw.RecoverPoison403Accounts(context.Background(), 1)
	require.Equal(t, StatusError, repo.accounts[1].Status)
	gw.RecoverPoison403Accounts(ctx, 1, 2, 3, 1)
	require.True(t, repo.accounts[1].Schedulable)
	require.Equal(t, StatusActive, repo.accounts[1].Status)
	require.Equal(t, StatusDisabled, repo.accounts[2].Status)
	require.Equal(t, StatusError, repo.accounts[3].Status)
	require.Equal(t, []int64{1}, blocker.cleared, "must clear runtime block ONLY for accounts whose DB CAS revert succeeded")

	// Anthropic HTML 403 must skip permanent SetError.
	acc4 := &Account{ID: 4, Name: "pro-4", Platform: PlatformAnthropic, Type: AccountTypeOAuth, Status: StatusActive}
	repo.accounts[4] = acc4
	disabled := rl.handle403(context.Background(), acc4, "", []byte("<html><title>403 Forbidden</title></html>"))
	require.False(t, disabled)
	require.Equal(t, 0, repo.setErrorCalls)

	// Deterministic content/usage policy 403 must also skip account SetError penalty.
	disabledPolicy := rl.handle403(context.Background(), acc4, "", []byte(`{"type":"error","error":{"type":"permission_error","message":"Output blocked by content filtering policy"}}`))
	require.False(t, disabledPolicy)
	require.Equal(t, 0, repo.setErrorCalls)
}

func TestHandle529_AnthropicModelFamilyIsolationBackoffAndJitter(t *testing.T) {
	repo := &resilienceAccountRepoStub{
		accounts: map[int64]*Account{
			50: {ID: 50, Name: "pro-50", Platform: PlatformAnthropic, Type: AccountTypeOAuth, Status: StatusActive, Schedulable: true},
		},
	}
	svc := NewRateLimitService(repo, nil, &config.Config{}, nil, nil)
	svc.overloadJitterFn = func() float64 { return 0.5 } // 1.0x deterministic first

	acc := repo.accounts[50]

	// 1st Opus 529 -> cools ONLY anthropic:overload:opus for ~30s; Sonnet/Haiku/Fable stay schedulable!
	before := time.Now()
	svc.HandleUpstreamError(context.Background(), acc, 529, http.Header{}, []byte(`{"error":{"type":"overloaded_error"}}`), "claude-opus-5-5")
	require.Equal(t, 0, repo.overloadGlobalCall, "Anthropic 529 with model must NOT globally freeze entire account")
	opusUntil := repo.modelRateLimits[50]["anthropic:overload:opus"]
	require.WithinDuration(t, before.Add(30*time.Second), opusUntil, 2*time.Second)

	require.False(t, acc.IsSchedulableForModel("claude-opus-5-5"), "same Opus family must be cooled down")
	require.False(t, acc.IsSchedulableForModel("claude-opus-4-6"), "other Opus variants in same family share cooldown")
	require.True(t, acc.IsSchedulableForModel("claude-sonnet-5-5"), "Sonnet must remain schedulable during Opus 529")
	require.True(t, acc.IsSchedulableForModel("claude-haiku-5-5"), "Haiku must remain schedulable during Opus 529")
	require.True(t, acc.IsSchedulableForModel("claude-fable-5-2"), "Fable must remain schedulable during Opus 529")

	// 2nd consecutive Opus 529 escalates to 1m, 3rd to 2m.
	before2 := time.Now()
	svc.HandleUpstreamError(context.Background(), acc, 529, http.Header{}, nil, "claude-opus-5-5")
	require.WithinDuration(t, before2.Add(1*time.Minute), repo.modelRateLimits[50]["anthropic:overload:opus"], 2*time.Second)

	// Jitter bounds check: r=0.0 -> 0.8x (96s for 2m step), r=1.0 -> 1.2x (360s for 5m step).
	svc.overloadJitterFn = func() float64 { return 0.0 }
	before3 := time.Now()
	svc.HandleUpstreamError(context.Background(), acc, 529, http.Header{}, nil, "claude-opus-5-5")
	require.WithinDuration(t, before3.Add(96*time.Second), repo.modelRateLimits[50]["anthropic:overload:opus"], 2*time.Second)

	svc.overloadJitterFn = func() float64 { return 1.0 }
	before4 := time.Now()
	svc.HandleUpstreamError(context.Background(), acc, 529, http.Header{}, nil, "claude-opus-5-5")
	require.WithinDuration(t, before4.Add(6*time.Minute), repo.modelRateLimits[50]["anthropic:overload:opus"], 2*time.Second)

	// 2xx success resets Opus streak back to 30s.
	svc.overloadJitterFn = func() float64 { return 0.5 }
	svc.ResetOverloadStreak(50, "claude-opus-5-5")
	delete(repo.modelRateLimits[50], "anthropic:overload:opus") // prior cooling window has expired
	beforeReset := time.Now()
	svc.HandleUpstreamError(context.Background(), acc, 529, http.Header{}, nil, "claude-opus-5-5")
	require.WithinDuration(t, beforeReset.Add(30*time.Second), repo.modelRateLimits[50]["anthropic:overload:opus"], 2*time.Second)
}
