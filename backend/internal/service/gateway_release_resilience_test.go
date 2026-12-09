package service

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/gin-gonic/gin"
)

func TestGatewayResilience_CountTokensGuardWritesError(t *testing.T) {
	acc := &Account{ID: 1, Platform: PlatformAnthropic, Type: AccountTypeSetupToken, Credentials: map[string]any{"access_token": "fixture"}}
	svc := &GatewayService{cfg: &config.Config{}, httpUpstream: canaryUpstreamFunc(func(*http.Request, string, int64) (*http.Response, error) {
		return nil, &EgressGeoBlockedError{AccountID: 1}
	})}
	body := []byte(`{"model":"claude-sonnet-4-6","messages":[{"role":"user","content":"hi"}]}`)
	parsed := &ParsedRequest{Body: NewRequestBodyRef(body), Model: "claude-sonnet-4-6"}
	rec := httptest.NewRecorder()
	var forwardErr error
	router := gin.New()
	router.POST("/v1/messages/count_tokens", func(c *gin.Context) {
		forwardErr = svc.ForwardCountTokens(c.Request.Context(), c, acc, parsed)
	})
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/messages/count_tokens", nil))
	var failure *UpstreamFailoverError
	if !errors.As(forwardErr, &failure) {
		t.Fatalf("unexpected service result: %v", forwardErr)
	}
	if rec.Code != http.StatusServiceUnavailable || rec.Body.Len() == 0 || rec.Header().Get("X-Should-Retry") != "false" {
		t.Errorf("service status=%d, HTTP status=%d, body bytes=%d", failure.StatusCode, rec.Code, rec.Body.Len())
	}
}

func TestGatewayResilience_TraceOutageShortDeadline(t *testing.T) {
	t.Setenv(egressCanaryDisableEnv, "")
	var businessCalls atomic.Int32
	release := make(chan struct{})
	defer close(release)
	upstream := canaryUpstreamFunc(func(r *http.Request, _ string, _ int64) (*http.Response, error) {
		if r.URL.Path == "/cdn-cgi/trace" {
			select {
			case <-release:
			case <-r.Context().Done():
			}
			return nil, context.DeadlineExceeded
		}
		businessCalls.Add(1)
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
	})
	svc := &GatewayService{httpUpstream: upstream, egressCanary: newAnthropicEgressCanary()}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, claudeAPIURL, nil)
	acc := &Account{ID: 1, Platform: PlatformAnthropic, Type: AccountTypeOAuth}
	_, err := svc.sendAnthropicRequest(req, "http://proxy.invalid", acc, nil)
	if err != nil || businessCalls.Load() != 1 {
		t.Errorf("client error=%v; business sends=%d", err, businessCalls.Load())
	}
}

func TestGatewayResilience_OverloadMaximum(t *testing.T) {
	rate := &RateLimitService{overloadJitterFn: func() float64 { return .99 }}
	limit := 10 * time.Minute
	var cooldown time.Duration
	for n := 0; n < 6; n++ {
		cooldown, _ = rate.nextOverload529Cooldown(1, "opus", limit, time.Now())
	}
	if cooldown > limit {
		t.Errorf("configured limit=%v; actual cooldown=%v", limit, cooldown)
	}
}

func TestGatewayResilience_TwoWorkersMaintainCooldown(t *testing.T) {
	repo := &resilienceAccountRepoStub{}
	worker := func() *RateLimitService {
		svc := NewRateLimitService(repo, nil, &config.Config{}, nil, nil)
		svc.overloadJitterFn = func() float64 { return .5 }
		return svc
	}
	a, b := worker(), worker()
	acc := &Account{ID: 1, Platform: PlatformAnthropic, Type: AccountTypeAPIKey}
	other := *acc
	report := func(svc *RateLimitService, snapshot *Account) time.Time {
		svc.handle529ForModel(context.Background(), snapshot, "claude-opus-4-6")
		return repo.modelRateLimits[1]["anthropic:overload:opus"]
	}
	report(a, acc)
	second := report(a, acc)
	third := report(b, &other)
	if third.Before(second) {
		t.Errorf("worker A stored ~%vs; worker B replaced it with ~%vs", time.Until(second).Round(time.Second).Seconds(), time.Until(third).Round(time.Second).Seconds())
	}
}

func TestGatewayResilience_StreamOverloadStreak(t *testing.T) {
	repo := &resilienceAccountRepoStub{}
	cfg := &config.Config{Gateway: config.GatewayConfig{MaxLineSize: defaultMaxLineSize}}
	svc := &GatewayService{cfg: cfg, rateLimitService: NewRateLimitService(repo, nil, cfg, nil, nil), responseHeaderFilter: compileResponseHeaderFilter(cfg), deferredService: &DeferredService{}}
	svc.rateLimitService.overloadJitterFn = func() float64 { return .5 }
	svc.httpUpstream = canaryUpstreamFunc(func(*http.Request, string, int64) (*http.Response, error) {
		const frame = "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"Overloaded\"}}\n\n"
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(frame))}, nil
	})
	acc := newAnthropicOAuthAccountForPartialUsageTest()
	for i := 0; i < 2; i++ {
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
		body := []byte(`{"model":"claude-sonnet-4-6","stream":true,"messages":[{"role":"user","content":"hi"}]}`)
		parsed, err := ParseGatewayRequest(NewRequestBodyRef(body), PlatformAnthropic)
		if err != nil {
			t.Fatal(err)
		}
		_, err = svc.Forward(context.Background(), c, acc, parsed)
		var failure *UpstreamFailoverError
		if !errors.As(err, &failure) || failure.StatusCode != 529 {
			t.Fatalf("unexpected result: %v", err)
		}
	}
	remaining := time.Until(repo.modelRateLimits[acc.ID]["anthropic:overload:sonnet"]).Round(time.Second)
	if remaining != time.Minute {
		t.Errorf("second consecutive SSE overload cooled for %v, expected 1m", remaining)
	}
}

func TestGatewayResilience_DeterministicRefusalStopsFirstAttempt(t *testing.T) {
	cfg := &config.Config{Gateway: config.GatewayConfig{MaxLineSize: defaultMaxLineSize}}
	repo := &resilienceAccountRepoStub{}
	var sends atomic.Int32
	svc := &GatewayService{cfg: cfg, rateLimitService: NewRateLimitService(repo, nil, cfg, nil, nil), responseHeaderFilter: compileResponseHeaderFilter(cfg), deferredService: &DeferredService{}}
	svc.httpUpstream = canaryUpstreamFunc(func(*http.Request, string, int64) (*http.Response, error) {
		sends.Add(1)
		return &http.Response{StatusCode: 403, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"type":"error","error":{"type":"permission_error","message":"Output blocked by content filtering policy"}}`))}, nil
	})
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	body := []byte(`{"model":"claude-sonnet-4-6","messages":[{"role":"user","content":"hi"}]}`)
	parsed, err := ParseGatewayRequest(NewRequestBodyRef(body), PlatformAnthropic)
	if err != nil {
		t.Fatal(err)
	}
	acc := newAnthropicOAuthAccountForPartialUsageTest()
	_, err = svc.Forward(context.Background(), c, acc, parsed)
	var failure *UpstreamFailoverError
	if !errors.As(err, &failure) || failure.StatusCode != 403 {
		t.Fatalf("unexpected result: %v", err)
	}
	if sends.Load() != 1 {
		t.Errorf("one deterministic upstream refusal produced %d sends to the same mock", sends.Load())
	}
	if failure.RetryableOnSameAccount {
		t.Errorf("deterministic refusal must not be retryable on same account")
	}
	if repo.setErrorCalls != 0 {
		t.Errorf("deterministic refusal must not permanently disable account, setErrorCalls=%d", repo.setErrorCalls)
	}
	if rawEvents, exists := c.Get(OpsUpstreamErrorsKey); !exists || len(rawEvents.([]*OpsUpstreamErrorEvent)) == 0 {
		t.Errorf("deterministic refusal must still record ops upstream error event")
	}
}

func TestGatewayResilience_ModerateLatencyGeoBlockStillBlockedBeforeDispatch(t *testing.T) {
	t.Setenv(egressCanaryDisableEnv, "")
	var businessCalls atomic.Int32
	upstream := canaryUpstreamFunc(func(r *http.Request, _ string, _ int64) (*http.Response, error) {
		if r.URL.Path == "/cdn-cgi/trace" {
			// Simulate realistic cross-ocean residential proxy RTT (400ms).
			time.Sleep(400 * time.Millisecond)
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader("fl=1\nh=api.anthropic.com\nip=1.2.3.4\nloc=HK\ncolo=HKG\n")),
			}, nil
		}
		businessCalls.Add(1)
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
	})
	svc := &GatewayService{httpUpstream: upstream, egressCanary: newAnthropicEgressCanary()}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, claudeAPIURL, nil)
	acc := &Account{ID: 8, Platform: PlatformAnthropic, Type: AccountTypeOAuth}
	_, err := svc.sendAnthropicRequest(req, "http://slow-hk-proxy.invalid:8080", acc, nil)
	var geoErr *EgressGeoBlockedError
	if !errors.As(err, &geoErr) || geoErr.Country != "HK" {
		t.Fatalf("expected HK geo block before dispatch on 400ms probe, got err=%v", err)
	}
	if businessCalls.Load() != 0 {
		t.Fatalf("OAuth token leaked to drifted HK proxy: businessCalls=%d", businessCalls.Load())
	}
}

func TestGatewayResilience_DiagnosticOutagePreservesKnownDenial(t *testing.T) {
	c := newAnthropicEgressCanary()
	const proxy = "http://test.invalid"
	c.entries[proxy] = &egressCanaryEntry{verdict: egressVerdictBlocked, expiresAt: time.Now().Add(-time.Minute)}
	release := make(chan struct{})
	finished := make(chan struct{})
	upstream := canaryUpstreamFunc(func(_ *http.Request, _ string, _ int64) (*http.Response, error) {
		<-release
		close(finished)
		return nil, context.DeadlineExceeded
	})
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	acc := &Account{ID: 7}
	var denied *EgressGeoBlockedError
	err := c.check(ctx, upstream, proxy, acc, nil)
	close(release)
	<-finished
	if !errors.As(err, &denied) || denied.AccountID != acc.ID {
		t.Fatalf("known denial lost while waiting: %v", err)
	}
	// A second caller sees the same result after the diagnostic failure.
	if err := c.check(context.Background(), upstream, proxy, acc, nil); !errors.As(err, &denied) {
		t.Fatalf("known denial lost after probe failure: %v", err)
	}
}

type canceledCheckOverloadCache struct {
	TempUnschedCache
	streak int
	clears int
}

func (c *canceledCheckOverloadCache) IncrementOverloadStreak(ctx context.Context, _ int64, _ string, _ []time.Duration) (int, error) {
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	c.streak++
	return c.streak, nil
}

func (c *canceledCheckOverloadCache) ClearOverloadStreak(ctx context.Context, _ int64, _ string) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	c.streak = 0
	c.clears++
	return nil
}

func TestGatewayResilience_CanceledCtxStillUpdatesAndResetsOverloadStreak(t *testing.T) {
	cache := &canceledCheckOverloadCache{}
	svc := NewRateLimitService(&resilienceAccountRepoStub{}, nil, &config.Config{}, nil, cache)
	svc.overloadJitterFn = func() float64 { return 0.5 }

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	d1, s1 := svc.overloadCooldown(canceledCtx, 9, "anthropic:overload:opus", 10*time.Minute, time.Now())
	if s1 != 1 || d1 != 30*time.Second {
		t.Fatalf("expected streak=1 cooldown=30s despite canceled caller ctx, got streak=%d cooldown=%v", s1, d1)
	}
	d2, s2 := svc.overloadCooldown(canceledCtx, 9, "anthropic:overload:opus", 10*time.Minute, time.Now())
	if s2 != 2 || d2 != time.Minute {
		t.Fatalf("expected streak=2 cooldown=1m despite canceled caller ctx, got streak=%d cooldown=%v", s2, d2)
	}
	svc.resetCompletedOverload(canceledCtx, 9, "claude-opus-5-5")
	if cache.clears != 1 || cache.streak != 0 {
		t.Fatalf("expected canceled ctx reset to still clear shared streak, clears=%d streak=%d", cache.clears, cache.streak)
	}
}
