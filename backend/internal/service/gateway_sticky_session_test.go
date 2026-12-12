//go:build unit

package service

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/stretchr/testify/require"
)

func TestStickyCompactionLifetime(t *testing.T) {
	const usageJSON = `{"input_tokens":11,"output_tokens":3,"cache_creation_input_tokens":4096,"cache_creation":{"ephemeral_1h_input_tokens":4096},"iterations":[{"type":"compaction","input_tokens":5,"output_tokens":1},{"type":"message","input_tokens":11,"output_tokens":3,"cache_creation_input_tokens":4096}]}`
	const message = `{"id":"msg_test","type":"message","role":"assistant","model":"model","content":[],"usage":` + usageJSON + "}"
	for _, wire := range []string{"JSON", "SSE"} {
		t.Run(wire, func(t *testing.T) {
			_, c, _ := protocolResponseContext(t)
			ctx := context.Background()
			c.Request = c.Request.WithContext(ctx)
			svc := &GatewayService{cfg: &config.Config{}, rateLimitService: &RateLimitService{}}
			account := &Account{ID: 2, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Extra: map[string]any{"sticky_session_ttl_minutes": 12, "cache_ttl_override_enabled": true, "cache_ttl_override_target": "5m"}}
			resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}}
			var usage *ClaudeUsage
			if wire == "SSE" {
				body := "event: message_start\ndata: " + `{"type":"message_start","message":` + message + "}\n\nevent: message_stop\ndata: " + `{"type":"message_stop"}` + "\n\n"
				resp.Body = io.NopCloser(strings.NewReader(body))
				resp.Header.Set("Content-Type", "text/event-stream")
				result, err := svc.handleStreamingResponse(ctx, resp, c, account, time.Now(), "model", "model", false)
				require.NoError(t, err)
				require.NotNil(t, result)
				usage = result.usage
			} else {
				resp.Body = io.NopCloser(strings.NewReader(message))
				resp.Header.Set("Content-Type", "application/json")
				result, err := svc.handleNonStreamingResponse(ctx, resp, c, account, "model", "model")
				require.NoError(t, err)
				usage = result
			}
			require.NotNil(t, usage)
			require.Equal(t, 4096, usage.CacheCreationInputTokens)
			ttl, _, _ := ResolveEffectiveStickyTTL(account, usage, nil, time.Now())
			t.Logf("wire=%s explicit1h=4096 observed1h=%d ttl=%s", wire, usage.EffectiveUpstreamCacheCreation1hTokens(), ttl)
			require.Equal(t, 65*time.Minute, ttl)
		})
	}
}

func TestStickyBackSwitchWithAndWithoutBatch(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		f := newLoadAwareRestrictionFixture(t, false, map[string]int64{"session": 2}, nil)
		c := newStickyMetaTestCache(f.cache)
		f.svc.cache = c
		accounts := f.svc.accountRepo.(*mockAccountRepoForPlatform).accounts
		for i, tier := range []string{"PRO", "MAX"} {
			accounts[i].Priority = (i + 1) * 10
			accounts[i].Credentials = nil
			accounts[i].AccountGroups = []AccountGroup{{GroupID: f.groupID}}
			accounts[i].Extra = map[string]any{"anytoken_dual_pool_enabled": true, "anytoken_pool_tier": tier}
		}
		f.concurrencyCache.loadMap = map[int64]*AccountLoadInfo{1: {AccountID: 1}, 2: {AccountID: 2}}
		f.svc.cfg.Gateway.Scheduling.LoadBatchEnabled = enabled
		c.metas["session"] = &StickySessionMeta{AccountID: 2, StandIn: true, LastActiveUnix: time.Now().Add(-6 * time.Minute).Unix(), CacheTTLSeconds: 300, LastCacheTokens: 3000}
		ctx := WithStickyRequestContext(f.ctx, StickyRequestContext{AllowStandInBackSwitch: true})
		s, err := f.svc.SelectAccountWithLoadAwareness(ctx, &f.groupID, "session", "claude-sonnet-4-6", nil, "", 0)
		require.NoError(t, err)
		require.True(t, s.StandInBackSwitched)
		require.Equal(t, int64(1), s.Account.ID)
		if s.ReleaseFunc != nil {
			s.ReleaseFunc()
		}
	}
}

func TestStickyCacheEvidence(t *testing.T) {
	const key = "one-session"
	ctx := context.Background()
	c := newStickyMetaTestCache(&mockGatewayCacheForPlatform{sessionBindings: map[string]int64{key: 2}})
	svc := &GatewayService{cache: c}
	maxAccount := &Account{ID: 2, Extra: map[string]any{"sticky_session_ttl_minutes": 12, "anytoken_dual_pool_enabled": true, "anytoken_pool_tier": "MAX"}}
	require.NoError(t, svc.BindStickySessionAfterForward(ctx, nil, key, maxAccount, nil, &ClaudeUsage{CacheCreation1hTokens: 4096}, true, true))
	c.metas[key].LastActiveUnix = time.Now().Add(-time.Minute).Unix()
	until := c.metas[key].Cache1hUntilUnix - 60
	c.metas[key].Cache1hUntilUnix = until
	// A separate, uncached request with the same client session does not evict the original prefix.
	require.NoError(t, svc.BindStickySessionAfterForward(ctx, nil, key, maxAccount, nil, &ClaudeUsage{InputTokens: 4, OutputTokens: 1}, false, true))
	t.Logf("binding=%s recordedCacheTTL=%ds", c.lastTTL, c.metas[key].CacheTTLSeconds)
	require.GreaterOrEqual(t, c.lastTTL, 63*time.Minute)
	require.Less(t, c.lastTTL, 65*time.Minute)
	require.Equal(t, until, c.metas[key].Cache1hUntilUnix)
	require.True(t, c.metas[key].StandIn)
	eligible, _ := ShouldBackSwitchStandIn(c.metas[key], 2, time.Now())
	require.False(t, eligible)
	eligible, _ = ShouldBackSwitchStandIn(c.metas[key], 2, time.Unix(until+1, 0))
	require.True(t, eligible)
	short, _ := stickyTurn(maxAccount, &ClaudeUsage{CacheReadInputTokens: 128}, c.metas[key], time.Now())
	require.Equal(t, until, short.Cache1hUntilUnix)
}

type failedStickySnapshot struct{ *stickyMetaTestCache }

func (c *failedStickySnapshot) UpdateStickySession(context.Context, int64, string, StickySessionUpdate) (bool, error) {
	return false, errors.New("temporary metadata read failure")
}

func TestStickyReadFailurePreservesStandIn(t *testing.T) {
	cache := &failedStickySnapshot{newStickyMetaTestCache(&mockGatewayCacheForPlatform{sessionBindings: map[string]int64{"s": 2}})}
	cache.metas["s"] = &StickySessionMeta{AccountID: 2, StandIn: true, CacheTTLSeconds: 3600, LastActiveUnix: time.Now().Unix()}
	svc := &GatewayService{cache: cache}
	err := svc.BindStickySessionAfterForward(context.Background(), nil, "s", &Account{ID: 2}, nil, &ClaudeUsage{CacheReadInputTokens: 4096}, false, true)
	require.Error(t, err)
	require.True(t, cache.metas["s"].StandIn)
	require.Equal(t, 3600, cache.metas["s"].CacheTTLSeconds)
}

type standInSlotTracker struct {
	SessionLimitCache
	active map[int64]bool
}

func (s *standInSlotTracker) ReserveSession(_ context.Context, accountID int64, _ string, _ int, _ time.Duration, _ string) (bool, bool, error) {
	return true, !s.active[accountID], nil
}
func (s *standInSlotTracker) FinishSession(_ context.Context, accountID int64, _, _ string, served bool) error {
	if served {
		s.active[accountID] = true
	}
	return nil
}
func (s *standInSlotTracker) ReserveStandInSession(ctx context.Context, id int64, key string, n int, ttl time.Duration, owner string) (bool, bool, error) {
	return s.ReserveSession(ctx, id, key, n, ttl, owner)
}
func (s *standInSlotTracker) PrepareStandInRelease(_ context.Context, _ int64, _, token string, _ time.Duration) (string, error) {
	return token, nil
}
func (s *standInSlotTracker) ReleaseStandIn(_ context.Context, id int64, _, token string) error {
	if token != "" {
		delete(s.active, id)
	}
	return nil
}

func TestStickyStandInCapacity(t *testing.T) {
	const session = "capacity-check"
	f := newLoadAwareRestrictionFixture(t, false, map[string]int64{session: 2}, nil)
	tracking := &standInSlotTracker{active: map[int64]bool{2: true}}
	f.svc.sessionLimitCache = tracking
	cache := newStickyMetaTestCache(f.cache)
	f.svc.cache = cache
	cache.metas[session] = &StickySessionMeta{AccountID: 2, StandIn: true, LastActiveUnix: time.Now().Add(-time.Minute).Unix(), CacheTTLSeconds: 300, LastCacheTokens: 40}
	accounts := f.svc.accountRepo.(*mockAccountRepoForPlatform).accounts
	for i, tier := range []string{"PRO", "MAX"} {
		accounts[i].Priority = (i + 1) * 10
		accounts[i].Credentials = nil
		accounts[i].Type = AccountTypeOAuth
		accounts[i].AccountGroups = []AccountGroup{{GroupID: f.groupID}}
		accounts[i].Extra = map[string]any{"anytoken_dual_pool_enabled": true, "anytoken_pool_tier": tier, "max_sessions": 10, "session_idle_timeout_minutes": 5}
	}
	loadWeight := 20
	accounts[0].Concurrency = 10
	accounts[0].LoadFactor = &loadWeight
	f.concurrencyCache.loadMap = map[int64]*AccountLoadInfo{1: {AccountID: 1, CurrentConcurrency: 9, LoadRate: 45}, 2: {AccountID: 2}}
	observed := &recordingDualPoolCache{mockConcurrencyCache: f.concurrencyCache, loadFactors: map[int64]int{}}
	f.svc.concurrencyService = NewConcurrencyService(observed)
	ctx := WithStickyRequestContext(f.ctx, StickyRequestContext{AllowStandInBackSwitch: true})
	selectTurn := func() *AccountSelectionResult {
		t.Helper()
		selected, err := f.svc.SelectAccountWithLoadAwareness(ctx, &f.groupID, session, "claude-sonnet-4-6", nil, "", 0)
		require.NoError(t, err)
		if selected.ReleaseFunc != nil {
			selected.ReleaseFunc()
		}
		return selected
	}
	overloaded := selectTurn()
	require.False(t, overloaded.StandInBackSwitched)
	require.Equal(t, int64(2), overloaded.Account.ID)
	overloaded.FinishSession(true)
	f.concurrencyCache.loadMap[1].CurrentConcurrency = 8
	f.concurrencyCache.loadMap[1].LoadRate = 40
	failed := selectTurn()
	require.True(t, failed.StandInBackSwitched)
	require.NoError(t, f.svc.BindAdmittedSelection(ctx, failed, session))
	failed.FinishSession(false)
	require.True(t, tracking.active[2])
	require.Equal(t, int64(2), cache.sessionBindings[session])
	stale := selectTurn()
	stale.FinishSession(true)
	cache.sessionBindings[session] = 3
	require.NoError(t, f.svc.BindSelectionAfterForward(ctx, stale, session, 0, nil, &ClaudeUsage{InputTokens: 8}, false))
	require.True(t, tracking.active[2])
	require.Equal(t, int64(3), cache.sessionBindings[session])
	cache.sessionBindings[session] = 2
	// A new Max turn can refresh the same binding while Pro is forwarding.
	changed := selectTurn()
	changed.FinishSession(true)
	old := cache.metas[session]
	require.NoError(t, f.svc.BindStickySessionAfterForward(ctx, &f.groupID, session, &accounts[1], nil, &ClaudeUsage{CacheCreation1hTokens: 8192}, false, true))
	require.NoError(t, f.svc.BindSelectionAfterForward(ctx, changed, session, 0, nil, &ClaudeUsage{InputTokens: 8}, false))
	require.True(t, tracking.active[2])
	require.Equal(t, int64(2), cache.sessionBindings[session])
	require.Equal(t, 3600, cache.metas[session].CacheTTLSeconds)
	cache.metas[session] = old
	selected := selectTurn()
	require.True(t, selected.StandInBackSwitched)
	selected.FinishSession(true)
	require.NoError(t, f.svc.BindSelectionAfterForward(ctx, selected, session, 0, nil, &ClaudeUsage{InputTokens: 8}, false))
	require.Equal(t, int64(1), cache.sessionBindings[session])
	require.True(t, tracking.active[1])
	require.False(t, tracking.active[2])
}

func TestStickyWaitAdmissionHonorsObservedBinding(t *testing.T) {
	const key = "wait"
	ctx := context.Background()
	cache := newStickyMetaTestCache(&mockGatewayCacheForPlatform{sessionBindings: map[string]int64{key: 1}})
	svc := &GatewayService{cache: cache}
	sel := &AccountSelectionResult{StickyBoundAccountID: 1, ProCapacityFallback: true, Account: &Account{ID: 2, Extra: map[string]any{"anytoken_dual_pool_enabled": true, "anytoken_pool_tier": "MAX"}}}
	cache.sessionBindings[key] = 3
	require.NoError(t, svc.BindAdmittedSelection(ctx, sel, key))
	require.Equal(t, int64(3), cache.sessionBindings[key])
	cache.sessionBindings[key] = 1
	require.NoError(t, svc.BindAdmittedSelection(ctx, sel, key))
	require.Equal(t, int64(2), cache.sessionBindings[key])
	require.True(t, cache.metas[key].StandIn)
	require.Zero(t, cache.metas[key].LastActiveUnix)
}
