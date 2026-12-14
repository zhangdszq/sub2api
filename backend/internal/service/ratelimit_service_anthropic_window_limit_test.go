//go:build unit

package service

import (
	"context"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/stretchr/testify/require"
)

type anthropicWindowLimitRepo struct {
	mockAccountRepoForGemini
	rateLimitCalls          int
	tempUnschedCalls        int
	lastRateLimitReset      time.Time
	modelRateLimitCalls     int
	modelBatches            [][]ModelRateLimitDeadline
	lastModelRateLimitScope string
	lastModelRateLimitReset time.Time
	sessionWindowCalls      int
	lastExtraUpdates        map[string]any
}

func (r *anthropicWindowLimitRepo) SetRateLimited(_ context.Context, _ int64, resetAt time.Time) error {
	r.rateLimitCalls++
	r.lastRateLimitReset = resetAt
	return nil
}

func (r *anthropicWindowLimitRepo) SetTempUnschedulable(_ context.Context, _ int64, _ time.Time, _ string) error {
	r.tempUnschedCalls++
	return nil
}

func (r *anthropicWindowLimitRepo) SetModelRateLimit(_ context.Context, _ int64, scope string, resetAt time.Time, _ ...string) error {
	r.modelRateLimitCalls++
	r.lastModelRateLimitScope = scope
	r.lastModelRateLimitReset = resetAt
	return nil
}

func (r *anthropicWindowLimitRepo) ExtendModelRateLimitDeadlines(ctx context.Context, id int64, limits []ModelRateLimitDeadline) error {
	r.modelBatches = append(r.modelBatches, limits)
	for _, limit := range limits {
		if err := r.SetModelRateLimit(ctx, id, limit.Scope, limit.Until, limit.Reason); err != nil {
			return err
		}
	}
	return nil
}

func (r *anthropicWindowLimitRepo) UpdateSessionWindow(_ context.Context, _ int64, _, _ *time.Time, _ string) error {
	r.sessionWindowCalls++
	return nil
}

func (r *anthropicWindowLimitRepo) UpdateExtra(_ context.Context, _ int64, updates map[string]any) error {
	r.lastExtraUpdates = updates
	return nil
}

func TestHandleUpstreamError_AnthropicWindowLimitPreemptsTempUnschedRule(t *testing.T) {
	resetAt := time.Now().Add(3 * time.Hour).Truncate(time.Second)
	headers := http.Header{}
	headers.Set("anthropic-ratelimit-unified-5h-utilization", "1.02")
	headers.Set("anthropic-ratelimit-unified-5h-reset", strconv.FormatInt(resetAt.Unix(), 10))

	repo := &anthropicWindowLimitRepo{}
	svc := NewRateLimitService(repo, nil, nil, nil, nil)
	account := &Account{
		ID:       42,
		Type:     AccountTypeOAuth,
		Platform: PlatformAnthropic,
		Credentials: map[string]any{
			"temp_unschedulable_enabled": true,
			"temp_unschedulable_rules": []any{
				map[string]any{
					"error_code":       float64(http.StatusTooManyRequests),
					"keywords":         []any{"rate limit"},
					"duration_minutes": float64(10),
				},
			},
		},
	}

	svc.HandleUpstreamError(
		context.Background(),
		account,
		http.StatusTooManyRequests,
		headers,
		[]byte(`{"type":"error","error":{"type":"rate_limit_error","message":"This request would exceed your account's rate limit. Please try again later."}}`),
	)

	require.Zero(t, repo.tempUnschedCalls, "official Anthropic window limits should not be shortened by local temp-unsched rules")
	require.Equal(t, 1, repo.rateLimitCalls)
	require.Equal(t, resetAt, repo.lastRateLimitReset)
}

// fable429Headers 构造 7d_oi（Fable 专属 7d 窗口）触发 429 的完整响应头，
// 数值取自真实抓包（5h/7d 均 allowed，仅 7d_oi rejected）。
func fable429Headers(reset5h, resetOI time.Time) http.Header {
	headers := http.Header{}
	headers.Set("anthropic-ratelimit-unified-5h-reset", strconv.FormatInt(reset5h.Unix(), 10))
	headers.Set("anthropic-ratelimit-unified-5h-status", "allowed")
	headers.Set("anthropic-ratelimit-unified-5h-utilization", "0.41")
	headers.Set("anthropic-ratelimit-unified-7d-reset", strconv.FormatInt(resetOI.Unix(), 10))
	headers.Set("anthropic-ratelimit-unified-7d-status", "allowed")
	headers.Set("anthropic-ratelimit-unified-7d-utilization", "0.56")
	headers.Set("anthropic-ratelimit-unified-7d_oi-reset", strconv.FormatInt(resetOI.Unix(), 10))
	headers.Set("anthropic-ratelimit-unified-7d_oi-status", "rejected")
	headers.Set("anthropic-ratelimit-unified-7d_oi-surpassed-threshold", "1.0")
	headers.Set("anthropic-ratelimit-unified-7d_oi-utilization", "1.0")
	headers.Set("anthropic-ratelimit-unified-fallback-percentage", "0.5")
	headers.Set("anthropic-ratelimit-unified-overage-disabled-reason", "org_level_disabled")
	headers.Set("anthropic-ratelimit-unified-overage-status", "rejected")
	headers.Set("anthropic-ratelimit-unified-representative-claim", "seven_day_overage_included")
	headers.Set("anthropic-ratelimit-unified-reset", strconv.FormatInt(resetOI.Unix(), 10))
	headers.Set("anthropic-ratelimit-unified-status", "rejected")
	return headers
}

func TestHandleUpstreamError_Anthropic7dOiOnlyMarksModelRateLimit(t *testing.T) {
	now := time.Now()
	reset5h := now.Add(2 * time.Hour).Truncate(time.Second)
	resetOI := now.Add(80 * time.Hour).Truncate(time.Second)
	headers := fable429Headers(reset5h, resetOI)

	repo := &anthropicWindowLimitRepo{}
	svc := NewRateLimitService(repo, nil, nil, nil, nil)
	account := &Account{
		ID:       42,
		Type:     AccountTypeOAuth,
		Platform: PlatformAnthropic,
		Credentials: map[string]any{
			"temp_unschedulable_enabled": true,
			"temp_unschedulable_rules": []any{
				map[string]any{
					"error_code":       float64(http.StatusTooManyRequests),
					"keywords":         []any{"rate limit"},
					"duration_minutes": float64(10),
				},
			},
		},
	}

	shouldDisable := svc.HandleUpstreamError(
		context.Background(),
		account,
		http.StatusTooManyRequests,
		headers,
		[]byte(`{"type":"error","error":{"type":"rate_limit_error","message":"This request would exceed your account's rate limit. Please try again later."}}`),
		"claude-fable-5",
	)

	require.False(t, shouldDisable)
	require.Zero(t, repo.rateLimitCalls, "7d_oi (Fable-only) window must not mark the whole account rate limited")
	require.Zero(t, repo.tempUnschedCalls, "7d_oi window must not trigger local temp-unsched rules")
	require.Zero(t, repo.sessionWindowCalls, "7d_oi window must not rewrite the 5h session window as rejected")
	require.Equal(t, 1, repo.modelRateLimitCalls)
	require.Equal(t, anthropicFableWindowKey, repo.lastModelRateLimitScope)
	require.Equal(t, resetOI, repo.lastModelRateLimitReset)

	// 429 响应头也要被动采样，避免 7d F 进度条在限流期内冻结在旧值
	require.NotNil(t, repo.lastExtraUpdates)
	require.Equal(t, 1.0, repo.lastExtraUpdates["passive_usage_7d_oi_utilization"])
	require.Equal(t, resetOI.Unix(), repo.lastExtraUpdates["passive_usage_7d_oi_reset"])
	require.Equal(t, 0.41, repo.lastExtraUpdates["session_window_utilization"])
}

func TestHandleUpstreamError_AnthropicFableCreditsRequiredOnlyMarksModelRateLimit(t *testing.T) {
	resetAt := time.Now().Add(29 * 24 * time.Hour).Truncate(time.Second)
	headers := http.Header{}
	headers.Set("anthropic-ratelimit-unified-reset", strconv.FormatInt(resetAt.Unix(), 10))

	repo := &anthropicWindowLimitRepo{}
	svc := NewRateLimitService(repo, nil, nil, nil, nil)
	account := &Account{ID: 42, Type: AccountTypeOAuth, Platform: PlatformAnthropic}
	body := []byte(`{"type":"error","error":{"details":{"error_code":"credits_required","model":"claude-fable-5","disabled_reason":"org_level_disabled"},"message":"Usage credits are required for this model."}}`)

	shouldDisable := svc.HandleUpstreamError(context.Background(), account, http.StatusTooManyRequests, headers, body, "claude-fable-5")

	require.False(t, shouldDisable)
	require.Zero(t, repo.rateLimitCalls, "Fable entitlement failure must not rate limit the whole account")
	require.Zero(t, repo.sessionWindowCalls, "Fable entitlement failure must not rewrite the shared session window")
	require.Equal(t, 1, repo.modelRateLimitCalls)
	require.Equal(t, anthropicFableRequiredKey, repo.lastModelRateLimitScope)
	require.Equal(t, resetAt, repo.lastModelRateLimitReset)
}

func TestHandleUpstreamError_AnthropicFableCreditsRequiredFallsBackToRequestedModel(t *testing.T) {
	startedAt := time.Now()
	repo := &anthropicWindowLimitRepo{}
	svc := NewRateLimitService(repo, nil, nil, nil, nil)
	account := &Account{ID: 42, Type: AccountTypeOAuth, Platform: PlatformAnthropic}
	body := []byte(`{"type":"error","error":{"details":{"error_code":"credits_required"},"message":"Usage credits are required for this model."}}`)

	svc.HandleUpstreamError(context.Background(), account, http.StatusTooManyRequests, http.Header{}, body, "claude-fable-5[1m]")

	require.Zero(t, repo.rateLimitCalls)
	require.Equal(t, 1, repo.modelRateLimitCalls)
	require.Equal(t, anthropicFableRequiredKey, repo.lastModelRateLimitScope)
	require.True(t, repo.lastModelRateLimitReset.After(startedAt))
}

func TestAnthropicCreditScope(t *testing.T) {
	for _, tc := range []struct{ requested, reported, canonical string }{
		{"claude-opus-4-6", "claude-opus-4-6", "claude-opus-4-6"},
		{"claude-sonnet-4-6", "", "claude-sonnet-4-6"},
		{"claude-haiku-4-5[1m]", "claude-haiku-4-5-20251001", "claude-haiku-4-5-20251001"},
		{"claude-opus-5", "claude-sonnet-5", ""},
		{"", "", ""},
		{"other", "other", ""},
	} {
		t.Run(tc.requested, func(t *testing.T) {
			resetAt := time.Now().Add(18 * 24 * time.Hour).Truncate(time.Second)
			headers := http.Header{}
			headers.Set("anthropic-ratelimit-unified-reset", strconv.FormatInt(resetAt.Unix(), 10))
			repo := &anthropicWindowLimitRepo{}
			svc := NewRateLimitService(repo, nil, nil, nil, nil)
			account := &Account{ID: 42, Type: AccountTypeOAuth, Platform: PlatformAnthropic}
			body := []byte(`{"error":{"message":"Usage credits are required for this model.","details":{"error_code":"credits_required","model":"` + tc.reported + `"}}}`)
			svc.HandleUpstreamError(context.Background(), account, 429, headers, body, tc.requested)
			if tc.canonical == "" {
				require.Equal(t, 1, repo.rateLimitCalls)
				require.Zero(t, repo.modelRateLimitCalls)
				return
			}
			require.Zero(t, repo.rateLimitCalls)
			require.Zero(t, repo.sessionWindowCalls)
			require.Equal(t, 1, repo.modelRateLimitCalls)
			require.Equal(t, anthropicCreditScopePrefix+tc.canonical, repo.lastModelRateLimitScope)
			require.Equal(t, resetAt, repo.lastModelRateLimitReset)
			account.Extra = map[string]any{modelRateLimitsKey: map[string]any{repo.lastModelRateLimitScope: map[string]any{"rate_limit_reset_at": resetAt.Format(time.RFC3339)}}}
			require.Positive(t, account.GetModelRateLimitRemainingTime(tc.requested))
			require.Positive(t, account.GetModelRateLimitRemainingTime(tc.canonical))
			require.Zero(t, account.GetModelRateLimitRemainingTime("claude-opus-4-8"))
			require.Zero(t, account.GetModelRateLimitRemainingTime("claude-fable-5"))
		})
	}
}

func TestAnthropicCreditScopeRespectsIndependentLimits(t *testing.T) {
	for _, window := range []string{"", "5h", "7d"} {
		t.Run(window, func(t *testing.T) {
			repo := &anthropicWindowLimitRepo{}
			svc := NewRateLimitService(repo, nil, nil, nil, nil)
			account := &Account{ID: 42, Type: AccountTypeOAuth, Platform: PlatformAnthropic}
			h := http.Header{"Retry-After": {"600"}}
			now := time.Now()
			h.Set("anthropic-ratelimit-unified-reset", strconv.FormatInt(now.Add(time.Minute).Unix(), 10))
			if window != "" {
				h.Set("anthropic-ratelimit-unified-"+window+"-status", "rejected")
				h.Set("anthropic-ratelimit-unified-"+window+"-reset", strconv.FormatInt(now.Add(time.Hour).Unix(), 10))
			}
			svc.HandleUpstreamError(context.Background(), account, 429, h, []byte(`{"error":{"message":"Usage credits are required for this model.","details":{"error_code":"credits_required"}}}`), "claude-opus-4-6")
			require.Equal(t, 1, repo.modelRateLimitCalls)
			require.True(t, repo.lastModelRateLimitReset.After(now.Add(599*time.Second)))
			require.Zero(t, repo.sessionWindowCalls)
			if window == "" {
				require.Zero(t, repo.rateLimitCalls)
			} else {
				require.Equal(t, 1, repo.rateLimitCalls)
				require.Equal(t, now.Add(time.Hour).Unix(), repo.lastRateLimitReset.Unix())
			}
		})
	}
}

func TestHandleUpstreamError_AnthropicSharedWindowStillWinsWithFableCreditsRequired(t *testing.T) {
	now := time.Now()
	reset5h := now.Add(2 * time.Hour).Truncate(time.Second)
	reset7d := now.Add(80 * time.Hour).Truncate(time.Second)
	headers := http.Header{}
	headers.Set("anthropic-ratelimit-unified-5h-status", "rejected")
	headers.Set("anthropic-ratelimit-unified-5h-utilization", "1.0")
	headers.Set("anthropic-ratelimit-unified-5h-reset", strconv.FormatInt(reset5h.Unix(), 10))
	headers.Set("anthropic-ratelimit-unified-7d-status", "allowed")
	headers.Set("anthropic-ratelimit-unified-7d-reset", strconv.FormatInt(reset7d.Unix(), 10))
	headers.Set("anthropic-ratelimit-unified-reset", strconv.FormatInt(reset5h.Unix(), 10))

	repo := &anthropicWindowLimitRepo{}
	svc := NewRateLimitService(repo, nil, nil, nil, nil)
	account := &Account{ID: 42, Type: AccountTypeOAuth, Platform: PlatformAnthropic}
	body := []byte(`{"type":"error","error":{"details":{"error_code":"credits_required","model":"claude-fable-5"}}}`)

	svc.HandleUpstreamError(context.Background(), account, http.StatusTooManyRequests, headers, body, "claude-fable-5")

	require.Equal(t, 1, repo.modelRateLimitCalls, "Fable-specific failure should still be recorded")
	require.Equal(t, 1, repo.rateLimitCalls, "an explicitly rejected shared window must still rate limit the account")
	require.Equal(t, reset5h, repo.lastRateLimitReset)
}

func TestHandleUpstreamError_Anthropic5hWindowStillWinsOver7dOi(t *testing.T) {
	// 5h 窗口 rejected 时必须仍按账号级限流处理（用 5h reset），同时记录 Fable 模型限流。
	now := time.Now()
	reset5h := now.Add(2 * time.Hour).Truncate(time.Second)
	resetOI := now.Add(80 * time.Hour).Truncate(time.Second)
	headers := fable429Headers(reset5h, resetOI)
	headers.Set("anthropic-ratelimit-unified-5h-status", "rejected")
	headers.Set("anthropic-ratelimit-unified-5h-utilization", "1.0")

	repo := &anthropicWindowLimitRepo{}
	svc := NewRateLimitService(repo, nil, nil, nil, nil)
	account := &Account{ID: 42, Type: AccountTypeOAuth, Platform: PlatformAnthropic}

	svc.HandleUpstreamError(context.Background(), account, http.StatusTooManyRequests, headers, nil, "claude-fable-5")

	require.Equal(t, 1, repo.rateLimitCalls, "exhausted 5h window must still rate limit the account")
	require.Equal(t, reset5h, repo.lastRateLimitReset)
	require.Equal(t, 1, repo.modelRateLimitCalls)
	require.Equal(t, anthropicFableWindowKey, repo.lastModelRateLimitScope)
}

func TestHandleUpstreamError_AnthropicAccountWindowStillWinsOver7dOi(t *testing.T) {
	// 7d 窗口真超限时必须仍按账号级限流处理，同时记录 Fable 模型限流。
	now := time.Now()
	reset5h := now.Add(2 * time.Hour).Truncate(time.Second)
	resetOI := now.Add(80 * time.Hour).Truncate(time.Second)
	headers := fable429Headers(reset5h, resetOI)
	headers.Set("anthropic-ratelimit-unified-7d-status", "rejected")
	headers.Set("anthropic-ratelimit-unified-7d-utilization", "1.02")

	repo := &anthropicWindowLimitRepo{}
	svc := NewRateLimitService(repo, nil, nil, nil, nil)
	account := &Account{ID: 42, Type: AccountTypeOAuth, Platform: PlatformAnthropic}

	svc.HandleUpstreamError(context.Background(), account, http.StatusTooManyRequests, headers, nil, "claude-fable-5")

	require.Equal(t, 1, repo.rateLimitCalls, "exhausted 7d window must still rate limit the account")
	require.Equal(t, resetOI, repo.lastRateLimitReset)
	require.Equal(t, 1, repo.modelRateLimitCalls, "Fable model rate limit should also be recorded")
	require.Equal(t, anthropicFableWindowKey, repo.lastModelRateLimitScope)
}

func TestHandleUpstreamError_Anthropic429Without7dOiKeepsLegacyBehavior(t *testing.T) {
	// 无 7d_oi 头、5h/7d 均未超限的 429：保持旧行为（按较早 reset 标记账号限流）。
	now := time.Now()
	reset5h := now.Add(2 * time.Hour).Truncate(time.Second)
	reset7d := now.Add(80 * time.Hour).Truncate(time.Second)

	headers := http.Header{}
	headers.Set("anthropic-ratelimit-unified-5h-reset", strconv.FormatInt(reset5h.Unix(), 10))
	headers.Set("anthropic-ratelimit-unified-5h-status", "allowed")
	headers.Set("anthropic-ratelimit-unified-5h-utilization", "0.41")
	headers.Set("anthropic-ratelimit-unified-7d-reset", strconv.FormatInt(reset7d.Unix(), 10))
	headers.Set("anthropic-ratelimit-unified-7d-status", "allowed")
	headers.Set("anthropic-ratelimit-unified-7d-utilization", "0.56")

	repo := &anthropicWindowLimitRepo{}
	svc := NewRateLimitService(repo, nil, nil, nil, nil)
	account := &Account{ID: 42, Type: AccountTypeOAuth, Platform: PlatformAnthropic}

	svc.HandleUpstreamError(context.Background(), account, http.StatusTooManyRequests, headers, nil, "claude-fable-5")

	require.Zero(t, repo.modelRateLimitCalls, "no 7d_oi signal → no model rate limit")
	require.Equal(t, 1, repo.rateLimitCalls)
	require.Equal(t, reset5h, repo.lastRateLimitReset, "legacy path picks the sooner reset")
	require.Equal(t, 1, repo.sessionWindowCalls)
}

func TestAnthropic429RetryAfterDeadline(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	earlier := now.Add(10 * time.Minute)
	later := now.Add(2 * time.Hour)
	for _, tc := range []struct {
		name, retry, resetHeader, statusHeader string
		window, want                           time.Time
	}{
		{name: "date only", retry: earlier.UTC().Format(http.TimeFormat), want: earlier},
		{name: "aggregate later", retry: "90", resetHeader: "anthropic-ratelimit-unified-reset", window: later, want: later},
		{name: "aggregate earlier", retry: later.UTC().Format(http.TimeFormat), resetHeader: "anthropic-ratelimit-unified-reset", window: earlier, want: later},
		{name: "nonexhausted window", retry: later.UTC().Format(http.TimeFormat), resetHeader: "anthropic-ratelimit-unified-5h-reset", window: earlier, want: later},
		{name: "rejected with only aggregate reset", retry: "90", resetHeader: "anthropic-ratelimit-unified-reset", statusHeader: "anthropic-ratelimit-unified-5h-status", window: later, want: later},
		{name: "exhausted window", retry: later.UTC().Format(http.TimeFormat), resetHeader: "anthropic-ratelimit-unified-5h-reset", statusHeader: "anthropic-ratelimit-unified-5h-status", window: earlier, want: later},
	} {
		t.Run(tc.name, func(t *testing.T) {
			headers := http.Header{"Retry-After": {tc.retry}}
			if tc.resetHeader != "" {
				headers.Set(tc.resetHeader, strconv.FormatInt(tc.window.Unix(), 10))
			}
			if tc.statusHeader != "" {
				headers.Set(tc.statusHeader, "rejected")
			}
			repo := &anthropicWindowLimitRepo{}
			svc := NewRateLimitService(repo, nil, nil, nil, nil)
			account := &Account{ID: 42, Type: AccountTypeOAuth, Platform: PlatformAnthropic}
			svc.HandleUpstreamError(context.Background(), account, http.StatusTooManyRequests, headers, nil)
			require.Equal(t, 1, repo.rateLimitCalls)
			require.True(t, tc.want.Equal(repo.lastRateLimitReset), "want %v, got %v", tc.want, repo.lastRateLimitReset)
			if tc.resetHeader == "" {
				require.Zero(t, repo.sessionWindowCalls)
			}
		})
	}
}

func TestAnthropic429RetryAfterRespectsExplicitWaitWithFallbackDisabled(t *testing.T) {
	repo := &anthropicWindowLimitRepo{}
	settings := newMockSettingRepo()
	settings.data[SettingKeyRateLimit429CooldownSettings] = `{"enabled":false,"cooldown_seconds":5}`
	svc := NewRateLimitService(repo, nil, nil, nil, nil)
	svc.SetSettingService(NewSettingService(settings, &config.Config{}))
	account := &Account{ID: 42, Type: AccountTypeOAuth, Platform: PlatformAnthropic}
	start := time.Now()
	headers := http.Header{"Retry-After": {"120"}}
	headers.Set("anthropic-ratelimit-unified-reset", "malformed")
	svc.HandleUpstreamError(context.Background(), account, http.StatusTooManyRequests, headers, nil)
	require.False(t, repo.lastRateLimitReset.Before(start.Add(120*time.Second)))
	require.False(t, repo.lastRateLimitReset.After(time.Now().Add(120*time.Second)))
	require.Zero(t, repo.sessionWindowCalls)

	for _, values := range [][]string{{"0"}, {"-1"}, {"1e3"}, {"18446744073709551615"}, {"60", "600"}, {"Sun, 06 Nov 1994 08:49:37 GMT"}} {
		svc.HandleUpstreamError(context.Background(), account, http.StatusTooManyRequests, http.Header{"Retry-After": values}, nil)
	}
	require.Equal(t, 1, repo.rateLimitCalls, "invalid or expired hints must leave the disabled fallback in effect")
}

func TestAnthropic429RetryAfterPreservesModelScope(t *testing.T) {
	now := time.Now()
	retryAt := now.Add(3 * time.Hour).Truncate(time.Second)
	for _, tc := range []struct {
		name, body string
		window     bool
	}{
		{name: "Fable credits", body: `{"error":{"details":{"error_code":"credits_required","model":"claude-fable-5"}}}`},
		{name: "Fable window without a reset", window: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := &anthropicWindowLimitRepo{}
			svc := NewRateLimitService(repo, nil, nil, nil, nil)
			account := &Account{ID: 42, Type: AccountTypeOAuth, Platform: PlatformAnthropic}
			headers := http.Header{"Retry-After": {retryAt.UTC().Format(http.TimeFormat)}}
			if tc.window {
				headers.Set("anthropic-ratelimit-unified-7d_oi-status", "rejected")
			}
			svc.HandleUpstreamError(context.Background(), account, http.StatusTooManyRequests, headers, []byte(tc.body), "claude-fable-5")
			require.Zero(t, repo.rateLimitCalls)
			require.Equal(t, anthropicFableRequiredKey, repo.lastModelRateLimitScope)
			require.True(t, repo.lastModelRateLimitReset.Equal(retryAt))
		})
	}
}

type extendingAnthropicWindowRepo struct {
	anthropicWindowLimitRepo
	extensions int
}

func (r *extendingAnthropicWindowRepo) SetRateLimitedIfLater(_ context.Context, _ int64, resetAt time.Time) error {
	r.extensions++
	if resetAt.After(r.lastRateLimitReset) {
		r.lastRateLimitReset = resetAt
	}
	return nil
}

func TestAnthropic429OutOfOrderResponsesKeepLaterDeadline(t *testing.T) {
	// A second in-flight request has the same (stale) account snapshot; the
	// previously received explicit wait exists only in the repository.
	repo := &extendingAnthropicWindowRepo{}
	svc := NewRateLimitService(repo, nil, nil, nil, nil)
	account := &Account{ID: 42, Type: AccountTypeOAuth, Platform: PlatformAnthropic}
	later := time.Now().Add(time.Hour).Truncate(time.Second)
	svc.HandleUpstreamError(context.Background(), account, http.StatusTooManyRequests, http.Header{"Retry-After": {later.UTC().Format(http.TimeFormat)}}, nil)
	svc.HandleUpstreamError(context.Background(), account, http.StatusTooManyRequests, http.Header{}, nil)
	require.Equal(t, 2, repo.extensions)
	require.Zero(t, repo.rateLimitCalls, "no unconditional reset may replace the provider's deadline")
	require.True(t, repo.lastRateLimitReset.Equal(later))
}

func TestAnthropic429RetryAfterWithLocalPause(t *testing.T) {
	repo := &anthropicWindowLimitRepo{}
	svc := NewRateLimitService(repo, nil, nil, nil, nil)
	account := &Account{ID: 42, Type: AccountTypeOAuth, Platform: PlatformAnthropic,
		Credentials: map[string]any{
			"temp_unschedulable_enabled": true,
			"temp_unschedulable_rules": []any{map[string]any{
				"error_code": float64(http.StatusTooManyRequests), "keywords": []any{"rate limit"}, "duration_minutes": float64(1),
			}},
		},
	}
	retryAt := time.Now().Add(time.Hour).Truncate(time.Second)
	headers := http.Header{"Retry-After": {retryAt.UTC().Format(http.TimeFormat)}}
	svc.HandleUpstreamError(context.Background(), account, http.StatusTooManyRequests, headers, []byte(`{"error":{"message":"rate limit"}}`))
	require.Equal(t, 1, repo.tempUnschedCalls)
	require.True(t, repo.lastRateLimitReset.Equal(retryAt))
}

func TestAnthropic429RetryAfterWithRejectedSharedAndModelWindows(t *testing.T) {
	repo := &anthropicWindowLimitRepo{}
	svc := NewRateLimitService(repo, nil, nil, nil, nil)
	account := &Account{ID: 42, Type: AccountTypeOAuth, Platform: PlatformAnthropic}
	retryAt := time.Now().Add(time.Hour).Truncate(time.Second)
	headers := http.Header{"Retry-After": {retryAt.UTC().Format(http.TimeFormat)}}
	headers.Set("anthropic-ratelimit-unified-7d_oi-status", "rejected")
	headers.Set("anthropic-ratelimit-unified-7d-status", "rejected")
	svc.HandleUpstreamError(context.Background(), account, http.StatusTooManyRequests, headers, nil, "claude-fable-5")
	require.True(t, repo.lastRateLimitReset.Equal(retryAt))
	require.True(t, repo.lastModelRateLimitReset.Equal(retryAt))
}

func TestAnthropic429FableWindowCreditsAndExplicitWaitRemainIndependent(t *testing.T) {
	windowEnd := time.Now().Add(4 * time.Hour).UTC().Truncate(time.Second)
	creditEnd := windowEnd.Add(-time.Hour)
	retryEnd := creditEnd.Add(-time.Hour)
	headers := http.Header{"Retry-After": {retryEnd.Format(http.TimeFormat)}}
	headers.Set("anthropic-ratelimit-unified-7d_oi-status", "rejected")
	headers.Set("anthropic-ratelimit-unified-7d_oi-reset", strconv.FormatInt(windowEnd.Unix(), 10))
	headers.Set("anthropic-ratelimit-unified-reset", strconv.FormatInt(creditEnd.Unix(), 10))
	body := []byte(`{"error":{"details":{"error_code":"credits_required","model":"claude-fable-5"}}}`)

	repo := &anthropicWindowLimitRepo{}
	svc := NewRateLimitService(repo, nil, nil, nil, nil)
	account := &Account{ID: 42, Platform: PlatformAnthropic, Type: AccountTypeOAuth}
	svc.HandleUpstreamError(context.Background(), account, http.StatusTooManyRequests, headers, body, "claude-fable-5")
	require.Zero(t, repo.rateLimitCalls)
	require.Len(t, repo.modelBatches, 1)
	limits := repo.modelBatches[0]
	require.Len(t, limits, 2)
	require.Equal(t, anthropicFableWindowKey, limits[0].Scope)
	require.True(t, limits[0].Until.Equal(windowEnd))
	require.Equal(t, anthropicFableRequiredKey, limits[1].Scope)
	require.True(t, limits[1].Until.Equal(creditEnd))
	for _, limit := range limits {
		setAccountModelRateLimitSnapshot(account, limit.Scope, limit.Until, limit.Reason, time.Now())
	}

	store := &fableRecoveryRepo{}
	require.True(t, recoverAnthropicFableWindowLimit(context.Background(), store, account, 0.3))
	require.Equal(t, []string{anthropicFableWindowKey}, store.clearedScopes)
	require.True(t, account.isModelRateLimitedWithContext(context.Background(), "claude-fable-5[1m]"))
	require.False(t, account.isModelRateLimitedWithContext(context.Background(), "claude-sonnet-5"))
}

func TestAnthropicLongContextCreditScope(t *testing.T) {
	for _, model := range []string{"claude-opus-4-6", "claude-sonnet-4-6"} {
		t.Run(model, func(t *testing.T) {
			resetAt := time.Now().Add(18 * 24 * time.Hour).Truncate(time.Second)
			h := http.Header{}
			h.Set("anthropic-ratelimit-unified-reset", strconv.FormatInt(resetAt.Unix(), 10))
			repo := &anthropicWindowLimitRepo{}
			svc := NewRateLimitService(repo, nil, nil, nil, nil)
			a := &Account{ID: 42, Type: AccountTypeOAuth, Platform: PlatformAnthropic, Status: StatusActive, Schedulable: true}
			const denial = `{"error":{"message":"Usage credits are required for long context requests.","details":{"error_code":"credits_required","disabled_reason":"org_level_disabled","exhausted_included_allowance":false}}}`
			ctx := context.Background()
			svc.HandleUpstreamError(ctx, a, 429, h, []byte(denial), model)
			require.Zero(t, repo.rateLimitCalls)
			require.Zero(t, repo.sessionWindowCalls)
			require.Equal(t, 1, repo.modelRateLimitCalls)
			require.Equal(t, anthropicLongCreditScopePrefix+model, repo.lastModelRateLimitScope)
			require.Equal(t, resetAt, repo.lastModelRateLimitReset)
			a.Extra = map[string]any{modelRateLimitsKey: map[string]any{repo.lastModelRateLimitScope: map[string]any{"rate_limit_reset_at": resetAt.Format(time.RFC3339)}}}
			for _, tc := range []struct {
				suffix, beta string
				want         bool
			}{
				{"", "", true}, {"", "other", true}, {"[1m][1m]", "", false}, {"", "other,context-1m-2025-08-07", false},
			} {
				parsed, err := ParseGatewayRequest(NewRequestBodyRef([]byte(`{"model":"`+model+tc.suffix+`","max_tokens":42,"messages":[]}`)), PlatformAnthropic)
				require.NoError(t, err)
				require.Equal(t, model, parsed.Model)
				selectCtx, _ := WithAnthropicContextSelection(ctx, parsed, http.Header{"Anthropic-Beta": {tc.beta}})
				require.Equal(t, tc.want, a.IsSchedulableForModelWithContext(selectCtx, model))
				require.True(t, a.IsSchedulableForModelWithContext(selectCtx, "claude-opus-5-5"))
			}
			require.Positive(t, a.GetModelRateLimitRemainingTime(model+"[1m]"))
			h.Set("anthropic-ratelimit-unified-5h-status", "rejected")
			h.Set("anthropic-ratelimit-unified-5h-reset", strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10))
			svc.HandleUpstreamError(ctx, a, 429, h, []byte(denial), model)
			require.Equal(t, 1, repo.rateLimitCalls)
			require.Equal(t, 2, repo.modelRateLimitCalls)
			require.True(t, repo.lastRateLimitReset.Before(resetAt))
		})
	}
}

func TestCreditsRequiredDoesNotReleaseUnknownAccountLimit(t *testing.T) {
	for _, body := range []string{
		`{"error":{"details":{"error_code":"credits_required"}}}`,
		`{"error":{"message":"Usage credits are required for long context requests.","details":{"error_code":"credits_required","exhausted_included_allowance":true}}}`,
		`{"error":{"message":"Usage credits are required for long context requests.","details":{"error_code":"credits_required"}}}`,
		`{"error":{"details":{"error_code":"enforced_spend_limit_reached"}}}`,
	} {
		h := http.Header{}
		h.Set("anthropic-ratelimit-unified-reset", strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10))
		repo := &anthropicWindowLimitRepo{}
		svc := NewRateLimitService(repo, nil, nil, nil, nil)
		a := &Account{ID: 42, Type: AccountTypeOAuth, Platform: PlatformAnthropic}
		svc.HandleUpstreamError(context.Background(), a, 429, h, []byte(body), "claude-opus-4-6")
		require.Equal(t, 1, repo.rateLimitCalls)
		require.Zero(t, repo.modelRateLimitCalls)
	}
}
