//go:build unit

package service

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestBuildPassiveUsageWindow_ExpiredWindowResetsUtilization(t *testing.T) {
	t.Parallel()
	past := time.Now().Add(-time.Minute).Unix()

	window := buildPassiveUsageWindow(map[string]any{
		"passive_usage_7d_utilization": 0.93,
		"passive_usage_7d_reset":       float64(past),
	}, "passive_usage_7d_utilization", "passive_usage_7d_reset")

	require.NotNil(t, window)
	require.Zero(t, window.Utilization, "a reset weekly window must not report the stale reading")
	require.Zero(t, window.RemainingSeconds)
	require.Nil(t, window.ResetsAt, "same shape as the expired 5h window")
}

func TestGetPassiveUsage_ExpiredWeeklyWindowsMatchFiveHourWindow(t *testing.T) {
	t.Parallel()
	expired := time.Now().Add(-2 * time.Hour)
	account := &Account{
		ID:               91,
		Platform:         PlatformAnthropic,
		Type:             AccountTypeOAuth,
		SessionWindowEnd: &expired,
		Extra: map[string]any{
			"session_window_utilization":      0.8,
			"passive_usage_7d_utilization":    0.71,
			"passive_usage_7d_reset":          float64(expired.Unix()),
			"passive_usage_7d_oi_utilization": 1.0,
			"passive_usage_7d_oi_reset":       float64(expired.Unix()),
		},
	}
	svc := &AccountUsageService{usageLogRepo: &usageBatchLogRepoStub{}, cache: NewUsageCache()}

	info, err := svc.getPassiveUsageForAccount(context.Background(), account)

	require.NoError(t, err)
	for name, window := range map[string]*UsageProgress{"5h": info.FiveHour, "7d": info.SevenDay, "7d_oi": info.SevenDayFable} {
		require.NotNil(t, window, name)
		require.Zero(t, window.Utilization, name)
		require.Zero(t, window.RemainingSeconds, name)
		require.Nil(t, window.ResetsAt, name)
	}
}

func TestBuildPassiveUsageWindow_ActiveWindowKeepsReading(t *testing.T) {
	t.Parallel()
	future := time.Now().Add(24 * time.Hour).Unix()

	window := buildPassiveUsageWindow(map[string]any{"u": 0.4, "r": float64(future)}, "u", "r")

	require.InDelta(t, 40.0, window.Utilization, 1e-9)
	require.Positive(t, window.RemainingSeconds)
	require.NotNil(t, window.ResetsAt)
}
