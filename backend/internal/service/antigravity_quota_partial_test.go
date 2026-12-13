//go:build unit

package service

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/pkg/antigravity"
	"github.com/stretchr/testify/require"
)

// newAntigravitySummaryFailingServer 模拟 fetchAvailableModels 成功、retrieveUserQuotaSummary 失败。
func newAntigravitySummaryFailingServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1internal:fetchAvailableModels":
			_, _ = w.Write([]byte(`{"models":{"gemini-3-flash":{"quotaInfo":{"remainingFraction":0.6,"resetTime":"2026-11-20T09:00:00Z"}}}}`))
		case "/v1internal:retrieveUserQuotaSummary":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"backend unavailable"}`))
		case "/v1internal:loadCodeAssist":
			_, _ = w.Write([]byte(`{"paidTier":{"id":"g1-ultra-tier"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	oldBaseURLs := append([]string(nil), antigravity.BaseURLs...)
	oldAvailability := antigravity.DefaultURLAvailability
	t.Cleanup(func() {
		antigravity.BaseURLs = oldBaseURLs
		antigravity.DefaultURLAvailability = oldAvailability
	})
	antigravity.BaseURLs = []string{srv.URL, srv.URL}
	antigravity.DefaultURLAvailability = antigravity.NewURLAvailability(time.Minute)
	return srv
}

func antigravityPartialTestAccount() *Account {
	return &Account{
		ID:       81,
		Platform: PlatformAntigravity,
		Type:     AccountTypeOAuth,
		Status:   StatusActive,
		Credentials: map[string]any{
			"access_token": "token",
			"project_id":   "project",
			"plan_type":    "Free",
		},
	}
}

func TestFetchQuota_SummaryFailureMarksPartialWithoutError(t *testing.T) {
	t.Setenv(antigravityForwardBaseURLEnv, "")
	newAntigravitySummaryFailingServer(t)

	res, err := NewAntigravityQuotaFetcher(nil, &config.Config{}).FetchQuota(context.Background(), antigravityPartialTestAccount(), "")

	require.NoError(t, err)
	info := res.UsageInfo
	require.True(t, info.AntigravityQuotaPartial)
	require.Equal(t, "quota_summary_failed", info.ErrorCode)
	require.Empty(t, info.Error)
	require.Empty(t, info.AntigravityQuotaGroups)
	require.InDelta(t, 40.0, info.AntigravityQuota["gemini-3-flash"].Utilization, 0.001, "per-model quota still reported")

	raw, err := json.Marshal(info)
	require.NoError(t, err)
	var body map[string]any
	require.NoError(t, json.Unmarshal(raw, &body))
	require.Equal(t, true, body["antigravity_quota_partial"])
	require.Equal(t, "quota_summary_failed", body["error_code"])
	require.NotContains(t, body, "error")
}

func TestGetAntigravityUsage_SummaryFailureStillSavesCatalog(t *testing.T) {
	t.Setenv(antigravityForwardBaseURLEnv, "")
	newAntigravitySummaryFailingServer(t)
	repo := &accountUsageCodexProbeRepo{updateExtraCh: make(chan map[string]any, 1)}
	svc := &AccountUsageService{
		accountRepo:             repo,
		antigravityQuotaFetcher: NewAntigravityQuotaFetcher(nil, &config.Config{}),
		cache:                   NewUsageCache(),
	}

	usage, err := svc.getAntigravityUsage(context.Background(), antigravityPartialTestAccount(), true)

	require.NoError(t, err)
	require.True(t, usage.AntigravityQuotaPartial)
	select {
	case updates := <-repo.updateExtraCh:
		require.Contains(t, updates, AntigravityCatalogKey)
	default:
		t.Fatal("a partial quota read must still persist the model catalog")
	}
}

func TestUsageFailureInfo_QuotaSummaryFailedIsNotAFailure(t *testing.T) {
	t.Parallel()
	failed, credentialInvalid, msg := usageFailureInfo(&UsageInfo{
		AntigravityQuotaPartial: true,
		ErrorCode:               errorCodeQuotaSummaryFailed,
	})
	require.False(t, failed)
	require.False(t, credentialInvalid)
	require.Empty(t, msg)
}
