//go:build unit

package service

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/pkg/adminaccess"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

type claudeHoldTestRepo struct {
	rotatedClaudeTokenRepo
	dispatch   string
	storeErr   error
	verdictErr error
	digest     []byte
	accepted   bool
	writes     int
}

func (r *claudeHoldTestRepo) SetClaudeCredentialVerdict(_ context.Context, _ int64, digest []byte, accepted bool) error {
	if r.verdictErr != nil {
		return r.verdictErr
	}
	r.digest, r.accepted = digest, accepted
	r.writes++
	if !accepted {
		r.dispatch = ""
	}
	return nil
}
func (r *claudeHoldTestRepo) ClaudeDispatchToken(context.Context, int64) (string, error) {
	return r.dispatch, r.storeErr
}
func (r *claudeHoldTestRepo) UpdateCredentials(context.Context, int64, map[string]any) error {
	return r.storeErr
}

type claudeHoldUsage struct {
	ClaudeUsageFetcher
	err error
}

func (f claudeHoldUsage) FetchUsageWithOptions(context.Context, *ClaudeUsageFetchOptions) (*ClaudeUsageResponse, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &ClaudeUsageResponse{}, nil
}

func TestClaudeCredentialHold(t *testing.T) {
	ctx := context.Background()
	past := time.Now().Add(-time.Hour)
	account := &Account{ID: 71, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Status: StatusActive, Schedulable: true,
		TempUnschedulableUntil: &past, Extra: map[string]any{ClaudeCredentialHoldKey: true},
		Credentials: map[string]any{"access_token": "rejected", "expires_at": time.Now().Add(time.Hour).Format(time.RFC3339)}}
	repo := &claudeHoldTestRepo{}
	gateway := &GatewayService{accountRepo: repo}
	require.False(t, account.IsSchedulable())
	require.True(t, (&ClaudeTokenRefresher{}).NeedsRefresh(account, time.Minute))
	require.False(t, account.IsCredentialUsableForShadow())
	_, _, err := gateway.GetAccessToken(ctx, account)
	require.Error(t, err)

	delete(account.Extra, ClaudeCredentialHoldKey) // stale worker snapshot
	token, _, err := gateway.GetAccessToken(ctx, account)
	require.Error(t, err)
	require.Empty(t, token)
	repo.dispatch = "replacement"
	token, _, err = gateway.GetAccessToken(ctx, account)
	require.NoError(t, err)
	require.Equal(t, "replacement", token)
	repo.storeErr = errors.New("database unavailable")
	require.Error(t, persistRefreshedAccountCredentials(ctx, repo, account, map[string]any{"access_token": "replacement"}))
	require.Zero(t, repo.writes)
	repo.storeErr = nil
	require.NoError(t, persistRefreshedAccountCredentials(ctx, repo, account, map[string]any{"access_token": "replacement"}))
	sum := sha256.Sum256([]byte("replacement"))
	require.Equal(t, sum[:], repo.digest)
	require.True(t, repo.accepted)
	account.Credentials["expires_at"] = past.Format(time.RFC3339)
	require.False(t, account.IsSchedulable())

	usage := &AccountUsageService{accountRepo: repo, usageFetcher: claudeHoldUsage{err: ErrClaudeUsageUnauthorized}}
	_, err = usage.fetchOAuthUsageRaw(ctx, account)
	require.ErrorIs(t, err, ErrClaudeUsageUnauthorized)
	require.False(t, repo.accepted)
	require.Equal(t, sum[:], repo.digest)
	require.Equal(t, 2, repo.writes)
	usage.usageFetcher = claudeHoldUsage{err: errors.New("transport failure")}
	_, err = usage.fetchOAuthUsageRaw(ctx, account)
	require.Error(t, err)
	require.Equal(t, 2, repo.writes)
}

func TestClaudeCredentialHoldBlocksSecondForwardWithStaleSnapshot(t *testing.T) {
	ctx := context.Background()
	account := &Account{ID: 71, Platform: PlatformAnthropic, Type: AccountTypeOAuth,
		Status: StatusActive, Schedulable: true,
		Credentials: map[string]any{"access_token": "stale-cache", "refresh_token": "refresh"}}
	latest := *account
	latest.Credentials = map[string]any{"access_token": "wire-token", "refresh_token": "refresh"}
	repo := &claudeHoldTestRepo{rotatedClaudeTokenRepo: rotatedClaudeTokenRepo{account: &latest}, dispatch: "wire-token"}
	calls := 0
	cfg := &config.Config{}
	s := &GatewayService{accountRepo: repo, cfg: cfg, rateLimitService: &RateLimitService{accountRepo: repo, cfg: cfg},
		httpUpstream: &systemOneHTTPUpstream{do: func(req *http.Request) (*http.Response, error) {
			calls++
			require.Equal(t, "Bearer wire-token", getHeaderRaw(req.Header, "authorization"))
			return &http.Response{StatusCode: http.StatusUnauthorized, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"error":{"message":"expired"}}`))}, nil
		}}}
	for _, wantStatus := range []int{http.StatusUnauthorized, http.StatusServiceUnavailable} {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
		parsed, err := ParseGatewayRequest(NewRequestBodyRef([]byte(`{"model":"claude-sonnet-4-6","max_tokens":8,"messages":[{"role":"user","content":"hello"}]}`)), PlatformAnthropic)
		require.NoError(t, err)
		_, err = s.Forward(ctx, c, account, parsed)
		var failover *UpstreamFailoverError
		require.ErrorAs(t, err, &failover)
		require.Equal(t, wantStatus, failover.StatusCode)
		require.False(t, c.Writer.Written())
	}
	require.Equal(t, 1, calls)
	digest := sha256.Sum256([]byte("wire-token"))
	require.Equal(t, digest[:], repo.digest)
}

func TestClaudeCredentialHoldOldUsageErrorDoesNotSurviveRotation(t *testing.T) {
	account := &Account{ID: 71, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Credentials: map[string]any{"access_token": "new"}}
	cache := NewUsageCache()
	cache.apiCache.Store(account.ID, &apiUsageCache{credentialHash: sha256.Sum256([]byte("old")), err: ErrClaudeUsageUnauthorized, timestamp: time.Now()})
	s := &AccountUsageService{accountRepo: &stubQuotaAccountRepo{}, cache: cache, usageFetcher: claudeHoldUsage{}}
	result, err := s.getUsageForAccount(context.Background(), account, false)
	require.NoError(t, err)
	require.NotNil(t, result)
}

type heldBatchRepo struct {
	claudeHoldTestRepo
	account *Account
}

func (r *heldBatchRepo) UpdateExtra(context.Context, int64, map[string]any) error {
	return nil
}

func (r *heldBatchRepo) GetByIDs(context.Context, []int64) ([]*Account, error) {
	return []*Account{r.account}, nil
}

func TestForcedBatchVerifiesReplacementClaudeCredential(t *testing.T) {
	for _, rejected := range []bool{false, true} {
		repo := &heldBatchRepo{account: &Account{ID: 71, Platform: PlatformAnthropic, Type: AccountTypeOAuth,
			Credentials: map[string]any{"access_token": "replacement"}, Extra: map[string]any{ClaudeCredentialHoldKey: true}}}
		fetch := claudeHoldUsage{}
		if rejected {
			fetch.err = ErrClaudeUsageUnauthorized
		}
		svc := &AccountUsageService{accountRepo: repo, cache: NewUsageCache(), usageFetcher: fetch, usageLogRepo: &usageBatchLogRepoStub{}}
		_, failures, err := svc.GetUsageBatch(context.Background(), []int64{71, 72}, true)
		require.NoError(t, err)
		require.NotEmpty(t, failures[72])
		require.Equal(t, rejected, failures[71] != "")
		require.Equal(t, 1, repo.writes)
		sum := sha256.Sum256([]byte("replacement"))
		require.Equal(t, sum[:], repo.digest)
		require.Equal(t, !rejected, repo.accepted)
	}
}

func TestRestrictedAdminProbeDoesNotPoisonHoldVerificationCache(t *testing.T) {
	account := &Account{ID: 71, Platform: PlatformAnthropic, Type: AccountTypeOAuth,
		Credentials: map[string]any{"access_token": "replacement"}, Extra: map[string]any{ClaudeCredentialHoldKey: true}}
	repo := &heldBatchRepo{account: account}
	svc := &AccountUsageService{accountRepo: repo, cache: NewUsageCache(), usageFetcher: claudeHoldUsage{}, usageLogRepo: &usageBatchLogRepoStub{}}

	restrictedCtx := adminaccess.WithPrincipal(context.Background(), &adminaccess.Principal{
		Policy: adminaccess.Policy{
			Rules: []adminaccess.Rule{{
				Permissions:      []string{"accounts.usage.read"},
				Platforms:        []string{PlatformAnthropic},
				AccountTypes:     []string{AccountTypeOAuth},
				IncludeUngrouped: true,
			}},
		},
	})
	_, err := svc.getUsageForAccount(restrictedCtx, account, false)
	require.NoError(t, err)
	require.Equal(t, 0, repo.writes, "restricted admin must not clear credential hold")

	// Full admin non-forced call immediately afterward must bypass any restricted result and clear the hold.
	_, err = svc.getUsageForAccount(context.Background(), account, false)
	require.NoError(t, err)
	require.Equal(t, 1, repo.writes, "full admin must verify and clear hold despite prior restricted probe")
	require.True(t, repo.accepted)
}

func TestVerdictPersistErrorIsNotNegativeCached(t *testing.T) {
	account := &Account{ID: 71, Platform: PlatformAnthropic, Type: AccountTypeOAuth,
		Credentials: map[string]any{"access_token": "replacement"}, Extra: map[string]any{ClaudeCredentialHoldKey: true}}
	repo := &heldBatchRepo{account: account}
	repo.verdictErr = errors.New("transient db error")
	svc := &AccountUsageService{accountRepo: repo, cache: NewUsageCache(), usageFetcher: claudeHoldUsage{}, usageLogRepo: &usageBatchLogRepoStub{}}

	_, err := svc.getUsageForAccount(context.Background(), account, false)
	require.Error(t, err)
	_, cached := svc.cache.apiCache.Load(account.ID)
	require.False(t, cached, "local verdict persistence error must not be negative-cached")
}
