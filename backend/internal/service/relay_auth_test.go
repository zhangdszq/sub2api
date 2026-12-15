package service

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/model"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

type relayIncidentRepo struct {
	AccountRepository
	row                                 *Account
	holds, ordinary, checked, recovered int
	healthy                             bool
	probeApplied                        bool
	probeProof                          string
}

func (r *relayIncidentRepo) GetByID(context.Context, int64) (*Account, error) { return r.row, nil }
func (r *relayIncidentRepo) SetError(context.Context, int64, string) error    { r.ordinary++; return nil }
func (r *relayIncidentRepo) HoldRelayAuth(context.Context, *Account, string) (bool, error) {
	r.holds++
	return false, nil
}
func (r *relayIncidentRepo) RecordRelayProbe(_ context.Context, _ *Account, _ RelayAuthCheck, pass bool) (string, bool, error) {
	r.checked++
	r.healthy = pass
	if !r.probeApplied {
		return "", false, nil
	}
	if !pass {
		return "", true, nil
	}
	return r.probeProof, true, nil
}
func (r *relayIncidentRepo) RecoverRelayAuth(context.Context, *Account, RelayAuthCheck) (bool, error) {
	r.recovered++
	return true, nil
}

func relayIncidentFixture() (*Account, RelayAuthCheck) {
	q := RelayAuthCheck{EventID: uuid.NewString(), Node: "region", Pool: "POOL", BaseURL: "https://relay.example.com", GroupID: 3, KeyID: 9, ObservedMS: time.Now().UnixMilli()}
	q.KeyProof = fmt.Sprintf("%x", sha256.Sum256([]byte(q.EventID+":saved")))
	return &Account{ID: 1, Platform: PlatformAnthropic, Type: AccountTypeAPIKey, Status: StatusError, ErrorMessage: RelayAuthError,
		Credentials: map[string]any{"base_url": q.BaseURL, "api_key": "saved"},
		Extra: map[string]any{"anytoken_cluster_code": q.Pool, "anytoken_relay_node_code": q.Node,
			relayAuthHoldKey: map[string]any{"event_id": q.EventID, "reason": "relay_401", "was_schedulable": true, "manual_only": false}}}, q
}

func TestRelayAuthOwnershipIsNotInferredFromText(t *testing.T) {
	a, _ := relayIncidentFixture()
	a.Status, a.ErrorMessage, a.Schedulable = StatusActive, "", true
	delete(a.Extra, relayAuthHoldKey)
	repo := &relayIncidentRepo{row: a}
	s := RateLimitService{accountRepo: repo, cfg: upstreamModelSyncTestConfig()}
	for _, code := range []int{502, 401} {
		s.HandleUpstreamError(context.Background(), a, code, http.Header{}, []byte(`{"error":{"message":"OAuth access token revoked"}}`))
	}
	require.Equal(t, 1, repo.holds)
	require.Zero(t, repo.ordinary, "stale event write must not fall through")
	delete(a.Extra, "anytoken_relay_node_code")
	s.HandleUpstreamError(context.Background(), a, 401, http.Header{}, nil)
	require.Equal(t, 1, repo.ordinary)
}

func TestRelayAuthRecoveryRejectsChangedStateAndIndependentLimits(t *testing.T) {
	future := time.Now().Add(time.Hour)
	for name, mutate := range map[string]func(*Account, *RelayAuthCheck){
		"legacy":    func(a *Account, q *RelayAuthCheck) { delete(a.Extra, relayAuthHoldKey) },
		"old-event": func(a *Account, q *RelayAuthCheck) { q.EventID = uuid.NewString() },
		"node":      func(a *Account, q *RelayAuthCheck) { q.Node = "elsewhere" },
		"pool":      func(a *Account, q *RelayAuthCheck) { q.Pool = "other" },
		"key":       func(a *Account, q *RelayAuthCheck) { a.Credentials["api_key"] = "rotated" },
		"url":       func(a *Account, q *RelayAuthCheck) { q.BaseURL = "https://other.example" },
		"late":      func(a *Account, q *RelayAuthCheck) { q.ObservedMS -= 16000 },
		"future":    func(a *Account, q *RelayAuthCheck) { q.ObservedMS += 4000 },
		"manual":    func(a *Account, q *RelayAuthCheck) { a.Status = "inactive" },
		"repeat":    func(a *Account, q *RelayAuthCheck) { a.Extra[relayAuthHoldKey].(map[string]any)["manual_only"] = true },
		"capacity":  func(a *Account, q *RelayAuthCheck) { a.Extra["anytoken_capacity_paused"] = true },
		"rate":      func(a *Account, q *RelayAuthCheck) { a.RateLimitResetAt = &future },
		"overload":  func(a *Account, q *RelayAuthCheck) { a.OverloadUntil = &future },
		"temp":      func(a *Account, q *RelayAuthCheck) { a.TempUnschedulableUntil = &future },
		"quota":     func(a *Account, q *RelayAuthCheck) { a.Extra["quota_limit"] = 1.0; a.Extra["quota_used"] = 1.0 },
		"model": func(a *Account, q *RelayAuthCheck) {
			a.Extra["model_rate_limits"] = map[string]any{"model": map[string]any{"rate_limit_reset_at": future.Format(time.RFC3339)}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			a, q := relayIncidentFixture()
			require.True(t, q.eligible(a, time.Now()))
			mutate(a, &q)
			q.ProbeID = uuid.NewString()
			repo := &relayIncidentRepo{row: a}
			s := &AccountTestService{accountRepo: repo}
			result, err := s.CheckRelayAuth(context.Background(), 1, q)
			require.NoError(t, err)
			require.Equal(t, "blocked", result.State)
			require.Zero(t, repo.recovered)
			require.Zero(t, repo.checked)
		})
	}
}

func TestRelayAuthProbesUseSavedKeyAcrossPlatforms(t *testing.T) {
	for _, platform := range []string{PlatformAnthropic, PlatformOpenAI, PlatformAntigravity} {
		for _, status := range []int{200, 401} {
			a, q := relayIncidentFixture()
			a.Platform = platform
			repo := &relayIncidentRepo{row: a, probeApplied: true, probeProof: "proof"}
			headers := http.Header{}
			headers.Set(RelayConcurrencyHeader, "10")
			up := &httpUpstreamRecorder{resp: &http.Response{StatusCode: status, Header: headers, Body: io.NopCloser(strings.NewReader(`{"data":[]}`))}}
			svc := &AccountTestService{accountRepo: repo, httpUpstream: up, cfg: upstreamModelSyncTestConfig()}
			result, err := svc.CheckRelayAuth(context.Background(), 1, q)
			require.NoError(t, err)
			require.Equal(t, 1, repo.checked)
			require.Equal(t, status == 200, repo.healthy)
			require.Equal(t, status == 200, result.State == "verified")
			require.Zero(t, repo.recovered)
			require.Equal(t, http.MethodGet, up.lastReq.Method)
			require.Equal(t, q.BaseURL+"/v1/models", up.lastReq.URL.String())
			if platform == PlatformAnthropic {
				require.Equal(t, "saved", up.lastReq.Header.Get("x-api-key"))
			} else {
				require.Equal(t, "Bearer saved", up.lastReq.Header.Get("Authorization"))
			}
		}
	}
}

func TestCheckRelayAuthReturnsBlockedWhenProbeCASMisses(t *testing.T) {
	a, q := relayIncidentFixture()
	repo := &relayIncidentRepo{row: a, probeApplied: false}
	headers := http.Header{}
	headers.Set(RelayConcurrencyHeader, "10")
	up := &httpUpstreamRecorder{resp: &http.Response{StatusCode: http.StatusOK, Header: headers, Body: io.NopCloser(strings.NewReader(`{"data":[]}`))}}
	svc := &AccountTestService{accountRepo: repo, httpUpstream: up, cfg: upstreamModelSyncTestConfig()}

	result, err := svc.CheckRelayAuth(context.Background(), 1, q)
	require.NoError(t, err)
	require.Equal(t, 1, repo.checked)
	require.Equal(t, "blocked", result.State)
	require.Empty(t, result.ProbeID)
}

func TestRelayAuthEpochParsingAndBaseURLNormalization(t *testing.T) {
	require.Zero(t, (*Account)(nil).RelayAuthEpoch())
	require.Zero(t, (&Account{}).RelayAuthEpoch())
	require.Equal(t, int64(3), (&Account{Extra: map[string]any{relayAuthEpochKey: int64(3)}}).RelayAuthEpoch())
	require.Equal(t, int64(4), (&Account{Extra: map[string]any{relayAuthEpochKey: int(4)}}).RelayAuthEpoch())
	require.Equal(t, int64(5), (&Account{Extra: map[string]any{relayAuthEpochKey: float64(5)}}).RelayAuthEpoch())
	require.Equal(t, int64(6), (&Account{Extra: map[string]any{relayAuthEpochKey: json.Number("6")}}).RelayAuthEpoch())
	require.Zero(t, (&Account{Extra: map[string]any{relayAuthEpochKey: float64(1.5)}}).RelayAuthEpoch())
	require.Zero(t, (&Account{Extra: map[string]any{relayAuthEpochKey: -1}}).RelayAuthEpoch())

	a, q := relayIncidentFixture()
	a.Credentials["base_url"] = "HTTPS://RELAY.EXAMPLE.COM/"
	q.BaseURL = "https://relay.example.com"
	require.True(t, q.eligible(a, time.Now()))
}

type appliedRelayHoldRepo struct {
	relayIncidentRepo
}

func (r *appliedRelayHoldRepo) HoldRelayAuth(context.Context, *Account, string) (bool, error) {
	r.holds++
	return true, nil
}

func TestOpenAIManagedRelay401Keeps15sBridgeInsteadOf2MinuteBlock(t *testing.T) {
	a, _ := relayIncidentFixture()
	a.Platform = PlatformOpenAI
	a.Status, a.ErrorMessage, a.Schedulable = StatusActive, "", true
	delete(a.Extra, relayAuthHoldKey)

	repo := &appliedRelayHoldRepo{relayIncidentRepo: relayIncidentRepo{row: a}}
	rl := &RateLimitService{accountRepo: repo, cfg: upstreamModelSyncTestConfig(), runtimeBlocker: nil}
	openaiSvc := &OpenAIGatewayService{rateLimitService: rl}
	rl.runtimeBlocker = openaiSvc

	before := time.Now()
	shouldDisable := openaiSvc.handleOpenAIAccountUpstreamError(context.Background(), a, http.StatusUnauthorized, http.Header{}, []byte(`{"error":{"message":"invalid_api_key"}}`))
	require.True(t, shouldDisable)
	require.Equal(t, 1, repo.holds)

	rawUntil, ok := openaiSvc.openaiAccountRuntimeBlockUntil.Load(a.ID)
	require.True(t, ok, "holdRelayAuth must install the short 15s bridge block")
	until := rawUntil.(time.Time)
	require.WithinDuration(t, before.Add(15*time.Second), until, 3*time.Second,
		"OpenAI managed relay 401 must not be extended to the 2-minute bridge cooldown")
}

func TestErrorPassthroughRuleMasksUpstream401To502(t *testing.T) {
	gin.SetMode(gin.TestMode)
	code401 := http.StatusUnauthorized
	for _, tc := range []struct {
		name string
		rule *model.ErrorPassthroughRule
	}{
		{
			name: "passthrough_code_true",
			rule: &model.ErrorPassthroughRule{
				ID: 1, Name: "r1", Enabled: true, Priority: 1,
				ErrorCodes: []int{401}, Platforms: []string{"openai"},
				PassthroughCode: true, PassthroughBody: false,
			},
		},
		{
			name: "explicit_response_code_401",
			rule: &model.ErrorPassthroughRule{
				ID: 2, Name: "r2", Enabled: true, Priority: 1,
				ErrorCodes: []int{500}, Platforms: []string{"openai"},
				PassthroughCode: false, ResponseCode: &code401, PassthroughBody: false,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			svc := &ErrorPassthroughService{}
			svc.setLocalCache([]*model.ErrorPassthroughRule{tc.rule})
			BindErrorPassthroughService(c, svc)

			upstream := tc.rule.ErrorCodes[0]
			status, _, _, matched := applyErrorPassthroughRule(c, PlatformOpenAI, upstream, []byte(`{"error":{"message":"bad key"}}`), http.StatusBadGateway, "upstream_error", "Upstream request failed")
			require.True(t, matched)
			require.Equal(t, http.StatusBadGateway, status)
		})
	}
}

func TestOpenAIStreamAndWSError401DoesNotHoldManagedRelay(t *testing.T) {
	makeRelay := func() *Account {
		a, _ := relayIncidentFixture()
		a.Platform = PlatformOpenAI
		a.Status, a.ErrorMessage, a.Schedulable = StatusActive, "", true
		delete(a.Extra, relayAuthHoldKey)
		return a
	}

	t.Run("sse_response_failed_401_does_not_hold_relay", func(t *testing.T) {
		a := makeRelay()
		repo := &appliedRelayHoldRepo{relayIncidentRepo: relayIncidentRepo{row: a}}
		rl := &RateLimitService{accountRepo: repo, cfg: upstreamModelSyncTestConfig()}
		openaiSvc := &OpenAIGatewayService{rateLimitService: rl}

		payload := []byte(`{"type":"response.failed","response":{"error":{"status_code":401,"code":"invalid_api_key","type":"authentication_error","message":"Incorrect API key provided"}}}`)
		status, shouldDisable := openaiSvc.handleOpenAIStreamTerminalAccountSideEffects(nil, a, payload, "Incorrect API key provided", http.Header{}, "gpt-5.4")
		require.Equal(t, http.StatusUnauthorized, status)
		require.False(t, shouldDisable)
		require.Zero(t, repo.holds, "stream response.failed 401 belongs to regional member and must not hold relay")
		require.Zero(t, repo.ordinary)
	})

	t.Run("sse_deactivated_workspace_403_does_not_disable_relay", func(t *testing.T) {
		a := makeRelay()
		repo := &appliedRelayHoldRepo{relayIncidentRepo: relayIncidentRepo{row: a}}
		rl := &RateLimitService{accountRepo: repo, cfg: upstreamModelSyncTestConfig()}
		openaiSvc := &OpenAIGatewayService{rateLimitService: rl}

		payload := []byte(`{"type":"response.failed","response":{"error":{"status_code":403,"code":"deactivated_workspace","message":"workspace deactivated"}}}`)
		_, shouldDisable := openaiSvc.handleOpenAIStreamTerminalAccountSideEffects(nil, a, payload, "workspace deactivated", http.Header{}, "gpt-5.4")
		require.False(t, shouldDisable)
		require.Zero(t, repo.holds)
		require.Zero(t, repo.ordinary)
	})

	t.Run("sse_structured_403_invalid_api_key_does_not_disable_relay", func(t *testing.T) {
		a := makeRelay()
		repo := &appliedRelayHoldRepo{relayIncidentRepo: relayIncidentRepo{row: a}}
		rl := &RateLimitService{accountRepo: repo, cfg: upstreamModelSyncTestConfig()}
		openaiSvc := &OpenAIGatewayService{rateLimitService: rl}

		payload := []byte(`{"type":"response.failed","response":{"error":{"status_code":403,"code":"invalid_api_key","type":"authentication_error","message":"Incorrect API key provided"}}}`)
		status, shouldDisable := openaiSvc.handleOpenAIStreamTerminalAccountSideEffects(nil, a, payload, "Incorrect API key provided", http.Header{}, "gpt-5.4")
		require.Equal(t, http.StatusForbidden, status)
		require.False(t, shouldDisable)
		require.Zero(t, repo.holds)
		require.Zero(t, repo.ordinary, "structured stream 403 must not reach ordinary 403 penalty machinery")
	})

	t.Run("ws_structured_403_invalid_api_key_does_not_disable_relay", func(t *testing.T) {
		a := makeRelay()
		repo := &appliedRelayHoldRepo{relayIncidentRepo: relayIncidentRepo{row: a}}
		rl := &RateLimitService{accountRepo: repo, cfg: upstreamModelSyncTestConfig()}
		openaiSvc := &OpenAIGatewayService{rateLimitService: rl}

		payload := []byte(`{"type":"response.failed","response":{"error":{"status_code":403,"code":"invalid_api_key","type":"authentication_error","message":"Incorrect API key provided"}}}`)
		handled := openaiSvc.handleOpenAIWSFailureAccountSideEffects(context.Background(), a, "gpt-5.4", http.Header{}, payload)
		require.True(t, handled)
		require.Zero(t, repo.holds)
		require.Zero(t, repo.ordinary)
	})

	t.Run("ws_event_401_does_not_hold_relay", func(t *testing.T) {
		a := makeRelay()
		repo := &appliedRelayHoldRepo{relayIncidentRepo: relayIncidentRepo{row: a}}
		rl := &RateLimitService{accountRepo: repo, cfg: upstreamModelSyncTestConfig()}
		openaiSvc := &OpenAIGatewayService{rateLimitService: rl}

		payload := []byte(`{"type":"response.failed","response":{"error":{"status_code":401,"code":"invalid_api_key","message":"unauthorized"}}}`)
		handled := openaiSvc.handleOpenAIWSFailureAccountSideEffects(context.Background(), a, "gpt-5.4", http.Header{}, payload)
		require.True(t, handled)
		require.Zero(t, repo.holds, "post-handshake WS frame 401 must not hold relay")
		require.Zero(t, repo.ordinary)
	})
}

func TestOpenAIWSHandshake401HoldsManagedRelay(t *testing.T) {
	a, _ := relayIncidentFixture()
	a.Platform = PlatformOpenAI
	a.Status, a.ErrorMessage, a.Schedulable = StatusActive, "", true
	delete(a.Extra, relayAuthHoldKey)

	repo := &appliedRelayHoldRepo{relayIncidentRepo: relayIncidentRepo{row: a}}
	rl := &RateLimitService{accountRepo: repo, cfg: upstreamModelSyncTestConfig()}
	openaiSvc := &OpenAIGatewayService{rateLimitService: rl}

	dialErr := &openAIWSDialError{
		StatusCode:   http.StatusUnauthorized,
		ResponseBody: []byte(`{"error":{"type":"authentication_error","message":"invalid api key"}}`),
		Err:          fmt.Errorf("unexpected status 401"),
	}
	openaiSvc.handleOpenAIWSDialTransientFailure(context.Background(), a, "gpt-5.4", dialErr)
	require.Equal(t, 1, repo.holds, "WS handshake 401 rejects relay credential and must hold relay")
	require.Zero(t, repo.ordinary)

	// Non-managed API key account retains prior behavior on WS dial 401.
	plain := &Account{ID: 99, Platform: PlatformOpenAI, Type: AccountTypeAPIKey, Status: StatusActive, Schedulable: true}
	openaiSvc.handleOpenAIWSDialTransientFailure(context.Background(), plain, "gpt-5.4", dialErr)
	require.Equal(t, 1, repo.holds)
	require.Zero(t, repo.ordinary)
}

func TestManagedRelay401PrecedenceOverPoolModeCustomCodesAndTempUnsched(t *testing.T) {
	newRelay := func(creds map[string]any) *Account {
		a, _ := relayIncidentFixture()
		a.Status, a.ErrorMessage, a.Schedulable = StatusActive, "", true
		delete(a.Extra, relayAuthHoldKey)
		for k, v := range creds {
			a.Credentials[k] = v
		}
		return a
	}

	t.Run("pool_mode_still_holds_managed_relay", func(t *testing.T) {
		a := newRelay(map[string]any{"pool_mode": true})
		repo := &appliedRelayHoldRepo{relayIncidentRepo: relayIncidentRepo{row: a}}
		rl := &RateLimitService{accountRepo: repo, cfg: upstreamModelSyncTestConfig()}
		require.Equal(t, ErrorPolicyMatched, rl.CheckErrorPolicy(context.Background(), a, http.StatusUnauthorized, nil))
		require.True(t, rl.HandleUpstreamError(context.Background(), a, http.StatusUnauthorized, http.Header{}, nil))
		require.Equal(t, 1, repo.holds)
	})

	t.Run("custom_error_codes_excluding_401_still_holds_managed_relay", func(t *testing.T) {
		a := newRelay(map[string]any{
			"custom_error_codes_enabled": true,
			"custom_error_codes":         []any{float64(429), float64(503)},
		})
		repo := &appliedRelayHoldRepo{relayIncidentRepo: relayIncidentRepo{row: a}}
		rl := &RateLimitService{accountRepo: repo, cfg: upstreamModelSyncTestConfig()}
		gw := &GatewayService{}
		require.False(t, gw.shouldRetryUpstreamError(a, http.StatusUnauthorized))
		require.Equal(t, ErrorPolicyMatched, rl.CheckErrorPolicy(context.Background(), a, http.StatusUnauthorized, nil))
		require.True(t, rl.HandleUpstreamError(context.Background(), a, http.StatusUnauthorized, http.Header{}, nil))
		require.Equal(t, 1, repo.holds)
	})

	t.Run("ordinary_account_keeps_pool_mode_and_custom_code_skip", func(t *testing.T) {
		a := &Account{
			ID: 77, Platform: PlatformAnthropic, Type: AccountTypeAPIKey, Status: StatusActive, Schedulable: true,
			Credentials: map[string]any{
				"api_key":                    "ordinary",
				"custom_error_codes_enabled": true,
				"custom_error_codes":         []any{float64(429), float64(503)},
			},
		}
		repo := &appliedRelayHoldRepo{relayIncidentRepo: relayIncidentRepo{row: a}}
		rl := &RateLimitService{accountRepo: repo, cfg: upstreamModelSyncTestConfig()}
		require.Equal(t, ErrorPolicySkipped, rl.CheckErrorPolicy(context.Background(), a, http.StatusUnauthorized, nil))
		require.False(t, rl.HandleUpstreamError(context.Background(), a, http.StatusUnauthorized, http.Header{}, nil))
		require.Zero(t, repo.holds)
		require.Zero(t, repo.ordinary)
	})
}

func TestOpenAIModelsDiscovery401HoldsManagedRelay(t *testing.T) {
	for _, tc := range []struct {
		name  string
		call  func(svc *OpenAIGatewayService, a *Account) error
	}{
		{
			name: "standard_models_list",
			call: func(svc *OpenAIGatewayService, a *Account) error {
				_, err := svc.FetchOpenAIModelsList(context.Background(), a)
				return err
			},
		},
		{
			name: "codex_models_manifest",
			call: func(svc *OpenAIGatewayService, a *Account) error {
				_, err := svc.FetchCodexModelsManifest(context.Background(), a, CodexCanonicalClientVersion(), "")
				return err
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, _ := relayIncidentFixture()
			a.Platform = PlatformOpenAI
			a.Status, a.ErrorMessage, a.Schedulable = StatusActive, "", true
			delete(a.Extra, relayAuthHoldKey)

			repo := &appliedRelayHoldRepo{relayIncidentRepo: relayIncidentRepo{row: a}}
			rl := &RateLimitService{accountRepo: repo, cfg: upstreamModelSyncTestConfig()}
			up := &httpUpstreamRecorder{resp: &http.Response{
				StatusCode: http.StatusUnauthorized,
				Header:     http.Header{"Www-Authenticate": []string{"Bearer"}},
				Body:       io.NopCloser(strings.NewReader(`{"error":{"message":"invalid relay key"}}`)),
			}}
			svc := &OpenAIGatewayService{
				accountRepo:      repo,
				rateLimitService: rl,
				httpUpstream:     up,
				cfg:              upstreamModelSyncTestConfig(),
			}

			err := tc.call(svc, a)
			require.Error(t, err)
			require.Equal(t, 1, repo.holds, "managed relay 401 on models discovery must record hold")

			// Ordinary custom API key provider must not be disabled on /models 401.
			plain := &Account{
				ID: 88, Platform: PlatformOpenAI, Type: AccountTypeAPIKey, Status: StatusActive, Schedulable: true,
				Credentials: map[string]any{"api_key": "custom", "base_url": "https://custom.example.com"},
			}
			up.resp = &http.Response{
				StatusCode: http.StatusUnauthorized,
				Header:     http.Header{},
				Body:       io.NopCloser(strings.NewReader(`{"error":{"message":"nope"}}`)),
			}
			err = tc.call(svc, plain)
			require.Error(t, err)
			require.Equal(t, 1, repo.holds)
			require.Zero(t, repo.ordinary)
		})
	}
}

type relayAdminAccountBillingStub struct {
	AccountRepository
	row          *Account
	lastSettings AccountBillingSettingsUpdate
	updates      int
}

func (s *relayAdminAccountBillingStub) GetByID(context.Context, int64) (*Account, error) {
	cp := *s.row
	cp.Credentials = make(map[string]any, len(s.row.Credentials))
	for k, v := range s.row.Credentials {
		cp.Credentials[k] = v
	}
	cp.Extra = make(map[string]any, len(s.row.Extra))
	for k, v := range s.row.Extra {
		cp.Extra[k] = v
	}
	cp.GroupIDs = append([]int64(nil), s.row.GroupIDs...)
	return &cp, nil
}

func (s *relayAdminAccountBillingStub) UpdateWithAccountBillingSettings(_ context.Context, _ *Account, settings AccountBillingSettingsUpdate) error {
	s.updates++
	s.lastSettings = settings
	return nil
}

func TestAdminUpdateAccountExpectedUpdatedAtAndPreserveHold(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	held, _ := relayIncidentFixture()
	held.UpdatedAt = now
	held.Schedulable = false
	held.GroupIDs = []int64{10}

	t.Run("stale_expected_updated_at_returns_conflict", func(t *testing.T) {
		stub := &relayAdminAccountBillingStub{row: held}
		svc := &adminServiceImpl{accountRepo: stub, accountBillingRepo: stub}
		stale := now.Add(-5 * time.Second).Format(time.RFC3339Nano)
		_, err := svc.UpdateAccount(context.Background(), held.ID, &UpdateAccountInput{
			ExpectedUpdatedAt: &stale,
			Status:            StatusActive,
		})
		require.ErrorIs(t, err, ErrAccountConcurrentUpdate)
		require.Zero(t, stub.updates)
	})

	t.Run("rolling_upgrade_routine_put_preserves_hold", func(t *testing.T) {
		stub := &relayAdminAccountBillingStub{row: held}
		svc := &adminServiceImpl{accountRepo: stub, accountBillingRepo: stub}
		conc := 20
		_, err := svc.UpdateAccount(context.Background(), held.ID, &UpdateAccountInput{
			Type:        AccountTypeAPIKey,
			Concurrency: &conc,
			Credentials: map[string]any{"base_url": held.Credentials["base_url"], "api_key": "saved"},
			Extra:       map[string]any{"anytoken_cluster_code": "POOL", "anytoken_relay_node_code": "region"},
		})
		require.NoError(t, err)
		require.Equal(t, 1, stub.updates)
		require.True(t, stub.lastSettings.PreserveRelayAuthHold)
		require.True(t, stub.lastSettings.RelayVersionFenced)
	})

	t.Run("rolling_upgrade_unversioned_active_status_put_rejected_on_held_relay", func(t *testing.T) {
		stub := &relayAdminAccountBillingStub{row: held}
		svc := &adminServiceImpl{accountRepo: stub, accountBillingRepo: stub}
		_, err := svc.UpdateAccount(context.Background(), held.ID, &UpdateAccountInput{
			Status:      StatusActive,
			Credentials: map[string]any{"base_url": held.Credentials["base_url"], "api_key": "saved"},
			Extra:       map[string]any{"anytoken_cluster_code": "POOL", "anytoken_relay_node_code": "region"},
		})
		require.ErrorIs(t, err, ErrAccountConcurrentUpdate)
		require.Zero(t, stub.updates, "unversioned rolling-upgrade PUT with status=active must not destroy a fresh hold")
	})

	t.Run("explicit_force_override_allows_operator_put_without_expected_updated_at", func(t *testing.T) {
		stub := &relayAdminAccountBillingStub{row: held}
		svc := &adminServiceImpl{accountRepo: stub, accountBillingRepo: stub}
		_, err := svc.UpdateAccount(context.Background(), held.ID, &UpdateAccountInput{
			Status:                     "inactive",
			ForceOverrideRelayAuthHold: true,
		})
		require.NoError(t, err)
		require.Equal(t, 1, stub.updates)
		require.False(t, stub.lastSettings.PreserveRelayAuthHold)
	})

	t.Run("credentials_change_does_not_silently_preserve_hold", func(t *testing.T) {
		stub := &relayAdminAccountBillingStub{row: held}
		svc := &adminServiceImpl{accountRepo: stub, accountBillingRepo: stub}
		currentRev := now.Format(time.RFC3339Nano)
		_, err := svc.UpdateAccount(context.Background(), held.ID, &UpdateAccountInput{
			ExpectedUpdatedAt: &currentRev,
			Credentials:       map[string]any{"base_url": held.Credentials["base_url"], "api_key": "saved", "model_mapping": map[string]any{"a": "b"}},
		})
		require.NoError(t, err)
		require.Equal(t, 1, stub.updates)
		require.False(t, stub.lastSettings.PreserveRelayAuthHold)
	})
}

type relayCASAPIKeyRepoStub struct {
	APIKeyRepository
	key        *APIKey
	lastFields APIKeyUpdateFields
	updated    int
}

func (r *relayCASAPIKeyRepoStub) GetByID(context.Context, int64) (*APIKey, error) {
	cp := *r.key
	return &cp, nil
}

func (r *relayCASAPIKeyRepoStub) Update(_ context.Context, _ *APIKey, fields APIKeyUpdateFields) error {
	r.updated++
	r.lastFields = fields
	return nil
}

type relayCASGroupRepoStub struct {
	GroupRepository
	group *Group
}

func (r *relayCASGroupRepoStub) GetByID(context.Context, int64) (*Group, error) {
	return r.group, nil
}

func TestAdminUpdateAPIKeyGroupConditionalCAS(t *testing.T) {
	existingGroup := int64(99)
	targetGroup := int64(55)
	expectedUnbound := int64(0)
	expectedOwner := int64(1)

	t.Run("rejects_key_bound_to_other_group", func(t *testing.T) {
		keyRepo := &relayCASAPIKeyRepoStub{key: &APIKey{ID: 7, UserID: 1, Status: StatusActive, GroupID: &existingGroup}}
		svc := &adminServiceImpl{apiKeyRepo: keyRepo}
		ctx := WithAdminAPIKeyGroupCondition(context.Background(), AdminAPIKeyGroupUpdateCondition{
			ExpectedGroupID: &expectedUnbound,
			ExpectedUserID:  &expectedOwner,
			RequireActive:   true,
		})
		_, err := svc.AdminUpdateAPIKeyGroupID(ctx, 7, &targetGroup)
		require.ErrorIs(t, err, ErrAPIKeyConcurrentUpdate)
		require.Zero(t, keyRepo.updated)
	})

	t.Run("propagates_cas_fields_to_repository_update", func(t *testing.T) {
		keyRepo := &relayCASAPIKeyRepoStub{key: &APIKey{ID: 7, UserID: 1, Status: StatusActive, GroupID: nil}}
		groupRepo := &relayCASGroupRepoStub{group: &Group{ID: targetGroup, Status: StatusActive}}
		svc := &adminServiceImpl{apiKeyRepo: keyRepo, groupRepo: groupRepo}
		ctx := WithAdminAPIKeyGroupCondition(context.Background(), AdminAPIKeyGroupUpdateCondition{
			ExpectedGroupID: &expectedUnbound,
			ExpectedUserID:  &expectedOwner,
			RequireActive:   true,
		})
		_, err := svc.AdminUpdateAPIKeyGroupID(ctx, 7, &targetGroup)
		require.NoError(t, err)
		require.Equal(t, 1, keyRepo.updated)
		require.NotNil(t, keyRepo.lastFields.ExpectedGroupID)
		require.Zero(t, *keyRepo.lastFields.ExpectedGroupID)
		require.NotNil(t, keyRepo.lastFields.ExpectedUserID)
		require.Equal(t, int64(1), *keyRepo.lastFields.ExpectedUserID)
		require.True(t, keyRepo.lastFields.RequireActive)
	})

	t.Run("rejects_stale_expected_updated_at_after_key_rotation", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Microsecond)
		stale := now.Add(-10 * time.Second).Format(time.RFC3339Nano)
		keyRepo := &relayCASAPIKeyRepoStub{key: &APIKey{ID: 7, UserID: 1, Status: StatusActive, GroupID: nil, UpdatedAt: now}}
		svc := &adminServiceImpl{apiKeyRepo: keyRepo}
		ctx := WithAdminAPIKeyGroupCondition(context.Background(), AdminAPIKeyGroupUpdateCondition{
			ExpectedGroupID:   &expectedUnbound,
			ExpectedUserID:    &expectedOwner,
			RequireActive:     true,
			ExpectedUpdatedAt: &stale,
		})
		_, err := svc.AdminUpdateAPIKeyGroupID(ctx, 7, &targetGroup)
		require.ErrorIs(t, err, ErrAPIKeyConcurrentUpdate)
		require.Zero(t, keyRepo.updated)
	})
}

func TestGrokManagedRelay401HoldsAndIgnoresNonAuthoritativeStreamErrors(t *testing.T) {
	makeGrokRelay := func(poolMode bool) *Account {
		a, _ := relayIncidentFixture()
		a.Platform = PlatformGrok
		a.Status, a.ErrorMessage, a.Schedulable = StatusActive, "", true
		delete(a.Extra, relayAuthHoldKey)
		if poolMode {
			a.Credentials["pool_mode"] = true
		}
		return a
	}

	for _, poolMode := range []bool{false, true} {
		t.Run(fmt.Sprintf("authoritative_401_pool_mode_%v", poolMode), func(t *testing.T) {
			a := makeGrokRelay(poolMode)
			repo := &appliedRelayHoldRepo{relayIncidentRepo: relayIncidentRepo{row: a}}
			rl := &RateLimitService{accountRepo: repo, cfg: upstreamModelSyncTestConfig()}
			svc := &OpenAIGatewayService{rateLimitService: rl}

			svc.handleGrokAccountUpstreamError(context.Background(), a, http.StatusUnauthorized, http.Header{}, []byte(`{"error":"invalid api key"}`))
			require.Equal(t, 1, repo.holds, "Grok managed relay authoritative 401 must record durable hold")
			require.False(t, grokRetryableOnSameAccount(a, http.StatusUnauthorized, nil))
		})
	}

	t.Run("non_authoritative_stream_401_and_403_ignored", func(t *testing.T) {
		a := makeGrokRelay(false)
		repo := &appliedRelayHoldRepo{relayIncidentRepo: relayIncidentRepo{row: a}}
		rl := &RateLimitService{accountRepo: repo, cfg: upstreamModelSyncTestConfig()}
		svc := &OpenAIGatewayService{rateLimitService: rl}

		streamCtx := WithNonAuthoritativeRelayAuthError(context.Background())
		svc.handleGrokAccountUpstreamError(streamCtx, a, http.StatusUnauthorized, http.Header{}, []byte(`{"error":"invalid api key"}`))
		svc.handleGrokAccountUpstreamError(streamCtx, a, http.StatusForbidden, http.Header{}, []byte(`{"error":"forbidden"}`))
		require.Zero(t, repo.holds)
		require.Zero(t, repo.ordinary)
	})
}

type fakeUnauthorizedWSDialer struct {
	calls int
}

func (d *fakeUnauthorizedWSDialer) Dial(context.Context, string, http.Header, string) (openAIWSClientConn, int, http.Header, error) {
	d.calls++
	return nil, http.StatusUnauthorized, http.Header{"Www-Authenticate": []string{"Bearer"}},
		&openAIWSHandshakeError{Body: []byte(`{"error":{"message":"bad key"}}`), Err: fmt.Errorf("status 401")}
}

func TestOpenAIWSPoolPrewarmDial401HoldsManagedRelayOnce(t *testing.T) {
	a, _ := relayIncidentFixture()
	a.Platform = PlatformOpenAI
	a.Status, a.ErrorMessage, a.Schedulable = StatusActive, "", true
	delete(a.Extra, relayAuthHoldKey)

	repo := &appliedRelayHoldRepo{relayIncidentRepo: relayIncidentRepo{row: a}}
	rl := &RateLimitService{accountRepo: repo, cfg: upstreamModelSyncTestConfig()}
	svc := &OpenAIGatewayService{rateLimitService: rl, cfg: upstreamModelSyncTestConfig()}
	pool := svc.getOpenAIWSConnPool()
	defer pool.Close()
	dialer := &fakeUnauthorizedWSDialer{}
	pool.clientDialer = dialer

	_, dialErr := pool.dialConn(context.Background(), openAIWSAcquireRequest{
		Account: a,
		WSURL:   "wss://region.example.com/v1/responses",
		Headers: http.Header{"Authorization": []string{"Bearer saved"}},
	})
	require.Error(t, dialErr)
	require.Equal(t, 1, repo.holds, "pooled WS dial boundary must hold managed relay on 401")

	// Foreground caller also invoking handleOpenAIWSDialTransientFailure must NOT duplicate the hold.
	svc.handleOpenAIWSDialTransientFailure(context.Background(), a, "gpt-5.4", dialErr)
	require.Equal(t, 1, repo.holds, "one WS dial 401 must produce at most one hold event")
}

func TestAuthoritativeRelay401AdditionalEndpointsAndSlowDownBody(t *testing.T) {
	t.Run("openai_401_with_slow_down_code_still_holds_managed_relay", func(t *testing.T) {
		a, _ := relayIncidentFixture()
		a.Platform = PlatformOpenAI
		a.Status, a.ErrorMessage, a.Schedulable = StatusActive, "", true
		delete(a.Extra, relayAuthHoldKey)

		repo := &appliedRelayHoldRepo{relayIncidentRepo: relayIncidentRepo{row: a}}
		rl := &RateLimitService{accountRepo: repo, cfg: upstreamModelSyncTestConfig()}
		svc := &OpenAIGatewayService{rateLimitService: rl}

		body := []byte(`{"error":{"code":"slow_down","message":"invalid key"}}`)
		shouldDisable := svc.handleOpenAIAccountUpstreamError(context.Background(), a, http.StatusUnauthorized, http.Header{}, body, "gpt-5.4")
		require.True(t, shouldDisable)
		require.Equal(t, 1, repo.holds)
	})

	t.Run("gemini_cached_content_401_holds_managed_relay", func(t *testing.T) {
		a, _ := relayIncidentFixture()
		a.Platform = PlatformGemini
		a.Status, a.ErrorMessage, a.Schedulable = StatusActive, "", true
		delete(a.Extra, relayAuthHoldKey)

		repo := &appliedRelayHoldRepo{relayIncidentRepo: relayIncidentRepo{row: a}}
		cfg := upstreamModelSyncTestConfig()
		rl := &RateLimitService{accountRepo: repo, cfg: cfg}
		up := &httpUpstreamRecorder{resp: &http.Response{
			StatusCode: http.StatusUnauthorized,
			Header:     http.Header{"Www-Authenticate": []string{"Bearer"}},
			Body:       io.NopCloser(strings.NewReader(`{"error":{"message":"invalid key"}}`)),
		}}
		compat := NewGeminiMessagesCompatService(repo, nil, nil, nil, nil, rl, up, nil, cfg)
		cacheSvc := &GeminiCachedContentService{compat: compat}

		_, err := cacheSvc.doUpstream(context.Background(), a, http.MethodPost, "https://region.example.com/v1beta/cachedContents", []byte(`{}`), 5*time.Second)
		require.Error(t, err)
		require.Equal(t, 1, repo.holds)
	})

	t.Run("openai_alpha_search_401_holds_managed_relay", func(t *testing.T) {
		gin.SetMode(gin.TestMode)
		a, _ := relayIncidentFixture()
		a.Platform = PlatformOpenAI
		a.Status, a.ErrorMessage, a.Schedulable = StatusActive, "", true
		delete(a.Extra, relayAuthHoldKey)

		repo := &appliedRelayHoldRepo{relayIncidentRepo: relayIncidentRepo{row: a}}
		cfg := upstreamModelSyncTestConfig()
		rl := &RateLimitService{accountRepo: repo, cfg: cfg}
		up := &httpUpstreamRecorder{resp: &http.Response{
			StatusCode: http.StatusUnauthorized,
			Header:     http.Header{"Www-Authenticate": []string{"Bearer"}},
			Body:       io.NopCloser(strings.NewReader(`{"error":{"message":"invalid relay key"}}`)),
		}}
		svc := &OpenAIGatewayService{accountRepo: repo, rateLimitService: rl, httpUpstream: up, cfg: cfg}

		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		reqBody := []byte(`{"model":"gpt-5.4","query":"hello"}`)
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/alpha/search", strings.NewReader(string(reqBody)))
		_, err := svc.ForwardAlphaSearch(context.Background(), c, a, reqBody)
		var failoverErr *UpstreamFailoverError
		require.ErrorAs(t, err, &failoverErr)
		require.Equal(t, http.StatusUnauthorized, failoverErr.StatusCode)
		require.Equal(t, 1, repo.holds, "managed relay 401 on /v1/alpha/search must record durable hold")
	})

	t.Run("openai_passthrough_structured_error_masks_401_to_502", func(t *testing.T) {
		gin.SetMode(gin.TestMode)
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
		body := []byte(`{"error":{"type":"invalid_request_error","code":"context_length_exceeded","message":"context too long"}}`)
		hdrs := http.Header{"Www-Authenticate": []string{"Bearer"}, "Retry-After": []string{"30"}}
		writeOpenAIPassthroughStructuredErrorEnvelope(c, http.StatusUnauthorized, hdrs, body, nil, "upstream_error", "context too long", "Upstream request failed")
		require.Equal(t, http.StatusBadGateway, rec.Code)
		require.Equal(t, "false", rec.Header().Get("X-Should-Retry"))
		require.Empty(t, rec.Header().Get("WWW-Authenticate"))
		require.Empty(t, rec.Header().Get("Retry-After"))
	})
}
