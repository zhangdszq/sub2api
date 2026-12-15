package service

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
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
func (r *relayIncidentRepo) RecordRelayProbe(_ context.Context, _ *Account, _ RelayAuthCheck, pass bool) (string, string, bool, error) {
	r.checked++
	r.healthy = pass
	if !r.probeApplied {
		return "", "", false, nil
	}
	if !pass {
		return "", "", true, nil
	}
	return r.probeProof, "win-1", true, nil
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
		name string
		call func(svc *OpenAIGatewayService, a *Account) error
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

type errReaderAfterPrefix struct {
	prefix []byte
	read   bool
	err    error
}

func (r *errReaderAfterPrefix) Read(p []byte) (int, error) {
	if !r.read && len(r.prefix) > 0 {
		r.read = true
		n := copy(p, r.prefix)
		return n, nil
	}
	return 0, r.err
}

func (r *errReaderAfterPrefix) Close() error { return nil }

type contextRecordingRelayHoldRepo struct {
	relayIncidentRepo
	holdCtxErrs []error
}

func (r *contextRecordingRelayHoldRepo) HoldRelayAuth(ctx context.Context, _ *Account, _ string) (bool, error) {
	r.holds++
	r.holdCtxErrs = append(r.holdCtxErrs, ctx.Err())
	return true, nil
}

func TestOpenAIImagesTwoHopSemantic401DoesNotHoldRelay(t *testing.T) {
	gin.SetMode(gin.TestMode)

	// Hop 1 (Regional gateway): an OAuth member returns HTTP 200 SSE with
	// response.failed invalid_api_key. The non-streaming Images writer must
	// sanitize it to HTTP 502 (with X-Should-Retry: false and no WWW-Authenticate)
	// while preserving StatusCode == 401 internally on the returned error.
	regRec := httptest.NewRecorder()
	regCtx, _ := gin.CreateTestContext(regRec)
	regCtx.Request = httptest.NewRequest(http.MethodPost, "/v1/images/generations", nil)
	regSvc := &OpenAIGatewayService{cfg: upstreamModelSyncTestConfig()}
	sseBody := "event: response.failed\ndata: {\"type\":\"response.failed\",\"response\":{\"id\":\"resp_1\",\"error\":{\"type\":\"authentication_error\",\"code\":\"invalid_api_key\",\"message\":\"member key revoked\"}}}\n\n"
	regResp := &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
		Body:       io.NopCloser(strings.NewReader(sseBody)),
	}
	_, _, _, regErr := regSvc.handleOpenAIImagesOAuthNonStreamingResponse(regResp, regCtx, "b64_json", "gpt-image-1")
	var upErr *OpenAIImagesUpstreamError
	require.ErrorAs(t, regErr, &upErr)
	require.Equal(t, http.StatusUnauthorized, upErr.StatusCode, "internal status preserved for regional member attribution")
	require.Equal(t, http.StatusBadGateway, regRec.Code, "regional gateway must NOT emit HTTP 401 downstream for semantic member auth errors")
	require.Equal(t, "false", regRec.Header().Get("X-Should-Retry"))
	require.Empty(t, regRec.Header().Get("WWW-Authenticate"))
	require.Empty(t, regRec.Header().Get("Retry-After"))
	require.NotContains(t, regRec.Body.String(), "member key revoked")

	// Hop 2 (SG gateway): SG receives the regional gateway's HTTP 502 response
	// on a managed OpenAI relay and must NOT place the healthy relay into auth hold.
	sgRelay, _ := relayIncidentFixture()
	sgRelay.Platform = PlatformOpenAI
	sgRelay.Status, sgRelay.ErrorMessage, sgRelay.Schedulable = StatusActive, "", true
	delete(sgRelay.Extra, relayAuthHoldKey)
	sgRepo := &appliedRelayHoldRepo{relayIncidentRepo: relayIncidentRepo{row: sgRelay}}
	sgRL := &RateLimitService{accountRepo: sgRepo, cfg: upstreamModelSyncTestConfig()}
	sgUp := &httpUpstreamRecorder{resp: &http.Response{
		StatusCode: regRec.Code,
		Header:     regRec.Header().Clone(),
		Body:       io.NopCloser(strings.NewReader(regRec.Body.String())),
	}}
	sgSvc := &OpenAIGatewayService{accountRepo: sgRepo, rateLimitService: sgRL, httpUpstream: sgUp, cfg: upstreamModelSyncTestConfig()}

	sgRec := httptest.NewRecorder()
	sgCtx, _ := gin.CreateTestContext(sgRec)
	reqJSON := []byte(`{"model":"gpt-image-1","prompt":"cat"}`)
	sgCtx.Request = httptest.NewRequest(http.MethodPost, "/v1/images/generations", strings.NewReader(string(reqJSON)))
	sgCtx.Request.Header.Set("Content-Type", "application/json")
	parsedReq := &OpenAIImagesRequest{Model: "gpt-image-1", Prompt: "cat", ContentType: "application/json"}
	_, sgErr := sgSvc.ForwardImages(context.Background(), sgCtx, sgRelay, reqJSON, parsedReq, "")
	var failoverErr *UpstreamFailoverError
	require.ErrorAs(t, sgErr, &failoverErr)
	require.Equal(t, http.StatusBadGateway, failoverErr.StatusCode)
	require.Zero(t, sgRepo.holds, "SG receiving regional 502 must not hold the healthy relay")
}

func TestOpenAIWSPoolPrewarmMultiReservationReleasesUnusedOn401(t *testing.T) {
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

	ap := pool.getOrCreateAccountPool(a.ID)
	req := openAIWSAcquireRequest{
		Account: a,
		WSURL:   "wss://region.example.com/v1/responses",
		Headers: http.Header{"Authorization": []string{"Bearer saved"}},
	}
	ap.mu.Lock()
	// Simulate 3 prewarm reservations + 1 concurrent foreground dial reservation.
	ap.creating = 4
	ap.prewarmActive = true
	gen := ap.generation
	ap.mu.Unlock()

	pool.prewarmConns(a.ID, req, 3, gen)

	ap.mu.Lock()
	gotCreating := ap.creating
	gotActive := ap.prewarmActive
	ap.mu.Unlock()

	require.Equal(t, 1, dialer.calls, "prewarm must stop immediately after first managed-relay 401")
	require.Equal(t, 1, repo.holds, "prewarm 401 must record exactly one hold")
	require.False(t, gotActive, "prewarmActive must be cleared")
	require.Equal(t, 1, gotCreating, "unused prewarm reservations must be released while keeping concurrent foreground dial reservation")
}

func TestAuthoritativeRelay401PrecedenceOverBodyHeuristics(t *testing.T) {
	gin.SetMode(gin.TestMode)

	makeRelay := func() (*Account, *appliedRelayHoldRepo, *OpenAIGatewayService) {
		a, _ := relayIncidentFixture()
		a.Platform = PlatformOpenAI
		a.Status, a.ErrorMessage, a.Schedulable = StatusActive, "", true
		delete(a.Extra, relayAuthHoldKey)
		repo := &appliedRelayHoldRepo{relayIncidentRepo: relayIncidentRepo{row: a}}
		cfg := upstreamModelSyncTestConfig()
		rl := &RateLimitService{accountRepo: repo, cfg: cfg}
		return a, repo, &OpenAIGatewayService{accountRepo: repo, rateLimitService: rl, cfg: cfg}
	}

	t.Run("openai_responses_401_cyber_policy_enters_failover_and_holds_managed_relay", func(t *testing.T) {
		relay, repo, svc := makeRelay()
		ordinary := &Account{ID: 99, Platform: PlatformOpenAI, Type: AccountTypeAPIKey, Status: StatusActive, Schedulable: true}
		cyberBody := []byte(`{"error":{"type":"invalid_request_error","code":"cyber_policy","message":"blocked by cyber policy"}}`)

		require.True(t, svc.shouldFailoverOpenAIUpstreamResponse(relay, http.StatusUnauthorized, "blocked", cyberBody))
		require.False(t, svc.shouldFailoverOpenAIUpstreamResponse(ordinary, http.StatusUnauthorized, "blocked", cyberBody))

		// Direct handleErrorResponse on managed relay still records hold and writes 502.
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
		resp := &http.Response{
			StatusCode: http.StatusUnauthorized,
			Header:     http.Header{"Www-Authenticate": []string{"Bearer"}, "Retry-After": []string{"20"}},
			Body:       io.NopCloser(strings.NewReader(string(cyberBody))),
		}
		_, err := svc.handleErrorResponse(context.Background(), resp, c, relay, []byte(`{"model":"gpt-5.4"}`), "gpt-5.4")
		require.Error(t, err)
		require.Equal(t, 1, repo.holds)
		require.NotEqual(t, http.StatusUnauthorized, rec.Code)

		// Ordinary account hitting cyber_policy with HTTP 401 must not leak HTTP 401 OR any
		// upstream auth diagnostic/code/extra fields downstream on either native or compat paths.
		syntheticCyber401 := []byte(`{"error":{"type":"authentication_error","code":"cyber_policy","message":"Credential rejected for internal account 123","internal_detail":"private-provider-diagnostic"}}`)
		recOrd := httptest.NewRecorder()
		cOrd, _ := gin.CreateTestContext(recOrd)
		cOrd.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
		respOrd := &http.Response{
			StatusCode: http.StatusUnauthorized,
			Header:     http.Header{"Www-Authenticate": []string{"Bearer"}, "Retry-After": []string{"20"}},
			Body:       io.NopCloser(strings.NewReader(string(syntheticCyber401))),
		}
		_, _ = svc.handleErrorResponse(context.Background(), respOrd, cOrd, ordinary, []byte(`{"model":"gpt-5.4"}`), "gpt-5.4")
		require.Equal(t, http.StatusBadGateway, recOrd.Code)
		require.Equal(t, "false", recOrd.Header().Get("X-Should-Retry"))
		require.Empty(t, recOrd.Header().Get("WWW-Authenticate"))
		require.Empty(t, recOrd.Header().Get("Retry-After"))
		require.NotContains(t, recOrd.Body.String(), "Credential rejected")
		require.NotContains(t, recOrd.Body.String(), "cyber_policy")
		require.NotContains(t, recOrd.Body.String(), "private-provider-diagnostic")

		recCompat := httptest.NewRecorder()
		cCompat, _ := gin.CreateTestContext(recCompat)
		cCompat.Request = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
		respCompat := &http.Response{
			StatusCode: http.StatusUnauthorized,
			Header:     http.Header{"Www-Authenticate": []string{"Bearer"}, "Retry-After": []string{"20"}},
			Body:       io.NopCloser(strings.NewReader(string(syntheticCyber401))),
		}
		var compatStatus int
		var compatType, compatMsg string
		_, _ = svc.handleCompatErrorResponse(respCompat, cCompat, ordinary, func(c *gin.Context, status int, errType, message string) {
			compatStatus, compatType, compatMsg = status, errType, message
			c.JSON(status, gin.H{"error": gin.H{"type": errType, "message": message}})
		}, "gpt-5.4")
		require.Equal(t, http.StatusBadGateway, compatStatus)
		require.Equal(t, "upstream_error", compatType)
		require.Equal(t, "false", recCompat.Header().Get("X-Should-Retry"))
		require.Empty(t, recCompat.Header().Get("WWW-Authenticate"))
		require.Empty(t, recCompat.Header().Get("Retry-After"))
		require.NotContains(t, compatMsg, "Credential rejected")
		require.NotContains(t, recCompat.Body.String(), "Credential rejected")
		require.NotContains(t, recCompat.Body.String(), "cyber_policy")
		require.NotContains(t, recCompat.Body.String(), "private-provider-diagnostic")
	})

	t.Run("openai_images_401_insufficient_balance_holds_managed_relay", func(t *testing.T) {
		relay, repo, svc := makeRelay()
		svc.httpUpstream = &httpUpstreamRecorder{resp: &http.Response{
			StatusCode: http.StatusUnauthorized,
			Header:     http.Header{"Www-Authenticate": []string{"Bearer"}},
			Body:       io.NopCloser(strings.NewReader(`{"error":{"code":"insufficient_balance","message":"insufficient balance"}}`)),
		}}
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		reqJSON := []byte(`{"model":"gpt-image-1","prompt":"dog"}`)
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/images/generations", strings.NewReader(string(reqJSON)))
		c.Request.Header.Set("Content-Type", "application/json")
		parsedReq := &OpenAIImagesRequest{Model: "gpt-image-1", Prompt: "dog", ContentType: "application/json"}
		_, err := svc.ForwardImages(context.Background(), c, relay, reqJSON, parsedReq, "")
		var failoverErr *UpstreamFailoverError
		require.ErrorAs(t, err, &failoverErr)
		require.Equal(t, http.StatusUnauthorized, failoverErr.StatusCode)
		require.Equal(t, 1, repo.holds, "managed relay 401 with insufficient_balance body must hold relay")
	})
}

func TestAuthoritativeRelay401TruncatedBodyAndCanceledContext(t *testing.T) {
	gin.SetMode(gin.TestMode)

	t.Run("canceled_request_context_still_persists_hold_with_detached_timeout", func(t *testing.T) {
		a, _ := relayIncidentFixture()
		a.Status, a.ErrorMessage, a.Schedulable = StatusActive, "", true
		delete(a.Extra, relayAuthHoldKey)
		repo := &contextRecordingRelayHoldRepo{relayIncidentRepo: relayIncidentRepo{row: a}}
		rl := &RateLimitService{accountRepo: repo, cfg: upstreamModelSyncTestConfig()}

		canceledCtx, cancel := context.WithCancel(context.Background())
		cancel()
		disabled := rl.HandleUpstreamError(canceledCtx, a, http.StatusUnauthorized, http.Header{}, []byte(`{"error":"bad"}`), "claude-sonnet-4")
		require.True(t, disabled)
		require.Equal(t, 1, repo.holds)
		require.Len(t, repo.holdCtxErrs, 1)
		require.NoError(t, repo.holdCtxErrs[0], "HoldRelayAuth must run on a non-canceled bounded context")
	})

	t.Run("truncated_401_body_still_records_hold_across_endpoints", func(t *testing.T) {
		truncResp := func() *http.Response {
			return &http.Response{
				StatusCode: http.StatusUnauthorized,
				Header:     http.Header{"Www-Authenticate": []string{"Bearer"}, "Retry-After": []string{"30"}},
				Body:       &errReaderAfterPrefix{prefix: []byte(`{"error":`), err: io.ErrUnexpectedEOF},
			}
		}

		// 1. OpenAI Alpha Search
		{
			a, _ := relayIncidentFixture()
			a.Platform = PlatformOpenAI
			a.Status, a.ErrorMessage, a.Schedulable = StatusActive, "", true
			delete(a.Extra, relayAuthHoldKey)
			repo := &appliedRelayHoldRepo{relayIncidentRepo: relayIncidentRepo{row: a}}
			cfg := upstreamModelSyncTestConfig()
			rl := &RateLimitService{accountRepo: repo, cfg: cfg}
			svc := &OpenAIGatewayService{accountRepo: repo, rateLimitService: rl, httpUpstream: &httpUpstreamRecorder{resp: truncResp()}, cfg: cfg}
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			reqBody := []byte(`{"model":"gpt-5.4","query":"hello"}`)
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/alpha/search", strings.NewReader(string(reqBody)))
			_, err := svc.ForwardAlphaSearch(context.Background(), c, a, reqBody)
			require.Error(t, err)
			require.Equal(t, 1, repo.holds, "truncated 401 on alpha search must hold relay once")
		}

		// 2. Gemini Cached Content
		{
			a, _ := relayIncidentFixture()
			a.Platform = PlatformGemini
			a.Status, a.ErrorMessage, a.Schedulable = StatusActive, "", true
			delete(a.Extra, relayAuthHoldKey)
			repo := &appliedRelayHoldRepo{relayIncidentRepo: relayIncidentRepo{row: a}}
			cfg := upstreamModelSyncTestConfig()
			rl := &RateLimitService{accountRepo: repo, cfg: cfg}
			compat := NewGeminiMessagesCompatService(repo, nil, nil, nil, nil, rl, &httpUpstreamRecorder{resp: truncResp()}, nil, cfg)
			cacheSvc := &GeminiCachedContentService{compat: compat}
			_, err := cacheSvc.doUpstream(context.Background(), a, http.MethodPost, "https://region.example.com/v1beta/cachedContents", []byte(`{}`), 5*time.Second)
			require.Error(t, err)
			require.Equal(t, 1, repo.holds, "truncated 401 on gemini cached content must hold relay once")
		}

		// 3. Anthropic count_tokens (API key passthrough)
		{
			t.Setenv("ANYTOKEN_BRIDGE_TOKEN", "test-bridge-token")
			a, _ := relayIncidentFixture()
			a.Platform = PlatformAnthropic
			a.Status, a.ErrorMessage, a.Schedulable = StatusActive, "", true
			delete(a.Extra, relayAuthHoldKey)
			repo := &appliedRelayHoldRepo{relayIncidentRepo: relayIncidentRepo{row: a}}
			cfg := upstreamModelSyncTestConfig()
			rl := &RateLimitService{accountRepo: repo, cfg: cfg}
			svc := &GatewayService{accountRepo: repo, rateLimitService: rl, httpUpstream: &httpUpstreamRecorder{resp: truncResp()}, cfg: cfg}
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			reqBody := []byte(`{"model":"claude-sonnet-4","messages":[{"role":"user","content":"hi"}]}`)
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages/count_tokens", strings.NewReader(string(reqBody)))
			err := svc.forwardCountTokensAnthropicAPIKeyPassthrough(context.Background(), c, a, reqBody, "claude-sonnet-4")
			require.ErrorIs(t, err, io.ErrUnexpectedEOF)
			require.Equal(t, 1, repo.holds, "truncated 401 on anthropic count_tokens passthrough must hold relay once")
			require.Equal(t, "false", rec.Header().Get("X-Should-Retry"))
		}

		// 4. OpenAI responses input_tokens & Anthropic-compat count_tokens
		{
			a, _ := relayIncidentFixture()
			a.Platform = PlatformOpenAI
			a.Credentials["base_url"] = "https://api.openai.com"
			a.Status, a.ErrorMessage, a.Schedulable = StatusActive, "", true
			delete(a.Extra, relayAuthHoldKey)
			repo := &appliedRelayHoldRepo{relayIncidentRepo: relayIncidentRepo{row: a}}
			cfg := upstreamModelSyncTestConfig()
			rl := &RateLimitService{accountRepo: repo, cfg: cfg}
			svc := &OpenAIGatewayService{accountRepo: repo, rateLimitService: rl, httpUpstream: &httpUpstreamRecorder{resp: truncResp()}, cfg: cfg}
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			reqBody := []byte(`{"model":"gpt-5.4","input":"hello"}`)
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses/input_tokens", strings.NewReader(string(reqBody)))
			err := svc.ForwardResponsesInputTokens(context.Background(), c, a, reqBody)
			require.ErrorIs(t, err, io.ErrUnexpectedEOF)
			require.Equal(t, 1, repo.holds, "truncated 401 on openai input_tokens must hold relay once")
			require.Equal(t, "false", rec.Header().Get("X-Should-Retry"))
		}
		{
			a, _ := relayIncidentFixture()
			a.Platform = PlatformOpenAI
			a.Status, a.ErrorMessage, a.Schedulable = StatusActive, "", true
			delete(a.Extra, relayAuthHoldKey)
			repo := &appliedRelayHoldRepo{relayIncidentRepo: relayIncidentRepo{row: a}}
			cfg := upstreamModelSyncTestConfig()
			rl := &RateLimitService{accountRepo: repo, cfg: cfg}
			svc := &OpenAIGatewayService{accountRepo: repo, rateLimitService: rl, httpUpstream: &httpUpstreamRecorder{resp: truncResp()}, cfg: cfg}
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			reqBody := []byte(`{"model":"gpt-5.4","messages":[{"role":"user","content":"hello"}]}`)
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages/count_tokens", strings.NewReader(string(reqBody)))
			err := svc.ForwardCountTokensAsAnthropic(context.Background(), c, a, reqBody, "")
			require.ErrorIs(t, err, io.ErrUnexpectedEOF)
			require.Equal(t, 1, repo.holds, "truncated 401 on openai compat count_tokens must hold relay once")
			require.Equal(t, "false", rec.Header().Get("X-Should-Retry"))
		}

		// 5. Grok native search responses
		{
			a, _ := relayIncidentFixture()
			a.Platform = PlatformGrok
			a.Status, a.ErrorMessage, a.Schedulable = StatusActive, "", true
			delete(a.Extra, relayAuthHoldKey)
			repo := &appliedRelayHoldRepo{relayIncidentRepo: relayIncidentRepo{row: a}}
			cfg := upstreamModelSyncTestConfig()
			rl := &RateLimitService{accountRepo: repo, cfg: cfg}
			svc := &GatewayService{accountRepo: repo, rateLimitService: rl, httpUpstream: &httpUpstreamRecorder{resp: truncResp()}, cfg: cfg}
			_, err := svc.DoGrokNativeResponsesJSON(context.Background(), a, []byte(`{"model":"grok-4","input":"hi"}`))
			require.Error(t, err)
			require.Equal(t, 1, repo.holds, "truncated 401 on grok native search must hold relay once")
		}
	})
}

func TestOpenAIPassthroughMatchingRuleStripsRetryAfterOnUpstream401(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, passthroughBody := range []bool{false, true} {
		name := "plain_envelope"
		if passthroughBody {
			name = "structured_envelope"
		}
		t.Run(name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)

			ruleSvc := &ErrorPassthroughService{}
			ruleSvc.setLocalCache([]*model.ErrorPassthroughRule{{
				ID:              1,
				Name:            "rule-401",
				Enabled:         true,
				Priority:        1,
				ErrorCodes:      []int{http.StatusUnauthorized},
				Platforms:       []string{PlatformOpenAI},
				PassthroughCode: true,
				PassthroughBody: passthroughBody,
			}})
			BindErrorPassthroughService(c, ruleSvc)

			acc := &Account{
				ID:          50,
				Platform:    PlatformOpenAI,
				Type:        AccountTypeAPIKey,
				Status:      StatusActive,
				Schedulable: true,
				Extra:       map[string]any{"openai_passthrough": true},
			}
			svc := &OpenAIGatewayService{cfg: upstreamModelSyncTestConfig()}
			body := []byte(`{"error":{"type":"authentication_error","code":"invalid_api_key","message":"bad key"}}`)
			resp := &http.Response{
				StatusCode: http.StatusUnauthorized,
				Header:     http.Header{"Retry-After": []string{"60"}, "Www-Authenticate": []string{"Bearer"}},
				Body:       io.NopCloser(strings.NewReader(string(body))),
			}

			err := svc.handleErrorResponsePassthrough(context.Background(), resp, c, acc, []byte(`{"model":"gpt-5.4"}`), body)
			require.Error(t, err)
			require.Equal(t, http.StatusBadGateway, rec.Code)
			require.Empty(t, rec.Header().Get("Retry-After"), "matching passthrough rule on upstream 401 must strip Retry-After")
			require.Empty(t, rec.Header().Get("WWW-Authenticate"), "matching passthrough rule on upstream 401 must strip WWW-Authenticate")
			require.Equal(t, "false", rec.Header().Get("X-Should-Retry"), "matching passthrough rule on upstream 401 must set X-Should-Retry: false")
		})
	}
}

func TestAnthropicPoolModeManagedRelay401DisablesSameAccountRetry(t *testing.T) {
	gin.SetMode(gin.TestMode)
	relay, _ := relayIncidentFixture()
	relay.Platform = PlatformAnthropic
	relay.Status, relay.ErrorMessage, relay.Schedulable = StatusActive, "", true
	relay.Credentials["pool_mode"] = true
	delete(relay.Extra, relayAuthHoldKey)

	ordinary := &Account{
		ID:          77,
		Platform:    PlatformAnthropic,
		Type:        AccountTypeAPIKey,
		Status:      StatusActive,
		Schedulable: true,
		Credentials: map[string]any{"api_key": "k", "pool_mode": true},
	}

	require.False(t, relay.IsPoolModeRetryableStatus(http.StatusUnauthorized), "managed relay must never allow same-account pool retries on HTTP 401")
	require.True(t, ordinary.IsPoolModeRetryableStatus(http.StatusUnauthorized), "ordinary pool-mode account retains default 401 retry behavior")

	svc := &GatewayService{cfg: upstreamModelSyncTestConfig()}
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	resp := &http.Response{
		StatusCode: http.StatusUnauthorized,
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader(`{"error":{"type":"authentication_error","message":"bad key"}}`)),
	}
	failoverErr := svc.anthropicMessagesForwardError(c, relay, resp, []byte(`{"error":{"type":"authentication_error","message":"bad key"}}`))
	require.Equal(t, http.StatusUnauthorized, failoverErr.StatusCode)
	require.False(t, failoverErr.RetryableOnSameAccount, "anthropicMessagesForwardError must not schedule same-account retries for managed relay 401")

	// Also ensure errors.Is check for errReaderAfterPrefix import usage stays clean.
	require.True(t, errors.Is(io.ErrUnexpectedEOF, io.ErrUnexpectedEOF))
}

func TestEmbeddingsTwoHopMember401DoesNotHoldHealthyRelay(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tc := range []struct {
		name string
		body string
	}{
		{
			name: "cyber_policy_401",
			body: `{"error":{"type":"authentication_error","code":"cyber_policy","message":"blocked by cyber policy"}}`,
		},
		{
			name: "context_length_exceeded_401",
			body: `{"error":{"type":"invalid_request_error","code":"context_length_exceeded","message":"Your input exceeds the context window"}}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := upstreamModelSyncTestConfig()
			member := &Account{
				ID:          88,
				Platform:    PlatformOpenAI,
				Type:        AccountTypeAPIKey,
				Status:      StatusActive,
				Schedulable: true,
				Credentials: map[string]any{"api_key": "member-secret", "base_url": "https://api.openai.com"},
			}
			memberUp := &httpUpstreamRecorder{
				resp: &http.Response{
					StatusCode: http.StatusUnauthorized,
					Header: http.Header{
						"Content-Type":     []string{"application/json"},
						"Www-Authenticate": []string{"Bearer realm=\"openai\""},
						"Retry-After":      []string{"30"},
					},
					Body: io.NopCloser(strings.NewReader(tc.body)),
				},
			}
			regSvc := &OpenAIGatewayService{httpUpstream: memberUp, cfg: cfg}
			regRec := httptest.NewRecorder()
			regCtx, _ := gin.CreateTestContext(regRec)
			reqBody := []byte(`{"model":"text-embedding-3-small","input":"hello"}`)
			regCtx.Request = httptest.NewRequest(http.MethodPost, "/v1/embeddings", strings.NewReader(string(reqBody)))

			_, regErr := regSvc.ForwardEmbeddings(context.Background(), regCtx, member, reqBody, "")
			require.Error(t, regErr)
			var regFailover *UpstreamFailoverError
			require.False(t, errors.As(regErr, &regFailover), "ordinary regional member 401 %s must hit direct response writer", tc.name)
			require.Equal(t, http.StatusBadGateway, regRec.Code, "regional embeddings must never forward HTTP 401 downstream")
			require.Equal(t, "false", regRec.Header().Get("X-Should-Retry"))
			require.Empty(t, regRec.Header().Get("WWW-Authenticate"))
			require.Empty(t, regRec.Header().Get("Retry-After"))
			require.NotContains(t, regRec.Body.String(), "cyber policy")
			require.NotContains(t, regRec.Body.String(), "context window")

			// Hop 2: ingress SG receives the exact sanitized regional response on its managed relay.
			relay, _ := relayIncidentFixture()
			relay.Platform = PlatformOpenAI
			relay.Status, relay.ErrorMessage, relay.Schedulable = StatusActive, "", true
			delete(relay.Extra, relayAuthHoldKey)
			sgRepo := &appliedRelayHoldRepo{relayIncidentRepo: relayIncidentRepo{row: relay}}
			sgRL := &RateLimitService{accountRepo: sgRepo, cfg: cfg}
			sgUp := &httpUpstreamRecorder{
				resp: &http.Response{
					StatusCode: regRec.Code,
					Header:     regRec.Header().Clone(),
					Body:       io.NopCloser(strings.NewReader(regRec.Body.String())),
				},
			}
			sgSvc := &OpenAIGatewayService{accountRepo: sgRepo, rateLimitService: sgRL, httpUpstream: sgUp, cfg: cfg}
			sgRec := httptest.NewRecorder()
			sgCtx, _ := gin.CreateTestContext(sgRec)
			sgCtx.Request = httptest.NewRequest(http.MethodPost, "/v1/embeddings", strings.NewReader(string(reqBody)))

			_, _ = sgSvc.ForwardEmbeddings(context.Background(), sgCtx, relay, reqBody, "")
			require.Zero(t, sgRepo.holds, "sanitized regional 502 from embeddings must never hold healthy managed relay")
		})
	}

	t.Run("gemini_native_upstream_error_sanitizes_401", func(t *testing.T) {
		svc := &GeminiMessagesCompatService{}
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodPost, "/v1beta/models/gemini-2.5-pro:generateContent", nil)
		resp := &http.Response{
			StatusCode: http.StatusUnauthorized,
			Header:     http.Header{"Www-Authenticate": []string{"Bearer"}, "Retry-After": []string{"12"}},
		}
		err := svc.writeGeminiNativeUpstreamError(c, &Account{ID: 7, Platform: PlatformGemini, Type: AccountTypeAPIKey}, resp, []byte(`{"error":{"message":"secret upstream auth failure"}}`), "gemini-2.5-pro", false)
		require.Error(t, err)
		require.Equal(t, http.StatusBadGateway, rec.Code)
		require.Equal(t, "false", rec.Header().Get("X-Should-Retry"))
		require.Empty(t, rec.Header().Get("WWW-Authenticate"))
		require.Empty(t, rec.Header().Get("Retry-After"))
		require.NotContains(t, rec.Body.String(), "secret upstream auth failure")
	})
}

func TestCompactFallbackDoesNotConsumeManagedRelay401(t *testing.T) {
	gin.SetMode(gin.TestMode)
	compactReqBody := []byte(`{"model":"gpt-5.5","stream":false,"instructions":"compact-test","input":[{"type":"message","role":"user","content":"hello"},{"type":"compaction_trigger"}]}`)
	ctxWindow401Body := `{"error":{"type":"invalid_request_error","code":"context_length_exceeded","message":"Your input exceeds the context window of this model."}}`

	// Sanity check: an actual 400 context error still triggers compact fallback (gpt-5.5 -> gpt-5.4).
	ordinaryCfg := upstreamModelSyncTestConfig()
	ordinaryCfg.Gateway.OpenAICompactModel = "gpt-5.4"
	ordinarySvc := &OpenAIGatewayService{cfg: ordinaryCfg}
	ordinaryAcc := &Account{
		ID:          99,
		Platform:    PlatformOpenAI,
		Type:        AccountTypeAPIKey,
		Status:      StatusActive,
		Schedulable: true,
		Credentials: map[string]any{"api_key": "ordinary-key", "base_url": "https://api.openai.com"},
	}
	sanityCtx, _ := gin.CreateTestContext(httptest.NewRecorder())
	sanityCtx.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(string(compactReqBody)))
	_, fallbackModel, shouldRetry := ordinarySvc.prepareOpenAICompactFallbackRetry(
		sanityCtx, ordinaryAcc, "gpt-5.5", compactReqBody, http.StatusBadRequest,
		"Your input exceeds the context window of this model.", []byte(ctxWindow401Body), false,
	)
	require.True(t, shouldRetry, "test setup sanity check: compact fallback must trigger on ordinary account")
	require.Equal(t, "gpt-5.4", fallbackModel)
	require.False(t, isOpenAICompactModelFailure(http.StatusUnauthorized, "context_length_exceeded", []byte(ctxWindow401Body)))

	for _, passthrough := range []bool{false, true} {
		mode := "normal_forward"
		if passthrough {
			mode = "passthrough_forward"
		}
		t.Run(mode, func(t *testing.T) {
			relay, _ := relayIncidentFixture()
			relay.Platform = PlatformOpenAI
			relay.Status, relay.ErrorMessage, relay.Schedulable = StatusActive, "", true
			delete(relay.Extra, relayAuthHoldKey)
			if passthrough {
				relay.Extra["openai_passthrough"] = true
			}

			repo := &appliedRelayHoldRepo{relayIncidentRepo: relayIncidentRepo{row: relay}}
			cfg := upstreamModelSyncTestConfig()
			cfg.Gateway.OpenAICompactModel = "gpt-5.4"
			rl := &RateLimitService{accountRepo: repo, cfg: cfg}
			// Queue a second 200 OK response: if compact fallback mistakenly retried on the
			// same account, Forward would swallow the 401 incident and succeed with 0 holds.
			up := &httpUpstreamRecorder{
				responses: []*http.Response{
					{
						StatusCode: http.StatusUnauthorized,
						Header:     http.Header{"Content-Type": []string{"application/json"}, "Www-Authenticate": []string{"Bearer"}},
						Body:       io.NopCloser(strings.NewReader(ctxWindow401Body)),
					},
					{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": []string{"application/json"}},
						Body:       io.NopCloser(strings.NewReader(`{"id":"resp_swallowed","status":"completed","model":"gpt-5.4","output":[]}`)),
					},
				},
			}
			svc := &OpenAIGatewayService{accountRepo: repo, rateLimitService: rl, httpUpstream: up, cfg: cfg}

			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(string(compactReqBody)))
			MarkOpenAINativeCompactionV2(c)

			_, err := svc.Forward(context.Background(), c, relay, compactReqBody)
			require.Error(t, err)
			var failoverErr *UpstreamFailoverError
			require.ErrorAs(t, err, &failoverErr)
			require.Equal(t, http.StatusUnauthorized, failoverErr.StatusCode)
			require.False(t, failoverErr.RetryableOnSameAccount)
			require.Equal(t, 1, len(up.requests), "managed relay HTTP 401 on compact must not retry with fallback model")
			require.Equal(t, "gpt-5.5", string(mustJSONModel(t, up.bodies[0])))
			require.Equal(t, 1, repo.holds, "managed relay HTTP 401 on compact must trigger exactly one auth hold")
		})
	}
}

func mustJSONModel(t *testing.T, body []byte) string {
	t.Helper()
	var payload struct {
		Model string `json:"model"`
	}
	require.NoError(t, json.Unmarshal(body, &payload))
	return payload.Model
}

type versionedRelaySchedulerCache struct {
	loseFence bool
	mu        sync.Mutex
	epochs    map[string]int64
	versions  map[string]int64
	activeVer map[string]int64
	snapshots map[string][]int64
	locked    map[string]bool
	watermark int64
	leaseHeld map[int64]bool
	leaseSeq  int64
}

func newVersionedRelaySchedulerCache() *versionedRelaySchedulerCache {
	return &versionedRelaySchedulerCache{
		epochs:    make(map[string]int64),
		versions:  make(map[string]int64),
		activeVer: make(map[string]int64),
		snapshots: make(map[string][]int64),
		locked:    make(map[string]bool),
		leaseHeld: make(map[int64]bool),
	}
}

func (c *versionedRelaySchedulerCache) GetSnapshot(context.Context, SchedulerBucket) ([]*Account, bool, error) {
	return nil, false, nil
}
func (c *versionedRelaySchedulerCache) CaptureBucketWriteToken(_ context.Context, bucket SchedulerBucket) (SchedulerBucketWriteToken, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	k := bucket.String()
	if c.epochs[k] == 0 {
		c.epochs[k] = 1
	}
	c.versions[k]++
	return SchedulerBucketWriteToken{Bucket: bucket, Epoch: c.epochs[k], Version: c.versions[k]}, nil
}
func (c *versionedRelaySchedulerCache) ReopenBucket(_ context.Context, bucket SchedulerBucket) (SchedulerBucketWriteToken, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	k := bucket.String()
	if c.epochs[k] == 0 {
		c.epochs[k] = 1
	}
	return SchedulerBucketWriteToken{Bucket: bucket, Epoch: c.epochs[k]}, nil
}
func (c *versionedRelaySchedulerCache) ReserveBucketWriteVersion(_ context.Context, bucket SchedulerBucket, token SchedulerBucketWriteToken) (SchedulerBucketWriteToken, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	k := bucket.String()
	if token.Epoch != c.epochs[k] {
		return SchedulerBucketWriteToken{}, ErrSchedulerBucketWriteFenced
	}
	if token.Version <= 0 {
		c.versions[k]++
		token.Version = c.versions[k]
	}
	return token, nil
}
func (c *versionedRelaySchedulerCache) SetSnapshot(_ context.Context, bucket SchedulerBucket, token SchedulerBucketWriteToken, accounts []Account) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.loseFence {
		return errors.Join(ErrSchedulerBucketWriteFenced, ErrSchedulerBucketFenceLost)
	}
	k := bucket.String()
	if token.Epoch != c.epochs[k] || token.Version <= 0 || token.Version <= c.activeVer[k] {
		return ErrSchedulerBucketWriteFenced
	}
	c.activeVer[k] = token.Version
	ids := make([]int64, 0, len(accounts))
	for _, a := range accounts {
		ids = append(ids, a.ID)
	}
	c.snapshots[k] = ids
	return nil
}
func (c *versionedRelaySchedulerCache) SetSnapshotAndReturnAccountIDs(ctx context.Context, bucket SchedulerBucket, token SchedulerBucketWriteToken, accounts []Account) ([]int64, error) {
	if err := c.SetSnapshot(ctx, bucket, token, accounts); err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]int64(nil), c.snapshots[bucket.String()]...), nil
}
func (c *versionedRelaySchedulerCache) SetSnapshotByAccountIDs(_ context.Context, bucket SchedulerBucket, token SchedulerBucketWriteToken, accountIDs []int64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	k := bucket.String()
	if token.Epoch != c.epochs[k] || token.Version <= 0 || token.Version <= c.activeVer[k] {
		return ErrSchedulerBucketWriteFenced
	}
	c.activeVer[k] = token.Version
	c.snapshots[k] = append([]int64(nil), accountIDs...)
	return nil
}
func (c *versionedRelaySchedulerCache) RetireBucket(context.Context, SchedulerBucket) error {
	return nil
}
func (c *versionedRelaySchedulerCache) TryAcquireGroupLifecycleLease(_ context.Context, groupID int64, _ time.Duration) (SchedulerGroupLifecycleLease, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.leaseHeld[groupID] {
		return SchedulerGroupLifecycleLease{}, false, nil
	}
	c.leaseHeld[groupID] = true
	c.leaseSeq++
	return SchedulerGroupLifecycleLease{GroupID: groupID, OwnerToken: fmt.Sprintf("owner-%d", c.leaseSeq)}, true, nil
}
func (c *versionedRelaySchedulerCache) ReleaseGroupLifecycleLease(_ context.Context, lease SchedulerGroupLifecycleLease) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.leaseHeld, lease.GroupID)
	return nil
}
func (c *versionedRelaySchedulerCache) GetAccount(context.Context, int64) (*Account, error) {
	return nil, nil
}
func (c *versionedRelaySchedulerCache) SetAccount(context.Context, *Account) error { return nil }
func (c *versionedRelaySchedulerCache) DeleteAccount(context.Context, int64) error { return nil }
func (c *versionedRelaySchedulerCache) UpdateLastUsed(context.Context, map[int64]time.Time) error {
	return nil
}
func (c *versionedRelaySchedulerCache) TryLockBucket(_ context.Context, bucket SchedulerBucket, _ time.Duration) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	k := bucket.String()
	if c.locked[k] {
		return false, nil
	}
	c.locked[k] = true
	return true, nil
}
func (c *versionedRelaySchedulerCache) UnlockBucket(_ context.Context, bucket SchedulerBucket) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.locked, bucket.String())
	return nil
}
func (c *versionedRelaySchedulerCache) ListBuckets(context.Context) ([]SchedulerBucket, error) {
	return nil, nil
}
func (c *versionedRelaySchedulerCache) GetOutboxWatermark(context.Context) (int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.watermark, nil
}
func (c *versionedRelaySchedulerCache) SetOutboxWatermark(_ context.Context, id int64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.watermark = id
	return nil
}

type relayLifecycleGroupRepoStub struct {
	GroupRepository
	group *Group
}

func (r *relayLifecycleGroupRepoStub) GetByIDLite(_ context.Context, id int64) (*Group, error) {
	if r.group != nil && r.group.ID == id {
		cp := *r.group
		cp.Hydrated = true
		return &cp, nil
	}
	return nil, ErrGroupNotFound
}

type relayLifecycleAccountRepoStub struct {
	AccountRepository
	mu          sync.Mutex
	accounts    map[int64]*Account
	byGroupPlat map[string][]Account
	onList      func(groupID int64, platform string)
}

func (r *relayLifecycleAccountRepoStub) GetByID(_ context.Context, id int64) (*Account, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	a := r.accounts[id]
	if a == nil {
		return nil, ErrAccountNotFound
	}
	cp := *a
	return &cp, nil
}
func (r *relayLifecycleAccountRepoStub) ListSchedulableByGroupIDAndPlatform(_ context.Context, groupID int64, platform string) ([]Account, error) {
	if r.onList != nil {
		r.onList(groupID, platform)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Account(nil), r.byGroupPlat[fmt.Sprintf("%d:%s", groupID, platform)]...), nil
}
func (r *relayLifecycleAccountRepoStub) ListSchedulableByGroupIDAndPlatforms(ctx context.Context, groupID int64, platforms []string) ([]Account, error) {
	if len(platforms) == 0 {
		return nil, nil
	}
	return r.ListSchedulableByGroupIDAndPlatform(ctx, groupID, platforms[0])
}
func (r *relayLifecycleAccountRepoStub) ListSchedulableByPlatform(ctx context.Context, platform string) ([]Account, error) {
	return r.ListSchedulableByGroupIDAndPlatform(ctx, 0, platform)
}
func (r *relayLifecycleAccountRepoStub) ListSchedulableByPlatforms(ctx context.Context, platforms []string) ([]Account, error) {
	if len(platforms) == 0 {
		return nil, nil
	}
	return r.ListSchedulableByGroupIDAndPlatform(ctx, 0, platforms[0])
}
func (r *relayLifecycleAccountRepoStub) ListModelAvailabilityCandidates(ctx context.Context, groupID *int64, platforms []string, _ bool) ([]Account, error) {
	var gid int64
	if groupID != nil {
		gid = *groupID
	}
	platform := ""
	if len(platforms) > 0 {
		platform = platforms[0]
	}
	return r.ListSchedulableByGroupIDAndPlatform(ctx, gid, platform)
}

func (r *relayOutboxRepoStub) MarkConsumed(_ context.Context, ids []int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.acked = append(r.acked, ids...)
	return nil
}

type relayOutboxRepoStub struct {
	acked []int64
	SchedulerOutboxRepository
	mu     sync.Mutex
	events []SchedulerOutboxEvent
}

func (r *relayOutboxRepoStub) ListAfter(_ context.Context, afterID int64, _ int) ([]SchedulerOutboxEvent, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]SchedulerOutboxEvent, 0, len(r.events))
	for _, ev := range r.events {
		if ev.ID > afterID {
			out = append(out, ev)
		}
	}
	return out, nil
}
func (r *relayOutboxRepoStub) ListAfterAndReleaseDedup(ctx context.Context, afterID int64, limit int) ([]SchedulerOutboxEvent, error) {
	return r.ListAfter(ctx, afterID, limit)
}
func (r *relayOutboxRepoStub) FirstCreatedAtAfter(_ context.Context, afterID int64) (time.Time, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, ev := range r.events {
		if ev.ID > afterID {
			return ev.CreatedAt, true, nil
		}
	}
	return time.Time{}, false, nil
}
func (r *relayOutboxRepoStub) DeleteConsumedUpTo(context.Context, int64, int) (int64, error) {
	return 0, nil
}
func (r *relayOutboxRepoStub) TryAcquireCleanupLock(context.Context) (SchedulerOutboxCleanupLease, bool, error) {
	return nil, false, nil
}
func (r *relayOutboxRepoStub) MaxID(context.Context) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var maxID int64
	for _, ev := range r.events {
		if ev.ID > maxID {
			maxID = ev.ID
		}
	}
	return maxID, nil
}

func TestGroupLifecycleRebuildPreReservesVersionAndFencesStaleWrite(t *testing.T) {
	const groupID int64 = 77
	bucket := SchedulerBucket{GroupID: groupID, Platform: PlatformAnthropic, Mode: SchedulerModeSingle}
	acctA := Account{ID: 101, Platform: PlatformAnthropic, Type: AccountTypeAPIKey, Status: StatusActive, Schedulable: true, GroupIDs: []int64{groupID}}
	acctB := Account{ID: 102, Platform: PlatformAnthropic, Type: AccountTypeAPIKey, Status: StatusActive, Schedulable: true, GroupIDs: []int64{groupID}}

	cache := newVersionedRelaySchedulerCache()
	entered := make(chan struct{})
	proceed := make(chan struct{})
	var once sync.Once
	accRepo := &relayLifecycleAccountRepoStub{
		accounts: map[int64]*Account{acctA.ID: &acctA, acctB.ID: &acctB},
		byGroupPlat: map[string][]Account{
			fmt.Sprintf("%d:%s", groupID, PlatformAnthropic): {acctB},
		},
		onList: func(gid int64, platform string) {
			if gid == groupID && platform == PlatformAnthropic {
				once.Do(func() {
					close(entered)
					<-proceed
				})
			}
		},
	}
	grpRepo := &relayLifecycleGroupRepoStub{group: &Group{ID: groupID, Status: StatusActive}}
	svc := NewSchedulerSnapshotService(cache, nil, accRepo, grpRepo, &config.Config{RunMode: config.RunModeStandard})

	gid := groupID
	errCh := make(chan error, 1)
	go func() {
		errCh <- svc.handleGroupEvent(context.Background(), &gid, nil)
	}()

	<-entered
	// Recovery commits and a concurrent cache-miss fallback publishes [A, B] with a newer version.
	fallbackToken, err := cache.CaptureBucketWriteToken(context.Background(), bucket)
	require.NoError(t, err)
	require.NoError(t, cache.SetSnapshot(context.Background(), bucket, fallbackToken, []Account{acctA, acctB}))
	close(proceed)

	err = <-errCh
	require.ErrorIs(t, err, ErrSchedulerBucketWriteFenced, "stale group lifecycle rebuild must be fenced after newer fallback publication")

	cache.mu.Lock()
	gotIDs := append([]int64(nil), cache.snapshots[bucket.String()]...)
	cache.mu.Unlock()
	require.Equal(t, []int64{101, 102}, gotIDs, "group lifecycle rebuild must not overwrite recovered [A, B] with stale [B]")

	// Direct production publication with an unreserved epoch-only token must also be rejected.
	unreserved, err := cache.ReopenBucket(context.Background(), bucket)
	require.NoError(t, err)
	require.Zero(t, unreserved.Version)
	err = svc.rebuildBucketWithTokenPolicyAndQueryCache(context.Background(), schedulerBucketWriteTask{bucket: bucket, token: unreserved}, "direct", true, nil)
	require.ErrorIs(t, err, ErrSchedulerBucketWriteFenced)
}

func TestOutboxAccountRecoveryEventRetriesWhenBucketLockBusy(t *testing.T) {
	const groupID int64 = 88
	bucket := SchedulerBucket{GroupID: groupID, Platform: PlatformAnthropic, Mode: SchedulerModeSingle}
	acctA := Account{ID: 201, Platform: PlatformAnthropic, Type: AccountTypeAPIKey, Status: StatusActive, Schedulable: true, GroupIDs: []int64{groupID}}
	acctB := Account{ID: 202, Platform: PlatformAnthropic, Type: AccountTypeAPIKey, Status: StatusActive, Schedulable: true, GroupIDs: []int64{groupID}}

	cache := newVersionedRelaySchedulerCache()
	accRepo := &relayLifecycleAccountRepoStub{
		accounts: map[int64]*Account{acctA.ID: &acctA, acctB.ID: &acctB},
		byGroupPlat: map[string][]Account{
			fmt.Sprintf("%d:%s", groupID, PlatformAnthropic): {acctA, acctB},
		},
	}
	aid := acctA.ID
	outbox := &relayOutboxRepoStub{
		events: []SchedulerOutboxEvent{{
			ID:        10,
			EventType: SchedulerOutboxEventAccountChanged,
			AccountID: &aid,
			Payload:   map[string]any{"group_ids": []any{float64(groupID)}},
		}},
	}
	svc := NewSchedulerSnapshotService(cache, outbox, accRepo, nil, &config.Config{RunMode: config.RunModeStandard})

	// 1. Stale periodic rebuild captures an older token and holds the bucket lock with stale [B].
	staleToken, err := cache.CaptureBucketWriteToken(context.Background(), bucket)
	require.NoError(t, err)
	locked, err := cache.TryLockBucket(context.Background(), bucket, 30*time.Second)
	require.NoError(t, err)
	require.True(t, locked)

	// 2. Outbox poll runs while the stale rebuild holds the lock: must NOT advance watermark!
	svc.pollOutbox()
	wm, err := cache.GetOutboxWatermark(context.Background())
	require.NoError(t, err)
	require.Zero(t, wm, "outbox watermark must not advance when account recovery rebuild hits a busy bucket lock")

	// 3. Stale rebuild finishes writing [B] and releases the lock.
	require.NoError(t, cache.SetSnapshot(context.Background(), bucket, staleToken, []Account{acctB}))
	require.NoError(t, cache.UnlockBucket(context.Background(), bucket))

	// Losing the epoch after a read is not evidence of supersession.
	cache.loseFence = true
	svc.pollOutbox()
	wm, err = cache.GetOutboxWatermark(context.Background())
	require.NoError(t, err)
	require.Zero(t, wm)
	require.Empty(t, outbox.acked)
	cache.loseFence = false
	// A fresh read and successful publish allow durable acknowledgement.
	svc.pollOutbox()
	wm, err = cache.GetOutboxWatermark(context.Background())
	require.NoError(t, err)
	require.Equal(t, int64(10), wm)
	require.Equal(t, []int64{10}, outbox.acked)

	cache.mu.Lock()
	gotIDs := append([]int64(nil), cache.snapshots[bucket.String()]...)
	cache.mu.Unlock()
	require.Equal(t, []int64{201, 202}, gotIDs, "retried recovery outbox event must restore recovered relay A into bucket membership")
}

func TestOpenAI401OverridesClientBodyHeuristics(t *testing.T) {
	svc := &OpenAIGatewayService{cfg: upstreamModelSyncTestConfig()}
	acct := &Account{ID: 81, Platform: PlatformOpenAI, Type: AccountTypeAPIKey, Status: StatusActive, Schedulable: true}
	for _, msg := range []string{"Your input exceeds the context window of this model.", "server is overloaded"} {
		body := []byte(`{"error":{"message":"` + msg + ` internal-sentinel"}}`)
		fail := newOpenAIUpstreamFailoverError(401, nil, body, msg, false)
		require.True(t, newOpenAIUpstreamFailoverError(401, nil, body, msg, true).RetryableOnSameAccount)
		require.Empty(t, fail.ClientMessage)
		require.False(t, fail.RequestScopedTransient)
		require.False(t, fail.RetryableOnSameAccount)
		require.Equal(t, msg == "server is overloaded", svc.shouldFailoverOpenAIUpstreamResponse(acct, 401, msg, body), "preserve the direct writer for context errors and failover for overloads")
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest("POST", "/v1/responses", nil)
		c.Header("WWW-Authenticate", "bearer")
		c.Header("Retry-After", "42")
		_, err := svc.handleErrorResponse(c.Request.Context(), &http.Response{StatusCode: 401, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(string(body)))}, c, acct, nil)
		require.Error(t, err)
		require.Equal(t, 502, rec.Code)
		require.Equal(t, "false", rec.Result().Header.Get("X-Should-Retry"))
		require.Empty(t, rec.Result().Header.Get("Retry-After"))
		require.Empty(t, rec.Result().Header.Get("WWW-Authenticate"))
		require.NotContains(t, rec.Body.String(), "internal-sentinel")
	}
}

func TestOpenAIPool401RetryPolicyOverridesOverloadBody(t *testing.T) {
	for _, tc := range []struct {
		name  string
		codes []any
		body  string
		retry bool
	}{
		{"empty", []any{}, `{"error":{"code":"slow_down"}}`, false},
		{"excluded", []any{429, 503}, `{"error":{"code":"server_is_overloaded"}}`, false},
		{"message", []any{429}, `{"error":{"message":"Our servers are currently overloaded. Please try again later."}}`, false},
		{"included", []any{401}, `{"error":{"code":"server_is_overloaded"}}`, true},
		{"default", nil, `{"error":{"code":"slow_down"}}`, true},
	} {
		for _, path := range []string{"responses", "compat", "grok-compat"} {
			t.Run(tc.name+"/"+path, func(t *testing.T) {
				c, _ := gin.CreateTestContext(httptest.NewRecorder())
				c.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
				resp := &http.Response{StatusCode: http.StatusUnauthorized, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(tc.body))}
				svc := &OpenAIGatewayService{cfg: &config.Config{}, httpUpstream: &httpUpstreamRecorder{resp: resp}}
				account := &Account{ID: 161, Platform: PlatformOpenAI, Type: AccountTypeAPIKey, Status: StatusActive, Schedulable: true,
					Credentials: map[string]any{"api_key": "sk-test", "base_url": "https://api.example.test", "pool_mode": true},
					Extra:       map[string]any{"openai_responses_supported": true},
				}
				if tc.codes != nil {
					account.Credentials["pool_mode_retry_status_codes"] = tc.codes
				}
				var failover *UpstreamFailoverError
				if path == "responses" {
					_, err := svc.Forward(c.Request.Context(), c, account, []byte(`{"model":"gpt-5.2","stream":false,"input":"hello"}`))
					require.ErrorAs(t, err, &failover)
				} else {
					if path == "grok-compat" {
						account.Platform = PlatformGrok
					}
					body := []byte(tc.body)
					failover = svc.failoverOpenAIUpstreamHTTPError(c.Request.Context(), c, account, resp, body, extractUpstreamErrorMessage(body), "model")
					require.NotNil(t, failover)
				}
				require.Equal(t, http.StatusUnauthorized, failover.StatusCode)
				require.Equal(t, tc.retry, failover.RetryableOnSameAccount)
				require.False(t, failover.RequestScopedTransient)
				require.False(t, c.Writer.Written())
			})
		}
	}
}

func TestOpenAIStream401HonorsPoolRetryPolicy(t *testing.T) {
	for _, event := range []struct{ name, raw, message string }{
		{"slow_down", `{"type":"error","error":{"status":401,"code":"slow_down"}}`, "slow down"},
		{"overload", `{"type":"response.failed","response":{"error":{"type":"authentication_error","code":"server_is_overloaded"}}}`, "server is overloaded"},
		{"transient", `{"type":"response.failed","response":{"error":{"status_code":401,"message":"An error occurred while processing your request"}}}`, "An error occurred while processing your request"},
	} {
		for _, tc := range []struct {
			name  string
			pool  bool
			codes []any
			retry bool
		}{
			{"not_pool", false, nil, false},
			{"empty", true, []any{}, false},
			{"excluded", true, []any{429, 503}, false},
			{"default", true, nil, true},
			{"included", true, []any{401}, true},
		} {
			t.Run(event.name+"/"+tc.name, func(t *testing.T) {
				acct := &Account{ID: 77, Platform: PlatformOpenAI, Type: AccountTypeAPIKey, Status: StatusActive, Schedulable: true, Credentials: map[string]any{"pool_mode": tc.pool}}
				if tc.codes != nil {
					acct.Credentials["pool_mode_retry_status_codes"] = tc.codes
				}
				svc := &OpenAIGatewayService{cfg: upstreamModelSyncTestConfig()}
				payload := []byte(event.raw)
				fail := svc.newOpenAIStreamFailoverErrorWithModel(nil, acct, false, "", payload, event.message, "model")
				require.Equal(t, http.StatusUnauthorized, fail.StatusCode)
				require.Equal(t, tc.retry, fail.RetryableOnSameAccount)
				require.False(t, fail.RequestScopedTransient)
				require.False(t, svc.newOpenAIAccountFailoverError(acct, 401, nil, payload, event.message, true, true).RetryableOnSameAccount, "a disabled credential must never be retried")
			})
		}
	}
}
