package service

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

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
