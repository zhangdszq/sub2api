package service

import (
	"context"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

// A regional member's ban carried back through a managed relay must not disable the relay (incident 12-16:
// relay #19 stayed in error for five days after one member's organization was disabled).
func TestRelayKeepsServingWhenAMemberIsBanned(t *testing.T) {
	cases := map[string]struct {
		status int
		body   string
	}{
		"organization disabled": {400, `{"type":"error","error":{"type":"invalid_request_error","message":"This organization has been disabled. An organization admin can appeal at https://console.anthropic.com/appeal"}}`},
		"verification portal":   {403, `{"type":"error","error":{"type":"permission_error","message":"Your account can’t receive replies from Claude right now. You can find the next step in the Anthropic Verification Portal"}}`},
		"oauth not allowed":     {403, `{"type":"error","error":{"type":"permission_error","message":"OAuth authentication is currently not allowed for this organization."}}`},
		"identity verification": {400, `{"type":"error","error":{"message":"Identity verification is required to continue"}}`},
		"payment required":      {402, `{"type":"error","error":{"message":"Payment required"}}`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			relay, _ := relayIncidentFixture()
			relay.Status, relay.ErrorMessage, relay.Schedulable = StatusActive, "", true
			delete(relay.Extra, relayAuthHoldKey)
			repo := &relayIncidentRepo{row: relay}
			s := RateLimitService{accountRepo: repo, cfg: upstreamModelSyncTestConfig()}

			failover := s.HandleUpstreamError(context.Background(), relay, tc.status, http.Header{}, []byte(tc.body))

			require.True(t, failover, "the request still moves to another account")
			require.Zero(t, repo.ordinary, "the relay must stay schedulable")
			require.Zero(t, repo.holds)
		})
	}
}

func TestRelayOwnFailuresKeepTheirPenalty(t *testing.T) {
	relay, _ := relayIncidentFixture()
	relay.Status, relay.ErrorMessage, relay.Schedulable = StatusActive, "", true
	delete(relay.Extra, relayAuthHoldKey)
	repo := &relayIncidentRepo{row: relay}
	s := RateLimitService{accountRepo: repo, cfg: upstreamModelSyncTestConfig()}

	// A regional ingress rejection names no provider account: the relay itself is at fault.
	s.HandleUpstreamError(context.Background(), relay, 403, http.Header{},
		[]byte(`{"type":"error","error":{"type":"permission_error","message":"Access denied"}}`))
	require.Equal(t, 1, repo.ordinary)
	s.HandleUpstreamError(context.Background(), relay, 401, http.Header{}, nil)
	require.Equal(t, 1, repo.holds)
}

func TestOrdinaryAPIKeyAccountIsStillDisabledByAnOrganizationBan(t *testing.T) {
	account, _ := relayIncidentFixture()
	account.Status, account.ErrorMessage, account.Schedulable = StatusActive, "", true
	delete(account.Extra, "anytoken_relay_node_code")
	repo := &relayIncidentRepo{row: account}
	s := RateLimitService{accountRepo: repo, cfg: upstreamModelSyncTestConfig()}

	s.HandleUpstreamError(context.Background(), account, 400, http.Header{},
		[]byte(`{"type":"error","error":{"message":"This organization has been disabled."}}`))

	require.Equal(t, 1, repo.ordinary)
}

func TestRelayMemberFailureIgnoresUnrelatedErrors(t *testing.T) {
	require.False(t, isRelayMemberAccountFailure(400, []byte(`{"error":{"message":"max_tokens: Field required"}}`)))
	require.False(t, isRelayMemberAccountFailure(429, []byte(`{"error":{"message":"organization has been disabled"}}`)))
	require.False(t, isRelayMemberAccountFailure(503, nil))
	require.True(t, isRelayMemberAccountFailure(400, []byte("This organization has been disabled")))
}
