package service

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestDualAnchorAuthorityFailClosed(t *testing.T) {
	t.Setenv(anyTokenBridgeTokenEnv, "test-bridge")
	t.Setenv("ANYTOKEN_DUAL_ANCHOR_AUTHORITY_TOKEN", "test-authority")
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		require.Equal(t, "/api/internal/dual-anchor-policy", r.URL.Path)
		require.Equal(t, "test-bridge", r.Header.Get("X-AnyToken-Bridge-Token"))
		require.Equal(t, "test-authority", r.Header.Get("X-AnyToken-Dual-Authority-Token"))
		require.Equal(t, "principal", r.URL.Query().Get("namespace"))
		require.Equal(t, "12", r.URL.Query().Get("userId"))
		require.Equal(t, "15", r.URL.Query().Get("keyId"))
		_, _ = w.Write([]byte(`{"allow":true}`))
	}))
	defer server.Close()
	cfg := dualAnchorConfig{authorityURL: server.URL, namespace: "principal"}
	id := dualAnchorIdentity{key: 15, user: 12}
	require.True(t, dualAnchorAuthorityAllows(context.Background(), cfg, id, server.Client()))
	for _, bad := range []string{"", "http://127.0.0.1", server.URL + "/other", server.URL + "?bad=1", "https://user:pass@example.org"} {
		cfg.authorityURL = bad
		require.False(t, dualAnchorAuthorityAllows(context.Background(), cfg, id, server.Client()), bad)
	}
	require.EqualValues(t, 1, calls.Load())
}

func TestDualAnchorAuthorityDenialOversizeAndRedirect(t *testing.T) {
	t.Setenv(anyTokenBridgeTokenEnv, "test-bridge")
	t.Setenv("ANYTOKEN_DUAL_ANCHOR_AUTHORITY_TOKEN", "test-authority")
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		switch r.URL.Query().Get("namespace") {
		case "redirect":
			http.Redirect(w, r, "/leak", http.StatusFound)
		case "large":
			_, _ = w.Write([]byte(strings.Repeat("x", 5000)))
		case "slow":
			time.Sleep(600 * time.Millisecond)
			_, _ = w.Write([]byte(`{"allow":true}`))
		default:
			_, _ = w.Write([]byte(`{"allow":false}`))
		}
	}))
	defer server.Close()
	for _, namespace := range []string{"redirect", "large", "slow", "denied"} {
		require.False(t, dualAnchorAuthorityAllows(context.Background(), dualAnchorConfig{authorityURL: server.URL, namespace: namespace}, dualAnchorIdentity{key: 15, user: 12}, server.Client()))
	}
	require.EqualValues(t, 4, calls.Load(), "redirect must never be followed")
}
