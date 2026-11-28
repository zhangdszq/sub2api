package service

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestBuildAnyTokenTracePayloadAndDeliver(t *testing.T) {
	received := make(chan AnyTokenTracePayload, 1)
	var receivedToken string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedToken = r.Header.Get(anyTokenBridgeHeader)
		var p AnyTokenTracePayload
		err := json.NewDecoder(r.Body).Decode(&p)
		require.NoError(t, err)
		received <- p
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	emitter := newAnyTokenTraceEmitter(srv.URL+"/api/internal/traces/ingest", "bridge-secret-123", srv.Client())
	anyTokenEmitterMu.Lock()
	prev := anyTokenEmitterInst
	anyTokenEmitterInst = emitter
	anyTokenEmitterMu.Unlock()
	defer func() {
		anyTokenEmitterMu.Lock()
		anyTokenEmitterInst = prev
		anyTokenEmitterMu.Unlock()
	}()

	gid := int64(7)
	ttft := 385
	dur := 2410
	ip := "116.228.41.10"
	usage := &UsageLog{
		ID:                  9001,
		UserID:              11,
		APIKeyID:            22,
		AccountID:           33,
		GroupID:             &gid,
		RequestID:           "trc-e2e-test-001",
		Model:               "claude-opus-4-6",
		RequestedModel:      "claude-opus-4-6",
		InputTokens:         4000,
		OutputTokens:        1200,
		CacheReadTokens:     36000,
		CacheCreationTokens: 0,
		TotalCost:           0.194,
		ActualCost:          0.194,
		FirstTokenMs:        &ttft,
		DurationMs:          &dur,
		IPAddress:           &ip,
		CreatedAt:           time.Date(2026, 11, 28, 6, 30, 0, 0, time.UTC),
		APIKey: &APIKey{
			ID:   22,
			Name: "算法研发部",
			Key:  "sk-ent-alpha0123456789abcd",
		},
		Group: &Group{
			ID:   7,
			Name: "pool-enterprise-alpha",
		},
		Account: &Account{
			ID:   33,
			Name: "ACC-SG-ALPHA-01",
			Proxy: &Proxy{
				Host: "198.51.100.14",
			},
			Extra: map[string]any{
				"anytoken_account_id":   float64(101),
				"anytoken_account_code": "ACC-SG-ALPHA-01",
				"anytoken_email":        "alpha.pool01@anytoken.io",
				"anytoken_plan":         "Claude Max 20x",
				"anytoken_egress_ip":    "198.51.100.14",
				"anytoken_region":       "ap-southeast-1 (新加坡)",
			},
		},
	}

	EmitAnyTokenTrace(usage)

	select {
	case got := <-received:
		require.Equal(t, "bridge-secret-123", receivedToken)
		require.Equal(t, "trc-e2e-test-001", got.TraceID)
		require.Equal(t, "pool-enterprise-alpha", got.ClusterCode)
		require.Equal(t, "ACC-SG-ALPHA-01", got.SourceAccountCode)
		require.Equal(t, "198.51.100.14", got.SourceEgressIP)
		require.NotNil(t, got.SourceAccountID)
		require.Equal(t, int64(101), *got.SourceAccountID)
		require.Equal(t, "sk-ent-alpha...abcd", got.APIKeyPrefix)
		require.Equal(t, 41200, got.TotalTokens)
		require.Equal(t, 90.0, got.CacheHitPct)
		require.Equal(t, 385, got.TtftMs)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for AnyToken trace delivery")
	}
}
