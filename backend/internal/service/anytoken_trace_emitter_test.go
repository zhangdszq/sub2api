package service

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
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

func TestBuildAnyTokenTracePayload_UpstreamRequestIDAndSessionID(t *testing.T) {
	sid := "sess-20k-alpha"
	usage := &UsageLog{
		ID:        42,
		RequestID: "local:019c-local-uuid",
		Model:     "claude-sonnet-4-6",
		SessionID: &sid,
	}

	// Context-carried upstream request-id populates UpstreamRequestID even when UsageLog.RequestID is synthetic local/client.
	ctx := WithAnyTokenTraceUpstreamRequestID(context.Background(), "req_011CABC123456789")
	p := buildAnyTokenTracePayloadWithContext(ctx, usage)
	require.Equal(t, "local:019c-local-uuid", p.TraceID)
	require.Equal(t, "req_011CABC123456789", p.UpstreamRequestID)
	require.Equal(t, "sess-20k-alpha", p.SessionID)

	// Explicit UsageLog.UpstreamRequestID wins over context.
	explicit := "req_011CEXPLICIT999"
	usage.UpstreamRequestID = &explicit
	pExplicit := buildAnyTokenTracePayloadWithContext(ctx, usage)
	require.Equal(t, explicit, pExplicit.UpstreamRequestID)

	// Without explicit or context ID, synthetic billing dedup IDs must NOT leak into UpstreamRequestID.
	usage.UpstreamRequestID = nil
	for _, synthetic := range []string{"client:c-1", "local:l-2", "generated:g-3", "web_search:ws-4"} {
		usage.RequestID = synthetic
		pSyn := buildAnyTokenTracePayloadWithContext(context.Background(), usage)
		require.Empty(t, pSyn.UpstreamRequestID, "synthetic request id %q should not become upstream_request_id", synthetic)
	}
}

func TestAnyTokenTerminalValidationAndUpstreamErrors(t *testing.T) {
	e := &anyTokenTraceEmitter{ch: make(chan AnyTokenTracePayload, 4)}
	anyTokenEmitterMu.Lock()
	prev := anyTokenEmitterInst
	anyTokenEmitterInst = e
	anyTokenEmitterMu.Unlock()
	t.Cleanup(func() {
		anyTokenEmitterMu.Lock()
		anyTokenEmitterInst = prev
		anyTokenEmitterMu.Unlock()
	})
	key := &APIKey{ID: 7, UserID: 3, Name: "validation test"}
	svc, acc := newProtocolFixtureService(t, nil)
	for _, model := range []string{"claude-opus-5-5", "claude-sonnet-5-5"} {
		clientID := uuid.NewString()
		ctx := context.WithValue(context.Background(), ctxkey.ClientRequestID, clientID)
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil).WithContext(ctx)
		body := []byte(`{"model":"` + model + `","messages":[{"role":"user","content":"test"}],"max_tokens":8,"thinking":{"type":"enabled","budget_tokens":4}}`)
		req, err := ParseGatewayRequest(NewRequestBodyRef(body), PlatformAnthropic)
		require.NoError(t, err)
		result, err := svc.Forward(ctx, c, acc, req)
		require.Nil(t, result)
		require.ErrorContains(t, err, "requires adaptive thinking")
		require.Equal(t, http.StatusBadRequest, w.Code)
		EmitAnyTokenForwardError(c, key, acc, model, 0, err)
		require.Len(t, e.ch, 1)
		trace := <-e.ch
		require.Equal(t, clientID, trace.TraceID)
		require.Equal(t, clientID, w.Result().Header.Get(AnyTokenTraceIDHeader))
		require.Equal(t, AnyTokenRequestMessages, trace.RequestKind)
		require.True(t, trace.GatewayValidationRejected)
		require.Equal(t, model, trace.Model)
		require.Equal(t, key.ID, trace.Sub2ApiAPIKeyID)
		require.Equal(t, http.StatusBadRequest, trace.StatusCode)
		require.Empty(t, trace.UpstreamRequestID)
		require.Zero(t, trace.Sub2ApiAccountID)
		require.Nil(t, trace.SourceAccountID)
		require.Zero(t, trace.TotalTokens)
		require.Zero(t, trace.CostUSD)
		// A second submission of the same terminal event must update the same record.
		EmitAnyTokenForwardError(c, key, acc, model, 0, err)
		replay := <-e.ch
		require.Equal(t, trace.TraceID, replay.TraceID)
		require.Equal(t, trace.CalledAt, replay.CalledAt)

		countWriter := httptest.NewRecorder()
		countContext, _ := gin.CreateTestContext(countWriter)
		countContext.Request = httptest.NewRequest(http.MethodPost, "/v1/messages/count_tokens", nil)
		countErr := svc.ForwardCountTokens(ctx, countContext, acc, req)
		require.True(t, IsGatewayRequestValidationError(countErr))
		require.Equal(t, http.StatusBadRequest, countWriter.Code)
		EmitAnyTokenLocalValidationError(countContext, key, model, AnyTokenRequestCountTokens)
		countTrace := <-e.ch
		require.Equal(t, countWriter.Result().Header.Get(AnyTokenTraceIDHeader), countTrace.TraceID)
		require.NotEmpty(t, countTrace.TraceID)
		require.Equal(t, AnyTokenRequestCountTokens, countTrace.RequestKind)
		require.Zero(t, countTrace.Sub2ApiUsageID)
		require.Zero(t, countTrace.CostUSD)
	}

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	c.Header("request-id", "req_test_upstream_error")
	c.Status(http.StatusBadRequest)
	EmitAnyTokenForwardError(c, key, acc, "claude-opus-4-6", 0, errors.New("upstream rejection"))
	require.Len(t, e.ch, 1)
	trace := <-e.ch
	require.False(t, trace.GatewayValidationRejected)
	require.Equal(t, "req_test_upstream_error", trace.UpstreamRequestID)
	require.Equal(t, http.StatusBadRequest, trace.StatusCode)
	require.Equal(t, acc.ID, trace.Sub2ApiAccountID)
}

func TestEmitAnyTokenErrorTrace(t *testing.T) {
	received := make(chan AnyTokenTracePayload, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p AnyTokenTracePayload
		require.NoError(t, json.NewDecoder(r.Body).Decode(&p))
		received <- p
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	emitter := newAnyTokenTraceEmitter(srv.URL+"/api/internal/traces/ingest", "bridge-secret-err", srv.Client())
	anyTokenEmitterMu.Lock()
	prev := anyTokenEmitterInst
	anyTokenEmitterInst = emitter
	anyTokenEmitterMu.Unlock()
	defer func() {
		anyTokenEmitterMu.Lock()
		anyTokenEmitterInst = prev
		anyTokenEmitterMu.Unlock()
	}()

	key := &APIKey{ID: 7, UserID: 3, Name: "QA", Key: "sk-ent-test0123456789abcd"}
	acc := &Account{ID: 9, Name: "ACC-US-01"}

	EmitAnyTokenErrorTrace(key, acc, "claude-sonnet-4-6", "1.2.3.4", 529, "req_011CERR529", "sess-err-1", 2, "", false)
	select {
	case got := <-received:
		require.Equal(t, "req_011CERR529", got.UpstreamRequestID)
		require.Equal(t, "sess-err-1", got.SessionID)
		require.Equal(t, 529, got.StatusCode)
		require.Equal(t, "529 OVERLOADED", got.StatusText)
		require.False(t, got.RiskGateBlocked)
		require.Equal(t, 2, got.FailoverCount)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for error trace delivery")
	}
}

func TestAnyTokenRelaySourceAttributionRoundTrip(t *testing.T) {
	gin.SetMode(gin.TestMode)

	workerAccount := &Account{
		ID:       4,
		Name:     "ACC-POOL-027",
		Platform: PlatformAnthropic,
		Type:     AccountTypeOAuth,
		Proxy:    &Proxy{Host: "207.152.109.107"},
		Extra: map[string]any{
			"anytoken_account_id":   float64(27),
			"anytoken_account_code": "ACC-POOL-027",
			"anytoken_email":        "pool27@example.com",
			"anytoken_plan":         "Pro",
			"anytoken_egress_ip":    "207.152.109.107",
			"anytoken_region":       "US/Illinois",
			"anytoken_pool_tier":    "PRO",
		},
	}

	// Non-relay request must NEVER emit internal source header.
	recPublic := httptest.NewRecorder()
	cPublic, _ := gin.CreateTestContext(recPublic)
	cPublic.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	WriteAnyTokenRelaySourceHeaders(context.Background(), cPublic, workerAccount)
	require.Empty(t, recPublic.Header().Get(AnyTokenRelaySourceMetaHeader))

	// Verified internal relay request emits base64url source attribution header.
	recRelay := httptest.NewRecorder()
	cRelay, _ := gin.CreateTestContext(recRelay)
	cRelay.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	verifiedCtx := context.WithValue(context.Background(), trustedClaudeInjectionModeContextKey{}, "MICRO")
	WriteAnyTokenRelaySourceHeaders(verifiedCtx, cRelay, workerAccount)
	encoded := recRelay.Header().Get(AnyTokenRelaySourceMetaHeader)
	require.NotEmpty(t, encoded)

	// Untrusted non-relay account on Hop 1 must ignore the header.
	nonRelayAcc := &Account{ID: 10, Platform: PlatformAnthropic, Type: AccountTypeAPIKey}
	require.Nil(t, ExtractAnyTokenRelaySourceFromHeaders(nonRelayAcc, recRelay.Header()))

	// Trusted SG relay account parses downstream worker attribution and populates trace payload.
	sgRelayAcc := &Account{
		ID:       2,
		Name:     "US-EAST-POOL-PRO",
		Platform: PlatformAnthropic,
		Type:     AccountTypeAPIKey,
		Extra:    map[string]any{"anytoken_relay_node_code": "us-worker-01"},
	}
	ctx := WithAnyTokenTraceUpstreamRequestID(context.Background(), "req_011CRELAY200")
	ctx = WithAnyTokenTraceRelaySource(ctx, sgRelayAcc, recRelay.Header())
	usage := &UsageLog{
		ID:        55,
		RequestID: "client:abc",
		AccountID: sgRelayAcc.ID,
		Account:   sgRelayAcc,
		Model:     "claude-sonnet-4-6",
	}
	payload := buildAnyTokenTracePayloadWithContext(ctx, usage)
	require.Equal(t, "req_011CRELAY200", payload.UpstreamRequestID)
	require.NotNil(t, payload.SourceAccountID)
	require.Equal(t, int64(27), *payload.SourceAccountID)
	require.Equal(t, "ACC-POOL-027", payload.SourceAccountCode)
	require.Equal(t, "pool27@example.com", payload.SourceAccountEmail)
	require.Equal(t, "207.152.109.107", payload.SourceEgressIP)
	require.Equal(t, "US/Illinois", payload.SourceRegion)
	require.Equal(t, "Pro", payload.SourceAccountPlan)
	require.Equal(t, "PRO", payload.PoolTier)
}
