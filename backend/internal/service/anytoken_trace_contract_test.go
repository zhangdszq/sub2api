//go:build unit

package service

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// installAnyTokenTraceCapture routes emitted traces into a channel instead of a sink.
func installAnyTokenTraceCapture(t *testing.T) chan AnyTokenTracePayload {
	t.Helper()
	e := &anyTokenTraceEmitter{ch: make(chan AnyTokenTracePayload, 16)}
	anyTokenEmitterMu.Lock()
	prev := anyTokenEmitterInst
	anyTokenEmitterInst = e
	anyTokenEmitterMu.Unlock()
	t.Cleanup(func() {
		anyTokenEmitterMu.Lock()
		anyTokenEmitterInst = prev
		anyTokenEmitterMu.Unlock()
	})
	return e.ch
}

func nextAnyTokenTrace(t *testing.T, ch chan AnyTokenTracePayload) AnyTokenTracePayload {
	t.Helper()
	select {
	case p := <-ch:
		return p
	case <-time.After(2 * time.Second):
		t.Fatal("expected an AnyToken trace")
		return AnyTokenTracePayload{}
	}
}

func requireNoAnyTokenTrace(t *testing.T, ch chan AnyTokenTracePayload) {
	t.Helper()
	select {
	case p := <-ch:
		t.Fatalf("unexpected extra trace %q", p.TraceID)
	case <-time.After(50 * time.Millisecond):
	}
}

// newAnyTokenIngressContext mimics the ClientRequestID middleware with a non-UUID client
// request id, so the public trace id differs from the usage request id.
func newAnyTokenIngressContext(t *testing.T) (*gin.Context, *httptest.ResponseRecorder, string) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	ctx := context.WithValue(context.Background(), ctxkey.ClientRequestID, "client-req-not-uuid")
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil).WithContext(ctx)
	id, _ := BeginAnyTokenRequestTrace(c)
	require.Equal(t, id, rec.Header().Get(AnyTokenTraceIDHeader))
	return c, rec, id
}

// usageWorkerContext mirrors the handler's detached usage worker context.
func usageWorkerContext(c *gin.Context) context.Context {
	base := context.WithValue(context.Background(), ctxkey.ClientRequestID, "client-req-not-uuid")
	return CarryAnyTokenRequestTrace(base, c.Request.Context())
}

func recordGatewayUsageForTrace(t *testing.T, ctx context.Context, result *ForwardResult, key *APIKey, account *Account, billingErr error) error {
	t.Helper()
	billingRepo := &openAIRecordUsageBillingRepoStub{err: billingErr}
	svc := newGatewayRecordUsageServiceWithBillingRepoForTest(&openAIRecordUsageLogRepoStub{}, billingRepo,
		&openAIRecordUsageUserRepoStub{}, &openAIRecordUsageSubRepoStub{})
	if key == nil {
		key = &APIKey{ID: 501, Name: "dept-a (D1)"}
	}
	if account == nil {
		account = &Account{ID: 701, Platform: PlatformAnthropic, Type: AccountTypeOAuth}
	}
	return svc.RecordUsage(ctx, &RecordUsageInput{Result: result, APIKey: key, User: &User{ID: 601}, Account: account})
}

func streamResult(id string) *ForwardResult {
	return &ForwardResult{
		RequestID: id,
		Usage: ClaudeUsage{InputTokens: 10, OutputTokens: 6, CacheCreationInputTokens: 7,
			CacheCreation5mTokens: 3, CacheCreation1hTokens: 4},
		Model: "claude-sonnet-4", Stream: true, Duration: time.Second,
	}
}

func TestAnyTokenUsageTraceCarriesClientTraceAndBillingFields(t *testing.T) {
	traces := installAnyTokenTraceCapture(t)
	c, _, publicID := newAnyTokenIngressContext(t)

	require.NoError(t, recordGatewayUsageForTrace(t, usageWorkerContext(c), streamResult("req_ok"), nil, nil, nil))
	got := nextAnyTokenTrace(t, traces)
	require.Equal(t, "client:client-req-not-uuid", got.TraceID, "trace_id derivation must stay unchanged")
	require.Equal(t, publicID, got.ClientTraceID)
	require.NotNil(t, got.IsStream)
	require.True(t, *got.IsStream)
	require.NotNil(t, got.RateMultiplier)
	require.InDelta(t, 1.1, *got.RateMultiplier, 1e-9)
	require.Equal(t, 3, got.CacheCreation5mTokens)
	require.Equal(t, 4, got.CacheCreation1hTokens)
	require.Equal(t, http.StatusOK, got.StatusCode)
	require.False(t, got.StreamInterrupted || got.ClientDisconnected || got.BillingFailed || got.RelayHop)
	calledAt, err := time.Parse(time.RFC3339Nano, got.CalledAt)
	require.NoError(t, err)
	require.NotZero(t, calledAt.Nanosecond(), "called_at must keep sub-second precision")

	// Without the ledger the client trace id follows the ingress rule for UUID client ids.
	clientID := uuid.NewString()
	ctx := context.WithValue(context.Background(), ctxkey.ClientRequestID, clientID)
	require.NoError(t, recordGatewayUsageForTrace(t, ctx, streamResult("req_ok_2"), nil, nil, nil))
	require.Equal(t, clientID, nextAnyTokenTrace(t, traces).ClientTraceID)
}

func TestAnyTokenUsageTraceReportsStreamInterruption(t *testing.T) {
	traces := installAnyTokenTraceCapture(t)

	t.Run("client disconnect observed by forward", func(t *testing.T) {
		c, _, _ := newAnyTokenIngressContext(t)
		result := streamResult("req_cd")
		result.ClientDisconnect = true
		require.NoError(t, recordGatewayUsageForTrace(t, usageWorkerContext(c), result, nil, nil, nil))
		got := nextAnyTokenTrace(t, traces)
		require.Equal(t, 499, got.StatusCode)
		require.Equal(t, "499 Client Closed Request", got.StatusText)
		require.True(t, got.ClientDisconnected)
		require.True(t, got.StreamInterrupted)
		require.Positive(t, got.TotalTokens, "partial usage stays billed")
	})
	t.Run("upstream cut the stream", func(t *testing.T) {
		c, _, _ := newAnyTokenIngressContext(t)
		MarkAnyTokenRequestStreamInterrupted(c)
		require.NoError(t, recordGatewayUsageForTrace(t, usageWorkerContext(c), streamResult("req_up"), nil, nil, nil))
		got := nextAnyTokenTrace(t, traces)
		require.Equal(t, 502, got.StatusCode)
		require.Equal(t, "502 Bad Gateway", got.StatusText)
		require.True(t, got.StreamInterrupted)
		require.False(t, got.ClientDisconnected)
	})
	t.Run("client gone when the stream broke", func(t *testing.T) {
		c, _, _ := newAnyTokenIngressContext(t)
		reqCtx, cancel := context.WithCancel(c.Request.Context())
		cancel()
		c.Request = c.Request.WithContext(reqCtx)
		MarkAnyTokenRequestStreamInterrupted(c)
		require.NoError(t, recordGatewayUsageForTrace(t, usageWorkerContext(c), streamResult("req_gone"), nil, nil, nil))
		got := nextAnyTokenTrace(t, traces)
		require.Equal(t, 499, got.StatusCode)
		require.True(t, got.ClientDisconnected)
	})
}

func TestAnyTokenUsageTraceFlagsBillingFailure(t *testing.T) {
	traces := installAnyTokenTraceCapture(t)
	billingErr := errors.New("billing tx failed")

	err := recordGatewayUsageForTrace(t, context.Background(), streamResult("req_bill"), nil, nil, billingErr)
	require.ErrorIs(t, err, billingErr)
	got := nextAnyTokenTrace(t, traces)
	require.True(t, got.BillingFailed)
	require.Zero(t, got.CostUSD)
	require.Positive(t, got.OriginalCostUSD)

	openAI := newOpenAIRecordUsageServiceWithBillingRepoForTest(&openAIRecordUsageLogRepoStub{},
		&openAIRecordUsageBillingRepoStub{err: billingErr}, &openAIRecordUsageUserRepoStub{}, &openAIRecordUsageSubRepoStub{}, nil)
	err = openAI.RecordUsage(context.Background(), &OpenAIRecordUsageInput{
		Result:  &OpenAIForwardResult{RequestID: "resp_bill", Usage: OpenAIUsage{InputTokens: 8, OutputTokens: 4}, Model: "gpt-5.1", Duration: time.Second},
		APIKey:  &APIKey{ID: 502},
		User:    &User{ID: 602},
		Account: &Account{ID: 702, Platform: PlatformOpenAI},
	})
	require.ErrorIs(t, err, billingErr)
	got = nextAnyTokenTrace(t, traces)
	require.True(t, got.BillingFailed)
	require.NotNil(t, got.IsStream)
}

func TestAnyTokenErrorTraceCarriesRequestScopeOnce(t *testing.T) {
	traces := installAnyTokenTraceCapture(t)
	c, _, publicID := newAnyTokenIngressContext(t)
	RecordAnyTokenRequestStream(c, true)
	key := &APIKey{ID: 9, UserID: 3, Name: "dept-b (D2)"}

	EmitAnyTokenRequestErrorTrace(c, AnyTokenErrorTrace{APIKey: key, Model: "claude-opus-4-6", StatusCode: 529, FailoverCount: 2})
	got := nextAnyTokenTrace(t, traces)
	require.True(t, strings.HasPrefix(got.TraceID, "err-"), "error trace_id derivation must stay unchanged")
	require.Equal(t, publicID, got.ClientTraceID)
	require.NotNil(t, got.IsStream)
	require.True(t, *got.IsStream)
	require.Equal(t, "529 OVERLOADED", got.StatusText)
	_, err := time.Parse(time.RFC3339Nano, got.CalledAt)
	require.NoError(t, err)

	// A second terminal report for the same request is suppressed.
	EmitAnyTokenRequestErrorTrace(c, AnyTokenErrorTrace{APIKey: key, StatusCode: 503})
	requireNoAnyTokenTrace(t, traces)

	// A request whose usage record was submitted never gets an error trace.
	other, _, _ := newAnyTokenIngressContext(t)
	MarkAnyTokenRequestTraceReported(other.Request.Context())
	EmitAnyTokenRequestErrorTrace(other, AnyTokenErrorTrace{APIKey: key, StatusCode: 503})
	requireNoAnyTokenTrace(t, traces)

	// Local validation traces carry the same public id in both fields.
	local, _, localID := newAnyTokenIngressContext(t)
	EmitAnyTokenLocalValidationError(local, key, "claude-opus-4-6", AnyTokenRequestMessages)
	localTrace := nextAnyTokenTrace(t, traces)
	require.Equal(t, localID, localTrace.TraceID)
	require.Equal(t, localID, localTrace.ClientTraceID)
}

func TestAnyTokenForwardErrorWithoutUpstreamRequestIDIsReported(t *testing.T) {
	traces := installAnyTokenTraceCapture(t)
	c, _, publicID := newAnyTokenIngressContext(t)
	c.Status(http.StatusServiceUnavailable)
	account := &Account{ID: 44, Name: "ACC-1", Extra: map[string]any{"anytoken_account_id": float64(144)}}

	EmitAnyTokenForwardError(c, &APIKey{ID: 9, UserID: 3}, account, "claude-sonnet-4", 1, errors.New("dial tcp: connection refused"))
	got := nextAnyTokenTrace(t, traces)
	require.Equal(t, http.StatusServiceUnavailable, got.StatusCode)
	require.Empty(t, got.UpstreamRequestID)
	require.Equal(t, publicID, got.ClientTraceID)
	require.Equal(t, int64(44), got.Sub2ApiAccountID)
	require.Equal(t, 1, got.FailoverCount)
}

func TestAnyTokenRelayHopClassification(t *testing.T) {
	traces := installAnyTokenTraceCapture(t)
	relayKey := &APIKey{ID: 71, Name: "relay-POOL-US", User: &User{ID: 1, Role: RoleAdmin}}
	customerKey := &APIKey{ID: 72, Name: "relay-looking-name", User: &User{ID: 9, Role: RoleUser}}

	require.NoError(t, recordGatewayUsageForTrace(t, context.Background(), streamResult("req_relay"), relayKey, nil, nil))
	require.True(t, nextAnyTokenTrace(t, traces).RelayHop, "a control-plane relay key marks the regional hop")
	require.NoError(t, recordGatewayUsageForTrace(t, context.Background(), streamResult("req_cust"), customerKey, nil, nil))
	require.False(t, nextAnyTokenTrace(t, traces).RelayHop, "customers cannot claim relay_hop by key name")

	// A verified relay signature is remembered on the ledger, so detached usage workers see it.
	t.Setenv(anyTokenBridgeTokenEnv, "relay-secret")
	c, _, _ := newAnyTokenIngressContext(t)
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	headers := http.Header{}
	headers.Set(AnyTokenClaudeInjectionModeHeader, "FULL")
	headers.Set(AnyTokenClaudeInjectionTimestampHeader, ts)
	headers.Set(AnyTokenClaudeInjectionSignatureHeader, hex.EncodeToString(claudeInjectionRelaySignature("relay-secret", "FULL", ts, "/v1/messages")))
	verified := WithVerifiedClaudeInjectionModeFromRelay(c.Request.Context(), headers, "/v1/messages")
	_, ok := TrustedClaudeInjectionModeFromContext(verified)
	require.True(t, ok)
	require.NoError(t, recordGatewayUsageForTrace(t, usageWorkerContext(c), streamResult("req_hmac"), customerKey, nil, nil))
	require.True(t, nextAnyTokenTrace(t, traces).RelayHop)
}

func TestAnyTokenRelaySourceForOpenAIRelayMergesOverflow(t *testing.T) {
	traces := installAnyTokenTraceCapture(t)
	gin.SetMode(gin.TestMode)

	// Regional hop: an OpenAI request authenticated with the relay key reports its account.
	regionRec := httptest.NewRecorder()
	region, _ := gin.CreateTestContext(regionRec)
	region.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	region.Set("api_key", &APIKey{ID: 81, Name: "relay-POOL-OAI", User: &User{ID: 1, Role: RoleAdmin}})
	regionAccount := &Account{ID: 5, Name: "oai-5", Platform: PlatformOpenAI, Type: AccountTypeOAuth,
		Extra: map[string]any{"anytoken_account_id": float64(305), "anytoken_account_code": "ACC-POOL-305"}}
	regionCtx := WithDualPoolTraceMeta(region.Request.Context(), DualPoolTraceMeta{IsOverflow: true, FailoverCount: 2})
	WriteAnyTokenRelaySourceHeaders(regionCtx, region, regionAccount)
	require.NotEmpty(t, regionRec.Header().Get(AnyTokenRelaySourceMetaHeader), "OpenAI relay hops must report the source account")

	// Primary gateway: the OpenAI usage path adopts the regional attribution.
	sgRelay := &Account{ID: 19, Name: "US-OAI", Platform: PlatformOpenAI, Type: AccountTypeAPIKey,
		Extra: map[string]any{"anytoken_relay_node_code": "us-worker-01"}}
	openAI := newOpenAIRecordUsageServiceWithBillingRepoForTest(&openAIRecordUsageLogRepoStub{},
		&openAIRecordUsageBillingRepoStub{}, &openAIRecordUsageUserRepoStub{}, &openAIRecordUsageSubRepoStub{}, nil)
	ctx := WithDualPoolTraceMeta(context.Background(), DualPoolTraceMeta{FailoverCount: 1})
	err := openAI.RecordUsage(ctx, &OpenAIRecordUsageInput{
		Result: &OpenAIForwardResult{RequestID: "resp_relay", UpstreamHeaders: regionRec.Header(),
			Usage: OpenAIUsage{InputTokens: 8, OutputTokens: 4}, Model: "gpt-5.1", Duration: time.Second},
		APIKey:  &APIKey{ID: 503},
		User:    &User{ID: 603},
		Account: sgRelay,
	})
	require.NoError(t, err)
	got := nextAnyTokenTrace(t, traces)
	require.NotNil(t, got.SourceAccountID)
	require.Equal(t, int64(305), *got.SourceAccountID)
	require.Equal(t, "ACC-POOL-305", got.SourceAccountCode)
	require.True(t, got.IsOverflow, "a regional overflow is an overflow of the request")
	require.Equal(t, 3, got.FailoverCount)

	// Public (non-relay) requests never receive the internal header.
	publicRec := httptest.NewRecorder()
	public, _ := gin.CreateTestContext(publicRec)
	public.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
	public.Set("api_key", &APIKey{ID: 82, Name: "relay-x", User: &User{ID: 9, Role: RoleUser}})
	WriteAnyTokenRelaySourceHeaders(context.Background(), public, regionAccount)
	require.Empty(t, publicRec.Header().Get(AnyTokenRelaySourceMetaHeader))
}

func TestAnyTokenUpstreamRateLimitTier(t *testing.T) {
	require.Equal(t, "pro", anyTokenUpstreamRateLimitTier(&Account{Platform: PlatformOpenAI, Type: AccountTypeOAuth,
		Credentials: map[string]any{"plan_type": "pro"}}))
	require.Equal(t, "default_claude_max_20x", anyTokenUpstreamRateLimitTier(&Account{Platform: PlatformAnthropic,
		Type: AccountTypeOAuth, Credentials: map[string]any{"rate_limit_tier": "default_claude_max_20x"}}))
	require.Empty(t, anyTokenUpstreamRateLimitTier(&Account{Platform: PlatformAnthropic, Type: AccountTypeOAuth}))

	traces := installAnyTokenTraceCapture(t)
	c, _, _ := newAnyTokenIngressContext(t)
	EmitAnyTokenRequestErrorTrace(c, AnyTokenErrorTrace{StatusCode: 429, Account: &Account{ID: 3,
		Platform: PlatformOpenAI, Type: AccountTypeOAuth, Credentials: map[string]any{"plan_type": "plus"}}})
	require.Equal(t, "plus", nextAnyTokenTrace(t, traces).UpstreamRateLimitTier)
}
