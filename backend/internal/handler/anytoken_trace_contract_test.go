//go:build unit

package handler

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/pkg/tlsfingerprint"
	middleware "github.com/Wei-Shaw/sub2api/internal/server/middleware"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

type traceContractUpstream struct {
	service.HTTPUpstream
	respond func() *http.Response
	calls   atomic.Int32
}

func (u *traceContractUpstream) DoWithTLS(*http.Request, string, int64, int, *tlsfingerprint.Profile) (*http.Response, error) {
	u.calls.Add(1)
	return u.respond(), nil
}

func (u *traceContractUpstream) Do(req *http.Request, proxy string, id int64, concurrency int) (*http.Response, error) {
	return u.DoWithTLS(req, proxy, id, concurrency, nil)
}

// newTraceContractRouter serves the compatibility endpoints behind the production trace
// middleware order: ClientRequestID, the trace guard, then authentication.
func newTraceContractRouter(t *testing.T, withAccount bool, upstream *traceContractUpstream) *gin.Engine {
	t.Helper()
	cfg := &config.Config{Gateway: config.GatewayConfig{StreamDataIntervalTimeout: 1}}
	groupID := int64(9400)
	group := &service.Group{ID: groupID, Name: "POOL-T", Hydrated: true, Platform: service.PlatformAnthropic, Status: service.StatusActive, RateMultiplier: 1}
	var accounts []*service.Account
	if withAccount {
		accounts = append(accounts, &service.Account{
			ID: 9401, Platform: service.PlatformAnthropic, Type: service.AccountTypeAPIKey,
			Status: service.StatusActive, Schedulable: true, Concurrency: 1,
			Credentials:   map[string]any{"api_key": "test-key"},
			AccountGroups: []service.AccountGroup{{AccountID: 9401, GroupID: groupID}},
		})
	}
	snapshot := service.NewSchedulerSnapshotService(&fakeSchedulerCache{accounts: accounts}, nil, nil, nil, nil)
	billingCache := service.NewBillingCacheService(newHandlerInflightCache(100), nil, nil, nil, nil, nil, cfg, nil)
	t.Cleanup(billingCache.Stop)
	usageRepo := &openAIWSUsageHandlerUsageLogRepoStub{created: make(chan *service.UsageLog, 4)}
	gw := service.NewGatewayService(
		nil, &fakeGroupRepo{group: group}, usageRepo, &compatStreamUsageBillingRepo{}, nil, nil, nil, nil, cfg,
		snapshot, nil, service.NewBillingService(cfg, nil), nil, nil, nil, upstream,
		&service.DeferredService{}, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil,
	)
	h := &GatewayHandler{
		gatewayService: gw, billingCacheService: billingCache, cfg: cfg, maxAccountSwitches: 1,
		concurrencyHelper: NewConcurrencyHelper(service.NewConcurrencyService(&fakeConcurrencyCache{}), SSEPingFormatClaude, 0),
	}
	apiKey := &service.APIKey{ID: 9402, UserID: 9403, Name: "dept (D1)", GroupID: &groupID, Group: group,
		User: &service.User{ID: 9403, Balance: 100}}

	router := gin.New()
	router.Use(middleware.ClientRequestID(), AnyTokenTraceGuardMiddleware())
	router.Use(func(c *gin.Context) {
		c.Set(string(middleware.ContextKeyAPIKey), apiKey)
		c.Set(string(middleware.ContextKeyUser), middleware.AuthSubject{UserID: apiKey.UserID})
	})
	router.POST("/v1/chat/completions", h.ChatCompletions)
	router.POST("/v1/responses", h.Responses)
	return router
}

func serveTraceContract(router *gin.Engine, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func awaitTrace(t *testing.T, traces chan service.AnyTokenTracePayload) service.AnyTokenTracePayload {
	t.Helper()
	select {
	case trace := <-traces:
		return trace
	case <-time.After(5 * time.Second):
		t.Fatal("missing AnyToken trace")
		return service.AnyTokenTracePayload{}
	}
}

func requireNoMoreTraces(t *testing.T, traces chan service.AnyTokenTracePayload) {
	t.Helper()
	select {
	case trace := <-traces:
		t.Fatalf("request reported a second trace: %+v", trace)
	case <-time.After(300 * time.Millisecond):
	}
}

func TestAnyTokenTraceHandlerContract(t *testing.T) {
	// The trace emitter is process-wide startup state; run in an isolated child process.
	const isolated = "SUB2API_TRACE_HANDLER_CONTRACT_TEST"
	if os.Getenv(isolated) != "1" {
		cmd := exec.Command(os.Args[0], "-test.run", "^"+t.Name()+"$", "-test.v")
		cmd.Env = append(os.Environ(), isolated+"=1")
		output, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", output)
		return
	}
	gin.SetMode(gin.TestMode)
	traces := make(chan service.AnyTokenTracePayload, 8)
	bridge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var trace service.AnyTokenTracePayload
		if err := json.NewDecoder(r.Body).Decode(&trace); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		traces <- trace
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(bridge.Close)
	t.Setenv("ANYTOKEN_BRIDGE_URL", bridge.URL)
	t.Setenv("ANYTOKEN_BRIDGE_TOKEN", "")
	t.Setenv("ANYTOKEN_ROCKETMQ_ENDPOINT", "")

	t.Run("exhausted upstream failover is reported once", func(t *testing.T) {
		for _, path := range []string{"/v1/chat/completions", "/v1/responses"} {
			upstream := &traceContractUpstream{respond: func() *http.Response {
				return &http.Response{StatusCode: 529, Header: http.Header{"Content-Type": {"application/json"}, "Request-Id": {"req_overloaded"}},
					Body: io.NopCloser(strings.NewReader(`{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`))}
			}}
			router := newTraceContractRouter(t, true, upstream)
			body := `{"model":"claude-sonnet-4.5","stream":true,"messages":[{"role":"user","content":"hi"}],"input":"hi"}`
			rec := serveTraceContract(router, path, body)
			require.GreaterOrEqual(t, rec.Code, http.StatusBadRequest, rec.Body.String())
			trace := awaitTrace(t, traces)
			require.Equal(t, rec.Header().Get(service.AnyTokenTraceIDHeader), trace.ClientTraceID, path)
			require.Equal(t, 529, trace.StatusCode, path)
			require.False(t, trace.RiskGateBlocked, path)
			require.True(t, strings.HasPrefix(trace.TraceID, "err-"), path)
			require.NotNil(t, trace.IsStream, path)
			require.True(t, *trace.IsStream, path)
			require.Equal(t, int64(9401), trace.Sub2ApiAccountID, path)
			require.Equal(t, "req_overloaded", trace.UpstreamRequestID, path, "the handler reports the upstream failure itself")
			require.Equal(t, 1, trace.FailoverCount, path)
			requireNoMoreTraces(t, traces)
		}
	})

	t.Run("no available account is reported for every protocol", func(t *testing.T) {
		upstream := &traceContractUpstream{respond: func() *http.Response { panic("no upstream call expected") }}
		router := newTraceContractRouter(t, false, upstream)
		rec := serveTraceContract(router, "/v1/chat/completions", `{"model":"claude-sonnet-4.5","messages":[{"role":"user","content":"hi"}]}`)
		require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
		trace := awaitTrace(t, traces)
		require.Equal(t, http.StatusServiceUnavailable, trace.StatusCode)
		require.Equal(t, rec.Header().Get(service.AnyTokenTraceIDHeader), trace.ClientTraceID)
		require.Equal(t, int64(9402), trace.Sub2ApiAPIKeyID)
		require.Zero(t, trace.Sub2ApiAccountID)
		require.NotNil(t, trace.IsStream)
		require.False(t, *trace.IsStream)
		requireNoMoreTraces(t, traces)
	})

	t.Run("stream cut upstream bills partial usage as 502", func(t *testing.T) {
		pr, pw := io.Pipe()
		t.Cleanup(func() { _ = pr.Close(); _ = pw.Close() })
		go func() { _, _ = io.WriteString(pw, compatStreamUsagePartialStream) }()
		upstream := &traceContractUpstream{respond: func() *http.Response {
			return &http.Response{StatusCode: http.StatusOK, Body: pr, Header: http.Header{"X-Request-Id": {"partial-stream"}}}
		}}
		router := newTraceContractRouter(t, true, upstream)
		rec := serveTraceContract(router, "/v1/responses", `{"model":"claude-sonnet-4.5","stream":true,"input":"hello"}`)
		require.Contains(t, rec.Body.String(), "partial")
		trace := awaitTrace(t, traces)
		require.Equal(t, rec.Header().Get(service.AnyTokenTraceIDHeader), trace.ClientTraceID)
		require.Equal(t, 502, trace.StatusCode)
		require.Equal(t, "502 Bad Gateway", trace.StatusText)
		require.True(t, trace.StreamInterrupted)
		require.False(t, trace.ClientDisconnected)
		require.Positive(t, trace.InputTokens)
		requireNoMoreTraces(t, traces)
	})
}
