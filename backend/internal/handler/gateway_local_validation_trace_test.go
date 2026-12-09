package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/domain"
	"github.com/Wei-Shaw/sub2api/internal/server/middleware"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestGatewayLocalValidationTrace(t *testing.T) {
	// The bridge uses process-wide startup configuration. Isolate it from other
	// tests so even a test that already disabled the emitter cannot change this case.
	const isolated = "SUB2API_LOCAL_VALIDATION_TRACE_TEST"
	if os.Getenv(isolated) != "1" {
		cmd := exec.Command(os.Args[0], "-test.run", "^"+t.Name()+"$")
		cmd.Env = append(os.Environ(), isolated+"=1")
		output, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", output)
		return
	}
	traces := make(chan service.AnyTokenTracePayload, 4)
	bridge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var trace service.AnyTokenTracePayload
		if err := json.NewDecoder(r.Body).Decode(&trace); err != nil {
			t.Error(err)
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

	h := &GatewayHandler{cfg: &config.Config{}, gatewayService: &service.GatewayService{}}
	router := gin.New()
	router.Use(middleware.ClientRequestID())
	const authDelay = 10 * time.Millisecond
	groupID := int64(15)
	key := &service.APIKey{ID: 11, UserID: 4, GroupID: &groupID, Group: &service.Group{ID: groupID, Platform: domain.PlatformAnthropic}}
	router.Use(func(c *gin.Context) {
		time.Sleep(authDelay)
		c.Set(string(middleware.ContextKeyAPIKey), key)
		c.Set(string(middleware.ContextKeyUser), middleware.AuthSubject{UserID: key.UserID, Concurrency: 1})
	})
	router.POST("/v1/messages", h.Messages)
	router.POST("/v1/messages/count_tokens", h.CountTokens)

	clientChosenID := uuid.NewString()
	var previousID string
	for _, tc := range []struct{ path, kind string }{
		{"/v1/messages", "messages"},
		{"/v1/messages/count_tokens", "count_tokens"},
	} {
		start := time.Now()
		req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(
			`{"model":"claude-opus-5-5","messages":[{"role":"user","content":"test"}],"max_tokens":8,"unsupported_field":true}`))
		req.Header.Set(service.AnyTokenTraceIDHeader, clientChosenID)
		req.Header.Set("X-Client-Request-ID", clientChosenID)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		require.Equal(t, http.StatusBadRequest, rec.Code)
		publicID := rec.Result().Header.Get(service.AnyTokenTraceIDHeader)
		require.NoError(t, uuid.Validate(publicID))
		require.NotEqual(t, clientChosenID, publicID)
		require.NotEqual(t, previousID, publicID)
		previousID = publicID
		select {
		case trace := <-traces:
			require.Equal(t, publicID, trace.TraceID)
			require.Equal(t, tc.kind, trace.RequestKind)
			require.Equal(t, key.ID, trace.Sub2ApiAPIKeyID)
			require.Equal(t, key.UserID, trace.Sub2ApiUserID)
			require.True(t, trace.GatewayValidationRejected)
			require.Equal(t, http.StatusBadRequest, trace.StatusCode)
			calledAt, err := time.Parse(time.RFC3339Nano, trace.CalledAt)
			require.NoError(t, err)
			require.False(t, calledAt.Before(start))
			require.GreaterOrEqual(t, trace.TotalLatencyMs, int(authDelay.Milliseconds()))
			require.LessOrEqual(t, trace.TotalLatencyMs, int(time.Since(start).Milliseconds()))
			require.Empty(t, trace.UpstreamRequestID)
			require.Nil(t, trace.SourceAccountID)
			require.Zero(t, trace.Sub2ApiAccountID)
			require.Zero(t, trace.Sub2ApiUsageID)
			require.Zero(t, trace.TotalTokens)
			require.Zero(t, trace.CostUSD)
			require.Zero(t, trace.OriginalCostUSD)
			require.Zero(t, trace.TtftMs)
		case <-time.After(3 * time.Second):
			t.Fatalf("missing validation trace for %s", tc.path)
		}
	}
}
