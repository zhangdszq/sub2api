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
	for _, tc := range []struct{ path, kind, field string }{
		{"/v1/messages", "messages", "unsupported_field"},
		{"/v1/messages/count_tokens", "count_tokens", "unsupported_field"},
		{"/v1/messages", "messages", "safeguards_typo"},
	} {
		start := time.Now()
		req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(
			`{"model":"claude-opus-5-5","messages":[{"role":"user","content":"test"}],"max_tokens":8,"`+tc.field+`":true}`))
		req.Header.Set(service.AnyTokenTraceIDHeader, clientChosenID)
		req.Header.Set("X-Client-Request-ID", clientChosenID)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		require.Equal(t, http.StatusBadRequest, rec.Code)
		require.Contains(t, rec.Body.String(), tc.field+": Extra inputs are not permitted")
		require.Equal(t, "false", rec.Result().Header.Get("X-Should-Retry"))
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
	for _, state := range []string{"unwritten", "passthrough", "heartbeat"} {
		t.Run(state, func(t *testing.T) {
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
			id, _ := service.BeginAnyTokenRequestTrace(c)
			service.RecordAnyTokenRequestStream(c, true)
			switch state {
			case "passthrough":
				service.MarkResponseCommitted(c)
				c.JSON(400, gin.H{"type": "error", "error": gin.H{"message": "original"}})
			case "heartbeat":
				c.Header("Content-Type", "text/event-stream")
				c.Writer.WriteString(": ping\n\n")
				c.Writer.Flush()
			}
			h.handleBetaPolicyError(c, key, "claude-opus-5-5", 2, &service.BetaBlockedError{Message: "beta rejected"}, state == "heartbeat")
			switch state {
			case "passthrough":
				require.JSONEq(t, `{"type":"error","error":{"message":"original"}}`, rec.Body.String())
			case "heartbeat":
				require.Equal(t, 200, rec.Code)
				require.Equal(t, 1, strings.Count(rec.Body.String(), `data: {"type":"error"`))
				require.Empty(t, rec.Header().Get("X-Should-Retry"))
			default:
				require.Equal(t, 400, rec.Code)
				require.Equal(t, "false", rec.Result().Header.Get("X-Should-Retry"))
			}
			// A generic terminal fallback must not produce a second report.
			service.EmitAnyTokenRequestErrorTrace(c, service.AnyTokenErrorTrace{APIKey: key, StatusCode: 502})
			select {
			case tr := <-traces:
				require.Equal(t, id, tr.TraceID)
				require.Equal(t, id, tr.ClientTraceID)
				require.Equal(t, 400, tr.StatusCode)
				require.True(t, tr.GatewayValidationRejected)
				require.Equal(t, "messages", tr.RequestKind)
				require.Equal(t, "claude-opus-5-5", tr.Model)
				require.Equal(t, key.ID, tr.Sub2ApiAPIKeyID)
				require.NotNil(t, tr.IsStream)
				require.True(t, *tr.IsStream)
				require.Equal(t, 2, tr.FailoverCount)
				require.Empty(t, tr.UpstreamRequestID)
				require.Nil(t, tr.SourceAccountID)
				require.Zero(t, tr.Sub2ApiAccountID)
				require.Zero(t, tr.Sub2ApiUsageID)
				require.Zero(t, tr.TotalTokens)
				require.Zero(t, tr.CostUSD)
			case <-time.After(3 * time.Second):
				t.Fatal("missing local beta rejection trace")
			}
		})
	}
}
