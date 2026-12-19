package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

type stubPoison403Recoverer struct {
	recovered []int64
}

func (r *stubPoison403Recoverer) RecoverPoison403Accounts(_ context.Context, accountIDs ...int64) {
	r.recovered = append(r.recovered, accountIDs...)
}

func TestFailoverState_RecordForbiddenAttempt_PoisonRequestStopsAndRecoversBothAccounts(t *testing.T) {
	fs := NewFailoverState(10, false)
	recoverer := &stubPoison403Recoverer{}

	acc1 := &service.Account{ID: 101, Platform: service.PlatformAnthropic, Type: service.AccountTypeOAuth}
	acc2 := &service.Account{ID: 102, Platform: service.PlatformAnthropic, Type: service.AccountTypeOAuth}

	err1 := &service.UpstreamFailoverError{
		StatusCode:   http.StatusForbidden,
		ResponseBody: []byte(`{"type":"error","error":{"type":"permission_error","message":"Request not allowed (req_011AAA)"}}`),
	}
	err2 := &service.UpstreamFailoverError{
		StatusCode:   http.StatusForbidden,
		ResponseBody: []byte(`{"type":"error","error":{"type":"permission_error","message":"Request not allowed (req_011BBB)"}}`),
	}

	// 1st Pro account 403 -> allow trying 2nd Pro account (no recovery yet)
	require.False(t, fs.RecordForbiddenAttempt(context.Background(), recoverer, acc1, err1))
	require.Empty(t, recoverer.recovered)
	require.False(t, fs.Poison403Detected)

	// Same account retry does not falsely trigger poison detection
	require.False(t, fs.RecordForbiddenAttempt(context.Background(), recoverer, acc1, err2))
	require.Empty(t, recoverer.recovered)

	// 2nd distinct Pro account returns identical normalized 403 -> STOP failover & unforbid BOTH accounts!
	require.True(t, fs.RecordForbiddenAttempt(context.Background(), recoverer, acc2, err2))
	require.True(t, fs.Poison403Detected)
	require.True(t, fs.RiskGateTriggered)
	require.Equal(t, "poison_request_403", fs.BlockReason)
	require.Equal(t, []int64{101, 102}, recoverer.recovered)
}

func TestFailoverState_RecordForbiddenAttempt_DistinctGeneric403CapsAtTwoWithoutUnforbid(t *testing.T) {
	fs := NewFailoverState(10, false)
	recoverer := &stubPoison403Recoverer{}

	acc1 := &service.Account{ID: 201, Platform: service.PlatformAnthropic}
	acc2 := &service.Account{ID: 202, Platform: service.PlatformAnthropic}
	err1 := &service.UpstreamFailoverError{StatusCode: http.StatusForbidden, ResponseBody: []byte(`{"error":{"message":"forbidden alpha"}}`)}
	err2 := &service.UpstreamFailoverError{StatusCode: http.StatusForbidden, ResponseBody: []byte(`{"error":{"message":"forbidden beta"}}`)}

	require.False(t, fs.RecordForbiddenAttempt(context.Background(), recoverer, acc1, err1))
	require.True(t, fs.RecordForbiddenAttempt(context.Background(), recoverer, acc2, err2), "must cap generic 403 switches at 2 to prevent Pro pool wipeout")
	require.False(t, fs.Poison403Detected)
	require.Empty(t, recoverer.recovered, "mismatched 403 messages must not unforbid accounts")
}

func TestFailoverState_RecordForbiddenAttempt_AccountBanNotTreatedAsPoison(t *testing.T) {
	fs := NewFailoverState(10, false)
	recoverer := &stubPoison403Recoverer{}

	acc1 := &service.Account{ID: 301, Platform: service.PlatformAnthropic}
	acc2 := &service.Account{ID: 302, Platform: service.PlatformAnthropic}
	banErr := &service.UpstreamFailoverError{
		StatusCode:   http.StatusForbidden,
		ResponseBody: []byte(`{"type":"error","error":{"type":"permission_error","message":"Your organization has been disabled."}}`),
	}

	require.False(t, fs.RecordForbiddenAttempt(context.Background(), recoverer, acc1, banErr))
	require.False(t, fs.RecordForbiddenAttempt(context.Background(), recoverer, acc2, banErr))
	require.False(t, fs.Poison403Detected)
	require.Empty(t, recoverer.recovered, "explicitly banned accounts must NEVER be unforbidden")
}

func TestHandleFailoverExhausted_SetsNoRetryHeaderOn529AndMicroPreserved(t *testing.T) {
	gin.SetMode(gin.TestMode)

	t.Run("MICRO preserved 529 overrides upstream x-should-retry true with false", func(t *testing.T) {
		svc := gatewayWithVerifiedMicroForTest()
		setup, _ := nativeProtocolHandlerContext(t, true)
		parsed, err := service.ParseGatewayRequest(service.NewRequestBodyRef([]byte(`{"model":"claude-sonnet-4-6","messages":[{"role":"user","content":"hello"}]}`)), service.PlatformAnthropic)
		require.NoError(t, err)
		_, err = svc.Forward(setup.Request.Context(), setup, &service.Account{Platform: service.PlatformAnthropic, Type: service.AccountTypeOAuth}, parsed)
		require.Error(t, err)
		require.True(t, service.IsAnthropicProtocolPreserved(setup.Request.Context()))

		c, rec := nativeProtocolHandlerContext(t, true)
		c.Request = c.Request.WithContext(setup.Request.Context())

		h := &GatewayHandler{gatewayService: svc}
		origHeaders := http.Header{
			"Content-Type":   {"application/json"},
			"X-Should-Retry": {"true"},
		}
		h.handleFailoverExhausted(c, &service.UpstreamFailoverError{
			StatusCode:      529,
			ResponseBody:    []byte(`{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`),
			ResponseHeaders: origHeaders,
		}, service.PlatformAnthropic, false)

		require.Equal(t, 529, rec.Code)
		require.Equal(t, "false", rec.Header().Get("X-Should-Retry"))
		require.Equal(t, "true", origHeaders.Get("X-Should-Retry"), "must not mutate original failover headers")
	})

	t.Run("non-MICRO exhausted 529 returns 503 with X-Should-Retry false", func(t *testing.T) {
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)

		h := &GatewayHandler{gatewayService: &service.GatewayService{}}
		h.handleFailoverExhausted(c, &service.UpstreamFailoverError{
			StatusCode:   529,
			ResponseBody: []byte(`{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`),
		}, service.PlatformAnthropic, false)

		require.Equal(t, http.StatusServiceUnavailable, rec.Code)
		require.Equal(t, "false", rec.Header().Get("X-Should-Retry"))
	})
}
