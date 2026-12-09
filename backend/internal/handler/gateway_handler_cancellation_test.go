//go:build unit

package handler

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	middleware "github.com/Wei-Shaw/sub2api/internal/server/middleware"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/Wei-Shaw/sub2api/internal/testutil"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

type countingGatewaySchedulerCache struct {
	*fakeSchedulerCache
	snapshotCalls atomic.Int64
}

func (c *countingGatewaySchedulerCache) GetSnapshot(ctx context.Context, bucket service.SchedulerBucket) ([]*service.Account, bool, error) {
	c.snapshotCalls.Add(1)
	return c.fakeSchedulerCache.GetSnapshot(ctx, bucket)
}

func TestGatewayHandlerPreCancelledCompatibleRequestsDoNotSelectAccount(t *testing.T) {
	gin.SetMode(gin.TestMode)
	groupID := int64(9100)
	group := &service.Group{ID: groupID, Hydrated: true, Platform: service.PlatformAnthropic, Status: service.StatusActive}
	account := &service.Account{
		ID: 9101, Platform: service.PlatformAnthropic, Type: service.AccountTypeAPIKey,
		Status: service.StatusActive, Schedulable: true, Concurrency: 1,
		AccountGroups: []service.AccountGroup{{AccountID: 9101, GroupID: groupID}},
	}
	schedulerCache := &countingGatewaySchedulerCache{fakeSchedulerCache: &fakeSchedulerCache{accounts: []*service.Account{account}}}
	schedulerSnapshot := service.NewSchedulerSnapshotService(schedulerCache, nil, nil, nil, nil)
	gatewayService := service.NewGatewayService(
		nil, &fakeGroupRepo{group: group}, nil, nil, nil, nil, nil, nil, nil,
		schedulerSnapshot, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil,
	)
	cfg := &config.Config{RunMode: config.RunModeSimple}
	billingCacheService := service.NewBillingCacheService(nil, nil, nil, nil, nil, nil, cfg, nil)
	t.Cleanup(billingCacheService.Stop)
	h := &GatewayHandler{
		gatewayService:      gatewayService,
		billingCacheService: billingCacheService,
		concurrencyHelper:   NewConcurrencyHelper(service.NewConcurrencyService(&fakeConcurrencyCache{}), SSEPingFormatClaude, 0),
		maxAccountSwitches:  1,
		cfg:                 cfg,
	}
	apiKey := &service.APIKey{
		ID: 9102, UserID: 9103, GroupID: &groupID, Group: group, Status: service.StatusActive,
		User: &service.User{ID: 9103, Concurrency: 10, Balance: 100},
	}

	tests := []struct {
		name string
		path string
		body string
		call func(*gin.Context)
	}{
		{
			name: "responses", path: "/v1/responses", body: `{"model":"claude-test","input":"hello","stream":false}`,
			call: h.Responses,
		},
		{
			name: "chat completions", path: "/v1/chat/completions", body: `{"model":"claude-test","messages":[{"role":"user","content":"hello"}],"stream":false}`,
			call: h.ChatCompletions,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			schedulerCache.snapshotCalls.Store(0)
			recorder := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(recorder)
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			ctx = context.WithValue(ctx, ctxkey.Group, group)
			req := httptest.NewRequest(http.MethodPost, tt.path, bytes.NewBufferString(tt.body)).WithContext(ctx)
			req.Header.Set("Content-Type", "application/json")
			c.Request = req
			c.Set(string(middleware.ContextKeyAPIKey), apiKey)
			c.Set(string(middleware.ContextKeyUser), middleware.AuthSubject{UserID: apiKey.UserID, Concurrency: 10})

			tt.call(c)

			require.Zero(t, schedulerCache.snapshotCalls.Load(), "a cancelled request must stop before the account selector")
			_, selected := c.Get(opsAccountIDKey)
			require.False(t, selected)
			require.Equal(t, statusClientClosedRequest, c.Writer.Status(), "an uncommitted cancelled request is marked 499")
			require.Zero(t, recorder.Body.Len())
		})
	}
}

type busySessionAccount struct{ fakeConcurrencyCache }

func (*busySessionAccount) AcquireAccountSlot(context.Context, int64, int, string) (bool, error) {
	return false, nil
}

type waitSessionRecorder struct {
	testutil.StubSessionLimitCache
	t                      *testing.T
	cancelAfterReservation context.CancelFunc
	owner                  string
	finished               int
}

func (r *waitSessionRecorder) ReserveSession(_ context.Context, _ int64, session string, _ int, _ time.Duration, owner string) (bool, bool, error) {
	require.NotEmpty(r.t, session)
	require.NotEmpty(r.t, owner)
	r.owner = owner
	if r.cancelAfterReservation != nil {
		r.cancelAfterReservation()
	}
	return true, true, nil
}

func (r *waitSessionRecorder) FinishSession(ctx context.Context, _ int64, _, owner string, served bool) error {
	require.NoError(r.t, ctx.Err())
	require.Equal(r.t, r.owner, owner)
	require.False(r.t, served)
	r.finished++
	return nil
}

func TestGatewayWaitFailureReturnsProvisionalSession(t *testing.T) {
	gin.SetMode(gin.TestMode)
	groupID := int64(91)
	group := &service.Group{ID: groupID, Hydrated: true, Platform: service.PlatformAnthropic, Status: service.StatusActive}
	account := &service.Account{
		ID: 92, Platform: service.PlatformAnthropic, Type: service.AccountTypeOAuth,
		Status: service.StatusActive, Schedulable: true, Concurrency: 1,
		Extra:         map[string]any{"max_sessions": 1},
		AccountGroups: []service.AccountGroup{{AccountID: 92, GroupID: groupID}},
	}
	apiKey := &service.APIKey{ID: 93, UserID: 94, GroupID: &groupID, Group: group, Status: service.StatusActive, User: &service.User{ID: 94, Concurrency: 10, Balance: 100}}
	for _, endpoint := range []struct {
		path, body string
		call       func(*GatewayHandler, *gin.Context)
	}{
		{"/v1/messages", `{"model":"claude-test","messages":[{"role":"user","content":"hello"}],"max_tokens":8}`, (*GatewayHandler).Messages},
		{"/v1/responses", `{"model":"claude-test","input":"hello"}`, (*GatewayHandler).Responses},
		{"/v1/chat/completions", `{"model":"claude-test","messages":[{"role":"user","content":"hello"}]}`, (*GatewayHandler).ChatCompletions},
	} {
		for _, reason := range []string{"cancel", "timeout"} {
			t.Run(endpoint.path+"/"+reason, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.WithValue(context.Background(), ctxkey.Group, group))
				defer cancel()
				sessions := &waitSessionRecorder{t: t}
				if reason == "cancel" {
					sessions.cancelAfterReservation = cancel
				}
				cfg := &config.Config{RunMode: config.RunModeSimple}
				cfg.Gateway.Scheduling.LoadBatchEnabled = true
				cfg.Gateway.Scheduling.FallbackMaxWaiting = 1
				cfg.Gateway.Scheduling.FallbackWaitTimeout = time.Millisecond
				concurrency := service.NewConcurrencyService(&busySessionAccount{})
				snapshot := service.NewSchedulerSnapshotService(&fakeSchedulerCache{accounts: []*service.Account{account}}, nil, nil, nil, nil)
				gateway := service.NewGatewayService(nil, &fakeGroupRepo{group: group}, nil, nil, nil, nil, nil, nil, cfg,
					snapshot, concurrency, nil, nil, nil, nil, nil, nil, nil, sessions, nil, nil, nil, nil, nil, nil, nil, nil, nil)
				billing := service.NewBillingCacheService(nil, nil, nil, nil, nil, nil, cfg, nil)
				t.Cleanup(billing.Stop)
				h := &GatewayHandler{gatewayService: gateway, billingCacheService: billing, concurrencyHelper: NewConcurrencyHelper(concurrency, SSEPingFormatClaude, 0), cfg: cfg}
				rec := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(rec)
				c.Request = httptest.NewRequest(http.MethodPost, endpoint.path, bytes.NewBufferString(endpoint.body)).WithContext(ctx)
				c.Request.Header.Set("Content-Type", "application/json")
				c.Request.Header.Set("X-Claude-Code-Session-Id", "abcdef01-2345-4678-9abc-def012345678")
				c.Set(string(middleware.ContextKeyAPIKey), apiKey)
				c.Set(string(middleware.ContextKeyUser), middleware.AuthSubject{UserID: apiKey.UserID, Concurrency: 10})
				endpoint.call(h, c)
				require.NotEmpty(t, sessions.owner)
				require.Equal(t, 1, sessions.finished, "HTTP status %d: %s", rec.Code, rec.Body.String())
			})
		}
	}
}
