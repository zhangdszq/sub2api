//go:build unit

package handler

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	middleware "github.com/Wei-Shaw/sub2api/internal/server/middleware"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

type waitAdmissionSnapshot struct {
	fakeSchedulerCache
	reads int
}

func (s *waitAdmissionSnapshot) GetSnapshot(ctx context.Context, bucket service.SchedulerBucket) ([]*service.Account, bool, error) {
	s.reads++
	return s.fakeSchedulerCache.GetSnapshot(ctx, bucket)
}

type waitAdmissionCache struct {
	fakeConcurrencyCache
	waiting    map[int64]int
	attempts   []int64
	reservedID int64
	acquiredID int64
	released   []int64
}

func (s *waitAdmissionCache) GetAccountsLoadBatch(_ context.Context, accounts []service.AccountWithConcurrency) (map[int64]*service.AccountLoadInfo, error) {
	load := make(map[int64]*service.AccountLoadInfo, len(accounts))
	for _, a := range accounts {
		// Every slot is busy. The cached queue depths are stale for the full queues.
		load[a.ID] = &service.AccountLoadInfo{AccountID: a.ID, CurrentConcurrency: 1, LoadRate: 100}
	}
	return load, nil
}

func (s *waitAdmissionCache) IncrementAccountWaitCount(_ context.Context, id int64, limit int) (bool, error) {
	s.attempts = append(s.attempts, id)
	if s.waiting[id] >= limit {
		return false, nil
	}
	s.waiting[id]++
	s.reservedID = id
	return true, nil
}

func (s *waitAdmissionCache) DecrementAccountWaitCount(_ context.Context, id int64) error {
	s.waiting[id]--
	s.released = append(s.released, id)
	return nil
}

func (s *waitAdmissionCache) AcquireAccountSlot(_ context.Context, id int64, _ int, _ string) (bool, error) {
	if id != s.reservedID {
		return false, nil
	}
	s.acquiredID = id
	return true, nil
}

func TestMessagesWaitAdmissionTriesRemainingQueues(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, loadBatch := range []bool{true, false} {
		for _, allFull := range []bool{true, false} {
			t.Run(fmt.Sprintf("loadBatch=%v/allFull=%v", loadBatch, allFull), func(t *testing.T) {
				const n = 12
				group := &service.Group{ID: 100, Platform: service.PlatformAnthropic, Hydrated: true, Status: service.StatusActive}
				cache := &waitAdmissionCache{waiting: map[int64]int{}}
				snapshot := &waitAdmissionSnapshot{}
				var wantAttempts []int64
				for id := int64(1); id <= n; id++ {
					snapshot.accounts = append(snapshot.accounts, &service.Account{
						ID: id, Platform: service.PlatformAnthropic, Type: service.AccountTypeAPIKey,
						Status: service.StatusActive, Schedulable: true, Concurrency: 1, Priority: int(id),
						Credentials: map[string]any{"api_key": "test-key"}, Extra: map[string]any{"anthropic_passthrough": true},
						AccountGroups: []service.AccountGroup{{AccountID: id, GroupID: group.ID}},
					})
					wantAttempts = append(wantAttempts, id)
					cache.waiting[id] = 1
				}
				if !allFull {
					cache.waiting[n] = 0
				}
				upstream := &stickyWritebackUpstream{responses: map[int64]func() *http.Response{
					n: func() *http.Response {
						return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
							Body: io.NopCloser(strings.NewReader(`{"id":"msg_1","type":"message","role":"assistant","model":"claude-sonnet-4.5","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}`))}
					},
				}}
				cfg := &config.Config{RunMode: config.RunModeSimple}
				cfg.Gateway.Scheduling = config.GatewaySchedulingConfig{LoadBatchEnabled: loadBatch, FallbackWaitTimeout: time.Second, FallbackMaxWaiting: 1}
				concurrency := service.NewConcurrencyService(cache)
				gw := service.NewGatewayService(nil, &fakeGroupRepo{group: group}, nil, nil, nil, nil, nil, nil, cfg,
					service.NewSchedulerSnapshotService(snapshot, nil, nil, nil, nil), concurrency, service.NewBillingService(cfg, nil),
					nil, nil, nil, upstream, &service.DeferredService{}, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil)
				billing := service.NewBillingCacheService(nil, nil, nil, nil, nil, nil, cfg, nil)
				t.Cleanup(billing.Stop)
				h := &GatewayHandler{gatewayService: gw, billingCacheService: billing, cfg: cfg,
					concurrencyHelper: NewConcurrencyHelper(concurrency, SSEPingFormatClaude, 0)}
				rec := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(rec)
				c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(`{"model":"claude-sonnet-4.5","max_tokens":10,"messages":[{"role":"user","content":"hello"}]}`))
				c.Request.Header.Set("Content-Type", "application/json")
				c.Set(string(middleware.ContextKeyAPIKey), &service.APIKey{ID: 42, UserID: 9, GroupID: &group.ID, Group: group, User: &service.User{ID: 9, Balance: 100}})
				c.Set(string(middleware.ContextKeyUser), middleware.AuthSubject{UserID: 9})

				h.Messages(c)

				require.Equal(t, wantAttempts, cache.attempts)
				require.Equal(t, 1, snapshot.reads, "a rejection must not refetch the pool")
				if allFull {
					require.Equal(t, http.StatusTooManyRequests, rec.Code, rec.Body.String())
					require.Contains(t, rec.Body.String(), gatewayQueueFullCode)
					require.Empty(t, upstream.seen)
					require.Empty(t, cache.released)
				} else {
					require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
					require.Equal(t, []int64{n}, upstream.seen)
					require.Equal(t, int64(n), cache.acquiredID)
					require.Equal(t, []int64{n}, cache.released)
				}
				for _, id := range wantAttempts {
					want := 1
					if id == n && !allFull {
						want = 0
					}
					require.Equal(t, want, cache.waiting[id], "queue %d", id)
				}
			})
		}
	}
}
