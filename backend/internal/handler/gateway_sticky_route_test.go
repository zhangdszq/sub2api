//go:build unit

package handler

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/repository"
	middleware "github.com/Wei-Shaw/sub2api/internal/server/middleware"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

type stickyRouteCache struct {
	service.GatewayCache
	service.GatewayStickySessionAtomicCache
	service.GatewayStickySessionMetaCache
	key             string
	seed, failFirst bool
}

func (c *stickyRouteCache) GetSessionAccountID(ctx context.Context, g int64, k string) (int64, error) {
	c.key = k
	if c.seed {
		c.seed = false
		_, err := c.UpdateStickySession(ctx, g, k, func(int64, *service.StickySessionMeta) (*service.StickySessionMeta, time.Duration) {
			return &service.StickySessionMeta{AccountID: 2, StandIn: true, LastActiveUnix: time.Now().Add(-6 * time.Minute).Unix(), LastCacheTokens: 4096, CacheTTLSeconds: 300}, 12 * time.Minute
		})
		if err != nil {
			return 0, err
		}
		if c.failFirst {
			return 0, errors.New("temporary lookup error")
		}
	}
	return c.GatewayCache.GetSessionAccountID(ctx, g, k)
}

type stickyHealthyLoad struct{ fakeConcurrencyCache }

func (*stickyHealthyLoad) GetAccountsLoadBatch(_ context.Context, accounts []service.AccountWithConcurrency) (map[int64]*service.AccountLoadInfo, error) {
	loads := make(map[int64]*service.AccountLoadInfo)
	for _, a := range accounts {
		loads[a.ID] = &service.AccountLoadInfo{AccountID: a.ID}
	}
	return loads, nil
}

func TestGatewayStickyWritebackRoute(t *testing.T) {
	for _, name := range []string{"fallback group", "ingress miss", "responses", "chat/completions"} {
		t.Run(name, func(t *testing.T) {
			entry := &service.Group{ID: 10, Hydrated: true, Platform: service.PlatformAnthropic, Status: service.StatusActive, SubscriptionType: service.SubscriptionTypeStandard, RateMultiplier: 1}
			route := entry
			if name == "fallback group" {
				cp := *entry
				cp.ID = 20
				route = &cp
				entry.ClaudeCodeOnly = true
				entry.FallbackGroupID = &route.ID
			}
			newAccount := func(id int64, p int, tier string) *service.Account {
				return &service.Account{ID: id, Priority: p, Concurrency: 5, Status: service.StatusActive, Schedulable: true, Platform: service.PlatformAnthropic, Type: service.AccountTypeAPIKey,
					Credentials: map[string]any{"api_key": "unit-test-only"}, Extra: map[string]any{"anthropic_passthrough": true, "anytoken_dual_pool_enabled": true, "anytoken_pool_tier": tier},
					AccountGroups: []service.AccountGroup{{AccountID: id, GroupID: route.ID}}}
			}
			pro, maxAccount := newAccount(1, 5, "PRO"), newAccount(2, 60, "MAX")
			server := miniredis.RunT(t)
			client := redis.NewClient(&redis.Options{Addr: server.Addr()})
			t.Cleanup(func() { _ = client.Close() })
			base := repository.NewGatewayCache(client)
			cache := &stickyRouteCache{GatewayCache: base, GatewayStickySessionAtomicCache: base.(service.GatewayStickySessionAtomicCache), GatewayStickySessionMetaCache: base.(service.GatewayStickySessionMetaCache), seed: name != "fallback group", failFirst: name == "ingress miss"}
			groups := &groupMapRepo{groups: map[int64]*service.Group{entry.ID: entry, route.ID: route}}
			snapshot := service.NewSchedulerSnapshotService(&groupScopedSchedulerCache{fakeSchedulerCache: &fakeSchedulerCache{accounts: []*service.Account{pro, maxAccount}}}, nil, nil, nil, nil)
			upstream := &stickyWritebackUpstream{responses: map[int64]func() *http.Response{1: func() *http.Response {
				if name == "responses" || name == "chat/completions" {
					stream := strings.Replace(compatStreamUsagePartialStream+compatStreamUsageCompletion, `"input_tokens":12`, `"input_tokens":12,"cache_creation_input_tokens":4096,"cache_creation":{"ephemeral_1h_input_tokens":4096}`, 1)
					return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(stream))}
				}
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"id":"msg_1","type":"message","role":"assistant","model":"claude-sonnet-4.5","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1,"cache_creation_input_tokens":4096,"cache_creation":{"ephemeral_1h_input_tokens":4096}}}`))}
			}}}
			cfg := &config.Config{RunMode: config.RunModeSimple}
			cfg.Gateway.Scheduling.LoadBatchEnabled = true
			conc := service.NewConcurrencyService(&stickyHealthyLoad{})
			gw := service.NewGatewayService(nil, groups, nil, nil, nil, nil, nil, cache, cfg, snapshot, conc, service.NewBillingService(cfg, nil), nil, nil, nil, upstream, &service.DeferredService{}, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil)
			billing := service.NewBillingCacheService(nil, nil, nil, nil, nil, nil, cfg, nil)
			t.Cleanup(billing.Stop)
			h := &GatewayHandler{gatewayService: gw, billingCacheService: billing, cfg: cfg, concurrencyHelper: NewConcurrencyHelper(conc, SSEPingFormatClaude, 0)}
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			body := `{"model":"claude-sonnet-4.5","max_tokens":16,"messages":[{"role":"user","content":"hello"}]}`
			handle, endpoint := h.Messages, "messages"
			if name == "responses" {
				body = `{"model":"claude-sonnet-4.5","input":"hello"}`
				handle, endpoint = h.Responses, name
			} else if name == "chat/completions" {
				handle, endpoint = h.ChatCompletions, name
			}
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/"+endpoint, strings.NewReader(body))
			c.Request.Header.Set("Content-Type", "application/json")
			c.Request.Header.Set("X-Session-Id", "unit-review-session")
			key := &service.APIKey{ID: 5, UserID: 7, GroupID: &entry.ID, Group: entry, User: &service.User{ID: 7, Balance: 100}}
			c.Set(string(middleware.ContextKeyAPIKey), key)
			c.Set(string(middleware.ContextKeyUser), middleware.AuthSubject{UserID: 7})
			handle(c)
			require.Equal(t, 200, rec.Code, rec.Body.String())
			require.Equal(t, []int64{1}, upstream.seen)
			ctx := context.Background()
			require.NotEmpty(t, cache.key)
			id, err := base.GetSessionAccountID(ctx, route.ID, cache.key)
			require.NoError(t, err)
			require.Equal(t, pro.ID, id)
			meta, err := cache.GetStickySessionMeta(ctx, route.ID, cache.key)
			require.NoError(t, err)
			require.NotNil(t, meta)
			require.Equal(t, pro.ID, meta.AccountID)
			require.Equal(t, 3600, meta.CacheTTLSeconds)
			require.False(t, meta.StandIn)
			if entry.ID != route.ID {
				_, err = base.GetSessionAccountID(ctx, entry.ID, cache.key)
				require.ErrorIs(t, err, service.ErrStickySessionNotFound)
			}
		})
	}
}

func TestResponsesStickyTurn(t *testing.T) {
	for _, tc := range []struct {
		body string
		user bool
	}{
		{`{"input":[{"role":"user","content":[{"type":"input_text","text":"hello"}]}]}`, true},
		{`{"input":"hi","previous_response_id":"resp_1"}`, false},
		{`{"input":[{"type":"function_call_output","output":"ok"}]}`, false},
		{`{"input":[{"role":"user","content":[{"type":"tool_result"}]}]}`, false},
	} {
		req, err := service.ParseGatewayRequestValidated(service.NewRequestBodyRef([]byte(tc.body)), "responses")
		require.NoError(t, err)
		require.Equal(t, tc.user, responsesUserTurn(req, []byte(tc.body)))
	}
}
