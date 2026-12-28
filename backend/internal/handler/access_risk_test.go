package handler

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

type accessTestRepo struct {
	service.OpsRepository
	service.AccessRepository
	blocked map[string]time.Time
	events  []service.AccessEvent
}

func (r *accessTestRepo) InsertAccessEvents(_ context.Context, events []service.AccessEvent) error {
	r.events = append(r.events, events...)
	return nil
}

func TestAccessRiskRecordsUpstreamAttempts(t *testing.T) {
	repo := &accessTestRepo{}
	ops := service.NewOpsService(repo, &ingressRejectSettingRepo{}, &config.Config{}, nil, nil, nil, nil, nil, nil, nil, nil)
	ops.StartRuntimeSettingsRefresh(t.Context())
	r := gin.New()
	r.POST("/v1/messages", OpsErrorLoggerMiddleware(ops), func(c *gin.Context) {
		c.Set(service.OpsUpstreamErrorsKey, []*service.OpsUpstreamErrorEvent{
			{Platform: "anthropic", UpstreamStatusCode: 400, Message: "Third-party apps now draw from your extra usage"},
			{Platform: "anthropic", UpstreamStatusCode: 529},
		})
		c.Status(200)
	})
	r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/v1/messages", nil))
	ops.StopRuntimeSettingsRefresh()
	require.Len(t, repo.events, 2)
	require.Equal(t, 200, repo.events[0].Status)
	require.Equal(t, 400, repo.events[0].Upstream)
	require.Equal(t, "extra_usage", repo.events[0].Category)
	require.Equal(t, "overloaded", repo.events[1].Category)
}

func (r *accessTestRepo) BlockedIPs(context.Context) (map[string]time.Time, error) {
	snapshot := map[string]time.Time{}
	for ip, t := range r.blocked {
		snapshot[ip] = t
	}
	return snapshot, nil
}

func (r *accessTestRepo) SetIPBlocked(_ context.Context, ip string, on bool) error {
	if on {
		r.blocked[ip] = time.Now()
	} else {
		delete(r.blocked, ip)
	}
	return nil
}

func TestAccessRiskGate(t *testing.T) {
	repo := &accessTestRepo{blocked: map[string]time.Time{}}
	ops := service.NewOpsService(repo, nil, &config.Config{}, nil, nil, nil, nil, nil, nil, nil, nil)
	r := gin.New()
	require.NoError(t, r.SetTrustedProxies(nil))
	calls := 0
	r.POST("/v1/messages", OpsErrorLoggerMiddleware(ops), func(c *gin.Context) {
		calls++
		c.Status(200)
	})
	send := func(peer, realIP string) int {
		req := httptest.NewRequest("POST", "/v1/messages", nil)
		req.RemoteAddr = peer
		req.Header.Set("X-Real-IP", realIP)
		req.Header.Set("X-Forwarded-For", "198.51.100.21")
		req.Header.Set("CF-Connecting-IP", "198.51.100.21")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w.Code
	}
	const ip = "203.0.113.5"
	require.Equal(t, 200, send(ip+":1234", ""))
	for _, input := range []string{"127.0.0.1", "10.0.0.1", "::1", "0.0.0.0", "192.0.2.5/24", "invalid"} {
		require.Error(t, ops.AccessRisk().SetBlocked(t.Context(), input, true))
	}
	require.NoError(t, ops.AccessRisk().SetBlocked(t.Context(), ip, true))
	require.Equal(t, 400, send(ip+":1234", "198.51.100.21"))
	require.Equal(t, 400, send("[::ffff:203.0.113.5]:1234", ""))
	require.Equal(t, 400, send("127.0.0.1:1234", ip))
	require.Equal(t, 200, send("198.51.100.21:1234", ip))
	require.Equal(t, 2, calls)
	require.NoError(t, ops.AccessRisk().SetBlocked(t.Context(), ip, false))
	require.Equal(t, 200, send(ip+":1234", ""))
	require.Equal(t, 3, calls)
}

func TestAccessRiskLoadBalancer(t *testing.T) {
	r := gin.New()
	require.NoError(t, r.SetTrustedProxies(nil))
	r.GET("/", func(c *gin.Context) { c.String(200, accessClientIP(c, true, []string{"10.0.0.2"})) })
	for _, tc := range []struct{ peer, real, chain, want string }{
		{"127.0.0.1:70", "10.0.0.2", "192.0.2.3, 203.0.113.7, 10.0.0.2", "203.0.113.7"},
		{"[::ffff:127.0.0.1]:70", "10.0.0.2", "2001:db8::1, 10.0.0.2", "2001:db8::1"},
		{"127.0.0.1:70", " ::ffff:10.0.0.2 ", "203.0.113.7, 10.0.0.2", "203.0.113.7"},
		{"127.0.0.1:70", "10.0.0.2", "203.0.113.7, 10.0.0.3", ""},
		{"127.0.0.1:70", "10.0.0.3", "203.0.113.7, 10.0.0.3", "10.0.0.3"},
		{"203.0.113.2:70", "10.0.0.2", "203.0.113.7, 10.0.0.2", "203.0.113.2"},
	} {
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = tc.peer
		req.Header.Set("X-Real-IP", tc.real)
		req.Header.Add("X-Forwarded-For", "192.0.2.44, 10.0.0.2")
		req.Header.Add("X-Forwarded-For", tc.chain)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		require.Equal(t, tc.want, w.Body.String())
	}
}

func TestAccessRiskStreamAndSuccess(t *testing.T) {
	repo := &accessTestRepo{}
	ops := service.NewOpsService(repo, &ingressRejectSettingRepo{}, &config.Config{}, nil, nil, nil, nil, nil, nil, nil, nil)
	ops.StartRuntimeSettingsRefresh(t.Context())
	r := gin.New()
	r.Use(OpsErrorLoggerMiddleware(ops))
	r.GET("/ok", func(c *gin.Context) { c.Status(202) })
	r.GET("/empty", func(c *gin.Context) { c.Status(204) })
	r.GET("/stream", func(c *gin.Context) {
		c.Status(200)
		service.MarkOpsStreamError(c, "api_error", "stream failed", 502)
	})
	for _, path := range []string{"/ok", "/empty", "/stream"} {
		r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", path, nil))
	}
	ops.StopRuntimeSettingsRefresh()
	require.Len(t, repo.events, 1)
	require.Equal(t, "stream_error", repo.events[0].Category)
	require.Equal(t, 200, repo.events[0].Status)
}

func TestAccessRiskSampling(t *testing.T) {
	repo := &accessTestRepo{blocked: map[string]time.Time{}}
	ops := service.NewOpsService(repo, &ingressRejectSettingRepo{}, &config.Config{}, nil, nil, nil, nil, nil, nil, nil, nil)
	ops.StartRuntimeSettingsRefresh(t.Context())
	risk := ops.AccessRisk()
	event := service.AccessEvent{Time: time.Now(), IP: "203.0.113.5", Category: "blocked"}
	require.NoError(t, risk.SetBlocked(t.Context(), event.IP, true))
	for range 10000 {
		risk.Record(event)
	}
	require.NoError(t, risk.SetBlocked(t.Context(), event.IP, true))
	risk.Record(event)
	event.Time = event.Time.Add(11 * time.Second)
	risk.Record(event)
	risk.Record(service.AccessEvent{Category: "extra_usage"})
	ops.StopRuntimeSettingsRefresh()
	require.Len(t, repo.events, 3)
	require.Equal(t, "extra_usage", repo.events[2].Category)
}

func TestAccessRiskCategories(t *testing.T) {
	require.Equal(t, "extra_usage", accessCategory(429, 0, "Extra usage required"))
	require.Equal(t, "extra_usage", accessCategory(502, 429, "Out of extra usage"))
	require.Equal(t, "extra_usage", accessCategory(502, 400, "Third-party apps now draw from your extra usage, not your plan limits."))
	require.Equal(t, "overloaded", accessCategory(503, 529, ""))
	require.Equal(t, "rate_limit", accessCategory(503, 429, ""))
	require.Equal(t, "invalid_request", accessCategory(400, 0, "temperature not supported"))
	require.Equal(t, "tools", accessCategory(400, 0, "missing tool_result"))
	require.Equal(t, "other", accessCategory(302, 0, ""))
}
