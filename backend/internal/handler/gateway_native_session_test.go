package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	middleware2 "github.com/Wei-Shaw/sub2api/internal/server/middleware"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestNativeMessagesSessionPolicyScope(t *testing.T) {
	gin.SetMode(gin.TestMode)
	settings := service.NewSettingService(&claudeMicroModelsSettingsRepo{values: map[string]string{}}, nil)
	require.NoError(t, settings.SetClaudeOAuthInjectionModeForUser(context.Background(), 22, service.ClaudeInjectionModeFull))
	svc := service.NewGatewayService(
		nil, nil, nil, nil, nil, nil, nil, nil, nil,
		nil, nil, nil, nil, nil, nil,
		nil, nil, nil, nil, nil, nil, settings, nil, nil, nil, nil, nil, nil,
	)
	h := &GatewayHandler{gatewayService: svc}
	for _, tc := range []struct {
		name, platform, resolved, forced string
		userID                           int64
		native                           bool
	}{
		{name: "micro anthropic", platform: service.PlatformAnthropic, userID: 11, native: true},
		{name: "full anthropic", platform: service.PlatformAnthropic, userID: 22},
		{name: "unauthenticated", platform: service.PlatformAnthropic},
		{name: "micro gemini", platform: service.PlatformGemini, userID: 11},
		{name: "composite anthropic", platform: service.PlatformComposite, resolved: service.PlatformAnthropic, userID: 11, native: true},
		{name: "composite gemini", platform: service.PlatformComposite, resolved: service.PlatformGemini, userID: 11},
		{name: "forced gemini wins", platform: service.PlatformAnthropic, resolved: service.PlatformAnthropic, forced: service.PlatformGemini, userID: 11},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := &service.APIKey{ID: 7, Group: &service.Group{Platform: tc.platform}}
			var perEndpoint []string
			for _, path := range []string{"/v1/messages", "/v1/messages/count_tokens"} {
				c, _ := gin.CreateTestContext(httptest.NewRecorder())
				ctx := context.WithValue(context.Background(), ctxkey.UserID, tc.userID)
				if tc.resolved != "" {
					ctx = service.WithResolvedTargetPlatform(ctx, tc.resolved)
				}
				c.Request = httptest.NewRequest(http.MethodPost, path, nil).WithContext(ctx)
				if tc.forced != "" {
					c.Set(string(middleware2.ContextKeyForcePlatform), tc.forced)
				}
				// A forged public mode header must not override enterprise ownership.
				c.Request.Header.Set(service.AnyTokenClaudeInjectionModeHeader, service.ClaudeInjectionModeMicro)
				var hashes []string
				for _, body := range []string{
					`{"model":"claude-fable-5-2","metadata":{"user_id":"customer-session"},"messages":[{"role":"user","content":"question"}]}`,
					`{"model":"claude-fable-5-2","metadata":{"user_id":"customer-session"},"messages":[{"role":"user","content":"question"},{"role":"assistant","content":"answer"},{"role":"user","content":"continue"}]}`,
				} {
					parsed, err := service.ParseGatewayRequest(service.NewRequestBodyRef([]byte(body)), service.PlatformAnthropic)
					require.NoError(t, err)
					parsed.SessionContext = &service.SessionContext{APIKeyID: key.ID}
					got := h.generateMessagesSessionHash(c, key, parsed)
					if !tc.native {
						require.Equal(t, svc.GenerateSessionHash(parsed), got)
						require.Empty(t, c.GetString("anytoken_native_messages_relay_session"))
					} else {
						require.Equal(t, got, c.GetString("anytoken_native_messages_relay_session"))
					}
					hashes = append(hashes, got)
				}
				if tc.native {
					require.Equal(t, hashes[0], hashes[1], "signed continuation must keep its account affinity")
				} else {
					require.NotEqual(t, hashes[0], hashes[1], "legacy routing must remain unchanged")
				}
				perEndpoint = append(perEndpoint, hashes[0])
			}
			require.Equal(t, perEndpoint[0], perEndpoint[1], "generation and counting use the same routing policy")
		})
	}
}

func TestExplicitXSessionIDConsistentAcrossEndpointsAndModes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	settings := service.NewSettingService(&claudeMicroModelsSettingsRepo{values: map[string]string{}}, nil)
	require.NoError(t, settings.SetClaudeOAuthInjectionModeForUser(context.Background(), 22, service.ClaudeInjectionModeFull))
	svc := service.NewGatewayService(
		nil, nil, nil, nil, nil, nil, nil, nil, nil,
		nil, nil, nil, nil, nil, nil,
		nil, nil, nil, nil, nil, nil, settings, nil, nil, nil, nil, nil, nil,
	)
	h := &GatewayHandler{gatewayService: svc}

	for _, userID := range []int64{11, 22} {
		key := &service.APIKey{ID: 7, Group: &service.Group{Platform: service.PlatformAnthropic}}
		var hashes []string
		for _, path := range []string{"/v1/messages", "/v1/messages/count_tokens"} {
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			ctx := context.WithValue(context.Background(), ctxkey.UserID, userID)
			c.Request = httptest.NewRequest(http.MethodPost, path, nil).WithContext(ctx)
			c.Request.Header.Set("X-Session-Id", "cust-session-20k")

			echoed := service.EchoClientSessionIDHeader(c)
			require.Equal(t, "cust-session-20k", echoed)
			require.Equal(t, "cust-session-20k", rec.Header().Get("X-Session-Id"))

			parsed, err := service.ParseGatewayRequest(
				service.NewRequestBodyRef([]byte(`{"model":"claude-sonnet-4-6","messages":[{"role":"user","content":"turn"}]}`)),
				service.PlatformAnthropic,
			)
			require.NoError(t, err)
			parsed.SessionContext = &service.SessionContext{
				APIKeyID:          key.ID,
				ExplicitSessionID: echoed,
			}
			hashes = append(hashes, h.generateMessagesSessionHash(c, key, parsed))
		}
		require.NotEmpty(t, hashes[0])
		require.Equal(t, hashes[0], hashes[1], "messages and count_tokens must share sticky session hash for X-Session-Id (userID=%d)", userID)
	}
}

func TestHandleFailoverExhausted_WritesAnthropicRequestIDOnNonPreservedError(t *testing.T) {
	gin.SetMode(gin.TestMode)
	svc := &service.GatewayService{}
	h := &GatewayHandler{gatewayService: svc}

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)

	failoverErr := &service.UpstreamFailoverError{
		StatusCode:   529,
		ResponseBody: []byte(`{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`),
		ResponseHeaders: http.Header{
			"Request-Id": {"req_011CFAILOVER529"},
		},
	}
	h.handleFailoverExhausted(c, failoverErr, service.PlatformAnthropic, false)

	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
	require.Equal(t, "req_011CFAILOVER529", rec.Header().Get("Request-Id"))
	require.Equal(t, "req_011CFAILOVER529", rec.Header().Get("X-Upstream-Request-Id"))
}
