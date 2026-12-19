package handler

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	middleware2 "github.com/Wei-Shaw/sub2api/internal/server/middleware"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

type unavailableClaudeModeRepo struct{ service.SettingRepository }

func (unavailableClaudeModeRepo) GetValue(context.Context, string) (string, error) {
	return "", errors.New("store unavailable")
}

type missingClaudeModeRepo struct{ service.SettingRepository }

func (missingClaudeModeRepo) GetValue(context.Context, string) (string, error) {
	return "", service.ErrSettingNotFound
}

func gatewayWithVerifiedMicroForTest() *service.GatewayService {
	cfg := &config.Config{}
	settings := service.NewSettingService(missingClaudeModeRepo{}, cfg)
	return service.NewGatewayService(nil, nil, nil, nil, nil, nil, nil, nil, cfg, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, settings, nil, nil, nil, nil, nil, nil)
}

func TestClaudeModeFailurePrecedesStreamingAndCount(t *testing.T) {
	if !service.DualAnchorAllEnterprisesEnabled() {
		t.Skip("requires dual-anchor startup gate")
	}
	gin.SetMode(gin.TestMode)
	cfg := &config.Config{}
	settings := service.NewSettingService(unavailableClaudeModeRepo{}, cfg)
	gateway := service.NewGatewayService(nil, nil, nil, nil, nil, nil, nil, nil, cfg, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, settings, nil, nil, nil, nil, nil, nil)
	h := &GatewayHandler{gatewayService: gateway, cfg: cfg}
	for _, count := range []bool{false, true} {
		t.Run(map[bool]string{false: "stream", true: "count"}[count], func(t *testing.T) {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			ctx := context.WithValue(context.Background(), ctxkey.UserID, int64(42))
			body := `{"model":"claude-opus-5-5","max_tokens":128,"stream":true,"messages":[{"role":"user","content":"hello"}]}`
			path := "/v1/messages"
			if count {
				body = `{"model":"claude-opus-5-5","messages":[{"role":"user","content":"hello"}]}`
				path += "/count_tokens"
			}
			c.Request = httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)).WithContext(ctx)
			c.Set(string(middleware2.ContextKeyAPIKey), &service.APIKey{ID: 5, UserID: 42, Group: &service.Group{Platform: service.PlatformAnthropic}})
			c.Set(string(middleware2.ContextKeyUser), middleware2.AuthSubject{UserID: 42})
			if count {
				h.CountTokens(c)
			} else {
				h.Messages(c)
			}
			require.Equal(t, http.StatusServiceUnavailable, w.Code)
			require.NotContains(t, w.Header().Get("Content-Type"), "text/event-stream")
			require.NotContains(t, w.Body.String(), "You are Claude Code")
		})
	}
}

func TestClaudeModeFailureDoesNotBlockOtherPlatformValidation(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cfg := &config.Config{}
	settings := service.NewSettingService(unavailableClaudeModeRepo{}, cfg)
	gateway := service.NewGatewayService(nil, nil, nil, nil, nil, nil, nil, nil, cfg, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, settings, nil, nil, nil, nil, nil, nil)
	h := &GatewayHandler{gatewayService: gateway, cfg: cfg}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	ctx := context.WithValue(context.Background(), ctxkey.UserID, int64(42))
	// Missing model is a local validation error unrelated to Claude policy.
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(`{"messages":[{"role":"user","content":"hello"}]}`)).WithContext(ctx)
	c.Set(string(middleware2.ContextKeyAPIKey), &service.APIKey{ID: 5, UserID: 42, Group: &service.Group{Platform: service.PlatformGemini}})
	c.Set(string(middleware2.ContextKeyUser), middleware2.AuthSubject{UserID: 42})
	h.Messages(c)
	require.Equal(t, http.StatusBadRequest, w.Code)
	require.NotContains(t, w.Body.String(), "Claude injection mode temporarily unavailable")
}

func TestClaudeModeFailureCompatibilityEndpointsBeforeStream(t *testing.T) {
	if !service.DualAnchorAllEnterprisesEnabled() {
		t.Skip("requires dual-anchor startup gate")
	}
	gin.SetMode(gin.TestMode)
	cfg := &config.Config{}
	settings := service.NewSettingService(unavailableClaudeModeRepo{}, cfg)
	gateway := service.NewGatewayService(nil, nil, nil, nil, nil, nil, nil, nil, cfg, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, settings, nil, nil, nil, nil, nil, nil)
	h := &GatewayHandler{gatewayService: gateway, cfg: cfg}
	for _, endpoint := range []string{"chat", "responses"} {
		for _, platform := range []string{service.PlatformAnthropic, service.PlatformGemini} {
			t.Run(endpoint+"/"+platform, func(t *testing.T) {
				w := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(w)
				ctx := context.WithValue(context.Background(), ctxkey.UserID, int64(42))
				// Invalid stream lets the other platform reach its normal validation
				// without relying on account selection or an upstream network call.
				body := `{"model":"claude-opus-5-5","stream":"invalid","messages":[{"role":"user","content":"hello"}]}`
				if platform == service.PlatformAnthropic {
					body = `{"model":"claude-opus-5-5","stream":true,"messages":[{"role":"user","content":"hello"}]}`
				}
				c.Request = httptest.NewRequest(http.MethodPost, "/v1/"+endpoint, strings.NewReader(body)).WithContext(ctx)
				c.Set(string(middleware2.ContextKeyAPIKey), &service.APIKey{ID: 5, UserID: 42, Group: &service.Group{Platform: platform}})
				c.Set(string(middleware2.ContextKeyUser), middleware2.AuthSubject{UserID: 42})
				if endpoint == "chat" {
					h.ChatCompletions(c)
				} else {
					h.Responses(c)
				}
				if platform == service.PlatformAnthropic {
					require.Equal(t, http.StatusServiceUnavailable, w.Code)
					require.Contains(t, w.Body.String(), "Claude injection mode temporarily unavailable")
				} else {
					require.Equal(t, http.StatusBadRequest, w.Code)
					require.NotContains(t, w.Body.String(), "Claude injection mode temporarily unavailable")
				}
				require.NotContains(t, w.Header().Get("Content-Type"), "text/event-stream")
			})
		}
	}
}

func TestClaudeModeFailureDoesNotHideValidationErrors(t *testing.T) {
	if !service.DualAnchorAllEnterprisesEnabled() {
		t.Skip("requires dual-anchor startup gate")
	}
	gin.SetMode(gin.TestMode)
	cfg := &config.Config{}
	settings := service.NewSettingService(unavailableClaudeModeRepo{}, cfg)
	gateway := service.NewGatewayService(nil, nil, nil, nil, nil, nil, nil, nil, cfg, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, settings, nil, nil, nil, nil, nil, nil)
	h := &GatewayHandler{gatewayService: gateway, cfg: cfg}
	for _, endpoint := range []string{"messages", "count", "chat", "responses"} {
		t.Run(endpoint, func(t *testing.T) {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			ctx := context.WithValue(context.Background(), ctxkey.UserID, int64(42))
			body := `{"model":"claude-opus-5-5","stream":"invalid"}`
			if endpoint == "messages" || endpoint == "count" {
				body = `{"messages":[{"role":"user","content":"hello"}]}`
			}
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/"+endpoint, strings.NewReader(body)).WithContext(ctx)
			c.Set(string(middleware2.ContextKeyAPIKey), &service.APIKey{ID: 5, UserID: 42, Group: &service.Group{Platform: service.PlatformAnthropic}})
			c.Set(string(middleware2.ContextKeyUser), middleware2.AuthSubject{UserID: 42})
			switch endpoint {
			case "messages":
				h.Messages(c)
			case "count":
				h.CountTokens(c)
			case "chat":
				h.ChatCompletions(c)
			default:
				h.Responses(c)
			}
			require.Equal(t, http.StatusBadRequest, w.Code)
			require.NotContains(t, w.Body.String(), "Claude injection mode temporarily unavailable")
		})
	}
}

func TestClaudeModeGateDisabledKeepsPreviousValidation(t *testing.T) {
	if service.DualAnchorAllEnterprisesEnabled() {
		t.Skip("requires dual-anchor startup gate disabled")
	}
	gin.SetMode(gin.TestMode)
	cfg := &config.Config{}
	settings := service.NewSettingService(unavailableClaudeModeRepo{}, cfg)
	gateway := service.NewGatewayService(nil, nil, nil, nil, nil, nil, nil, nil, cfg, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, settings, nil, nil, nil, nil, nil, nil)
	h := &GatewayHandler{gatewayService: gateway, cfg: cfg}
	for _, endpoint := range []string{"chat", "responses"} {
		t.Run(endpoint, func(t *testing.T) {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			ctx := context.WithValue(context.Background(), ctxkey.UserID, int64(42))
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/"+endpoint, strings.NewReader(`{"model":"claude-opus-5-5","stream":"invalid"}`)).WithContext(ctx)
			c.Set(string(middleware2.ContextKeyAPIKey), &service.APIKey{ID: 42, UserID: 42, Group: &service.Group{Platform: service.PlatformAnthropic}})
			c.Set(string(middleware2.ContextKeyUser), middleware2.AuthSubject{UserID: 42})
			if endpoint == "chat" {
				h.ChatCompletions(c)
			} else {
				h.Responses(c)
			}
			require.Equal(t, http.StatusBadRequest, w.Code)
			require.NotContains(t, w.Body.String(), "Claude injection mode temporarily unavailable")
		})
	}
}
