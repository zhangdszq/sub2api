package handler

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/domain"
	middleware2 "github.com/Wei-Shaw/sub2api/internal/server/middleware"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestGatewayHandler_MessagesRejectsUnknownTopLevelFieldBeforeAccountSelection(t *testing.T) {
	gin.SetMode(gin.TestMode)

	// concurrencyHelper and gatewayService are intentionally minimal/nil-backed so
	// any attempt to acquire user slots or select an upstream account would panic.
	h := &GatewayHandler{
		cfg:            &config.Config{},
		gatewayService: &service.GatewayService{},
	}

	groupID := int64(15)
	apiKey := &service.APIKey{
		ID:      11,
		GroupID: &groupID,
		Group: &service.Group{
			ID:       15,
			Platform: domain.PlatformAnthropic,
		},
	}

	reqBody := `{"model":"claude-opus-5-5","max_tokens":64,"shared_space_id":"baidu-space-1","messages":[{"role":"user","content":"hi"}]}`
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", bytes.NewBufferString(reqBody))
	c.Request.Header.Set("Content-Type", "application/json")
	c.Set(string(middleware2.ContextKeyAPIKey), apiKey)
	c.Set(string(middleware2.ContextKeyUser), middleware2.AuthSubject{UserID: 4, Concurrency: 10})

	h.Messages(c)

	require.Equal(t, http.StatusBadRequest, rec.Code)
	var resp struct {
		Type  string `json:"type"`
		Error struct {
			Type    string `json:"type"`
			Message string `json:"message"`
		} `json:"error"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	require.Equal(t, "error", resp.Type)
	require.Equal(t, "invalid_request_error", resp.Error.Type)
	require.Equal(t, "shared_space_id: Extra inputs are not permitted", resp.Error.Message)
}

func TestGatewayHandler_CountTokensRejectsUnknownTopLevelFieldBeforeBillingOrAccountSelection(t *testing.T) {
	gin.SetMode(gin.TestMode)

	// billingCacheService is nil; if unknown-field validation did not reject first,
	// CheckBillingEligibility would panic.
	h := &GatewayHandler{
		cfg:            &config.Config{},
		gatewayService: &service.GatewayService{},
	}

	groupID := int64(15)
	apiKey := &service.APIKey{
		ID:      11,
		GroupID: &groupID,
		Group: &service.Group{
			ID:       15,
			Platform: domain.PlatformAnthropic,
		},
	}

	reqBody := `{"model":"claude-opus-5-5","shared_space_id":"baidu-space-1","messages":[{"role":"user","content":"hi"}]}`
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages/count_tokens", bytes.NewBufferString(reqBody))
	c.Request.Header.Set("Content-Type", "application/json")
	c.Set(string(middleware2.ContextKeyAPIKey), apiKey)
	c.Set(string(middleware2.ContextKeyUser), middleware2.AuthSubject{UserID: 4, Concurrency: 10})

	h.CountTokens(c)

	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Contains(t, rec.Body.String(), "shared_space_id: Extra inputs are not permitted")
}

func TestResolveMessagesTargetPlatform_HonorsForcePlatformOverGroup(t *testing.T) {
	gin.SetMode(gin.TestMode)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, "/antigravity/v1/messages", nil)
	c.Set(string(middleware2.ContextKeyForcePlatform), domain.PlatformAntigravity)

	apiKey := &service.APIKey{
		ID: 11,
		Group: &service.Group{
			ID:       15,
			Platform: domain.PlatformAnthropic,
		},
	}

	require.Equal(t, domain.PlatformAntigravity, resolveMessagesTargetPlatform(c, apiKey))
	require.Equal(t, "", resolveMessagesTargetPlatform(httptestNewRecorderContextForTest(), &service.APIKey{ID: 12}))
}

func TestMessagesValidationForUngroupedKeys(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h := &GatewayHandler{cfg: &config.Config{}, gatewayService: &service.GatewayService{}}
	key := &service.APIKey{ID: 12}
	for _, tc := range []struct {
		path   string
		handle gin.HandlerFunc
	}{
		{"/v1/messages", h.Messages},
		{"/v1/messages/count_tokens", h.CountTokens},
	} {
		t.Run(tc.path, func(t *testing.T) {
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Request = httptest.NewRequest(http.MethodPost, tc.path, bytes.NewBufferString(
				`{"model":"claude-opus-5-5","max_tokens":64,"messages":[{"role":"user","content":"hi"}],"shared_space_id":"test"}`,
			))
			c.Set(string(middleware2.ContextKeyAPIKey), key)
			c.Set(string(middleware2.ContextKeyUser), middleware2.AuthSubject{UserID: 4, Concurrency: 10})
			tc.handle(c)
			require.Equal(t, http.StatusBadRequest, rec.Code)
			require.Contains(t, rec.Body.String(), "shared_space_id: Extra inputs are not permitted")
		})
	}

	c := httptestNewRecorderContextForTest()
	c.Set(string(middleware2.ContextKeyForcePlatform), domain.PlatformAntigravity)
	parsed, err := service.ParseGatewayRequest(service.NewRequestBodyRef([]byte(`{"model":"claude-opus-5-5","shared_space_id":"test"}`)), domain.PlatformAnthropic)
	require.NoError(t, err)
	fieldErr, routeErr := h.validateMessagesTopLevelFields(c, key, parsed, false)
	require.NoError(t, fieldErr)
	require.NoError(t, routeErr)
}

func httptestNewRecorderContextForTest() *gin.Context {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	return c
}
