//go:build unit

package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

type missingProxyRepo struct {
	service.ProxyRepository
}

func (missingProxyRepo) GetByID(context.Context, int64) (*service.Proxy, error) {
	return nil, service.ErrProxyNotFound
}

func postJSON(t *testing.T, router *gin.Engine, path, body string) (int, map[string]any) {
	t.Helper()
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)
	var out map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &out))
	return w.Code, out
}

func TestAntigravityOAuthExchangeCode_UnknownProxyReturns400ProxyNotFound(t *testing.T) {
	gin.SetMode(gin.TestMode)
	svc := service.NewAntigravityOAuthService(missingProxyRepo{})
	t.Cleanup(svc.Stop)
	h := NewAntigravityOAuthHandler(svc)
	router := gin.New()
	router.POST("/auth-url", h.GenerateAuthURL)
	router.POST("/exchange-code", h.ExchangeCode)

	code, authResp := postJSON(t, router, "/auth-url", `{}`)
	require.Equal(t, http.StatusOK, code)
	data := authResp["data"].(map[string]any)

	body, _ := json.Marshal(map[string]any{
		"session_id": data["session_id"], "state": data["state"], "code": "auth-code", "proxy_id": 404,
	})
	code, resp := postJSON(t, router, "/exchange-code", string(body))

	require.Equal(t, http.StatusBadRequest, code)
	require.Equal(t, "PROXY_NOT_FOUND", resp["reason"])
}
