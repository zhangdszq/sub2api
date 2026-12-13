//go:build unit

package admin

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

type usageTransportAccountRepo struct {
	service.AccountRepository
	accounts map[int64]*service.Account
}

func (r *usageTransportAccountRepo) GetByID(_ context.Context, id int64) (*service.Account, error) {
	if a, ok := r.accounts[id]; ok {
		return a, nil
	}
	return nil, service.ErrAccountNotFound
}

func (r *usageTransportAccountRepo) GetByIDs(_ context.Context, ids []int64) ([]*service.Account, error) {
	out := make([]*service.Account, 0, len(ids))
	for _, id := range ids {
		if a, ok := r.accounts[id]; ok {
			out = append(out, a)
		}
	}
	return out, nil
}

// proxyDownUsageFetcher 模拟 Claude /usage 经代理拨号失败。
type proxyDownUsageFetcher struct{}

func (proxyDownUsageFetcher) FetchUsage(ctx context.Context, _, _ string) (*service.ClaudeUsageResponse, error) {
	return proxyDownUsageFetcher{}.FetchUsageWithOptions(ctx, nil)
}

func (proxyDownUsageFetcher) FetchUsageWithOptions(context.Context, *service.ClaudeUsageFetchOptions) (*service.ClaudeUsageResponse, error) {
	return nil, service.NewUsageTransportError(&net.OpError{Op: "proxyconnect", Net: "tcp", Err: errors.New("connect: connection refused")})
}

func newUsageTransportHandler(accounts map[int64]*service.Account) *AccountHandler {
	repo := &usageTransportAccountRepo{accounts: accounts}
	usage := service.NewAccountUsageService(repo, nil, proxyDownUsageFetcher{}, nil, nil, nil, nil, nil, service.NewUsageCache(), nil, nil)
	return &AccountHandler{accountUsageService: usage}
}

func decodeUsageEnvelope(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	return body
}

func TestAccountHandlerGetUsage_TransportFailureReturns502Contract(t *testing.T) {
	gin.SetMode(gin.TestMode)
	h := newUsageTransportHandler(map[int64]*service.Account{
		41: {ID: 41, Platform: service.PlatformAnthropic, Type: service.AccountTypeOAuth, Credentials: map[string]any{"access_token": "at"}},
	})
	router := gin.New()
	router.GET("/api/v1/admin/accounts/:id/usage", h.GetUsage)

	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/admin/accounts/41/usage?force=true", nil))

	require.Equal(t, http.StatusBadGateway, w.Code)
	body := decodeUsageEnvelope(t, w)
	require.Equal(t, "UPSTREAM_TRANSPORT_ERROR", body["reason"])
	message, _ := body["message"].(string)
	require.True(t, strings.HasPrefix(message, "upstream transport error (proxy/network): "), message)
	require.Contains(t, message, "proxyconnect")
}

func TestAccountHandlerGetBatchUsage_TransportFailureUsesContractText(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := ln.Addr().(*net.TCPAddr).Port
	require.NoError(t, ln.Close())
	proxy := &service.Proxy{ID: 3, Protocol: "http", Host: "127.0.0.1", Port: port, Status: service.StatusActive}
	h := newUsageTransportHandler(map[int64]*service.Account{
		42: {ID: 42, Platform: service.PlatformOpenAI, Type: service.AccountTypeOAuth,
			Credentials: map[string]any{"access_token": "at"}, ProxyID: &proxy.ID, Proxy: proxy},
	})
	router := gin.New()
	router.POST("/api/v1/admin/accounts/usage/batch", h.GetBatchUsage)

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/accounts/usage/batch",
		strings.NewReader(`{"account_ids":[42],"force":true}`))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	data, _ := decodeUsageEnvelope(t, w)["data"].(map[string]any)
	errs, _ := data["errors"].(map[string]any)
	message, _ := errs["42"].(string)
	require.True(t, strings.HasPrefix(message, "upstream transport error (proxy/network): "), message)
	require.Contains(t, strings.ToLower(message), "connection refused")
}
