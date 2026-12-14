//go:build unit

package routes

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

const bridgeTestToken = "bridge-test-token"

// 桩只实现桥接 Key 路由会调用到的方法；其余方法经嵌入的 nil 接口调用会直接 panic，便于发现意外调用。
type bridgeAPIKeyRepo struct {
	service.APIKeyRepository
	keys        map[int64]*service.APIKey
	activeCount int64
}

func (r *bridgeAPIKeyRepo) Create(_ context.Context, key *service.APIKey) error {
	key.ID = int64(len(r.keys) + 1)
	clone := *key
	r.keys[key.ID] = &clone
	return nil
}

func (r *bridgeAPIKeyRepo) GetByID(_ context.Context, id int64) (*service.APIKey, error) {
	key, ok := r.keys[id]
	if !ok {
		return nil, service.ErrAPIKeyNotFound
	}
	clone := *key
	return &clone, nil
}

func (r *bridgeAPIKeyRepo) Update(_ context.Context, key *service.APIKey, _ service.APIKeyUpdateFields) error {
	clone := *key
	r.keys[key.ID] = &clone
	return nil
}

func (r *bridgeAPIKeyRepo) CountByUserID(context.Context, int64) (int64, error) {
	return r.activeCount, nil
}
func (r *bridgeAPIKeyRepo) ExistsByKey(context.Context, string) (bool, error) { return false, nil }

type bridgeUserRepo struct{ service.UserRepository }

func (bridgeUserRepo) GetByID(_ context.Context, id int64) (*service.User, error) {
	return &service.User{ID: id, Status: service.StatusActive}, nil
}

type bridgeGroupRepo struct {
	service.GroupRepository
	groups map[int64]*service.Group
}

func (r bridgeGroupRepo) GetByID(ctx context.Context, id int64) (*service.Group, error) {
	return r.GetByIDLite(ctx, id)
}

func (r bridgeGroupRepo) GetByIDLite(_ context.Context, id int64) (*service.Group, error) {
	if g, ok := r.groups[id]; ok {
		return g, nil
	}
	return nil, service.ErrGroupNotFound
}

type bridgeTestResponse struct {
	Code   int            `json:"code"`
	Reason string         `json:"reason"`
	Data   map[string]any `json:"data"`
}

func newBridgeTestRouter(t *testing.T, clients ...*redis.Client) (*gin.Engine, *bridgeAPIKeyRepo) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	t.Setenv(anyTokenBridgeTokenEnv, bridgeTestToken)
	repo := &bridgeAPIKeyRepo{keys: map[int64]*service.APIKey{}, activeCount: 500}
	groups := bridgeGroupRepo{groups: map[int64]*service.Group{
		10: {ID: 10, Platform: service.PlatformAnthropic, Status: service.StatusActive},
		20: {ID: 20, Platform: service.PlatformAnthropic, Status: service.StatusActive},
	}}
	cfg := &config.Config{}
	cfg.APIKeyCreate.MaxActivePerUser = 200
	cfg.APIKeyCreate.MaxPerUserPerHour = 60
	svc := service.NewAPIKeyService(repo, bridgeUserRepo{}, groups, nil, nil, nil, cfg)
	router := gin.New()
	RegisterAnyTokenBridgeRoutes(router.Group("/api/v1"), svc, clients...)
	return router, repo
}

func callBridge(t *testing.T, router *gin.Engine, method, path string, body any) (int, bridgeTestResponse) {
	t.Helper()
	var reader *bytes.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		require.NoError(t, err)
		reader = bytes.NewReader(raw)
	} else {
		reader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, reader)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(anyTokenBridgeHeader, bridgeTestToken)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	var resp bridgeTestResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	return w.Code, resp
}

func requireBridgeKeyEcho(t *testing.T, data map[string]any, status string, quotaUsed float64, rpm, tpm int, overflow any) {
	t.Helper()
	for _, field := range []string{"id", "status", "quota", "quota_used", "rpm_limit", "tpm_limit", "overflow_group_id"} {
		require.Contains(t, data, field)
	}
	require.Equal(t, status, data["status"])
	require.Equal(t, quotaUsed, data["quota_used"])
	require.Equal(t, float64(rpm), data["rpm_limit"])
	require.Equal(t, float64(tpm), data["tpm_limit"])
	require.Equal(t, overflow, data["overflow_group_id"])
}

func TestAnyTokenBridgeAPIKeyLimitsAndOverflowContract(t *testing.T) {
	router, repo := newBridgeTestRouter(t)

	// 创建：同一网关用户已有 500 把 Key，桥接创建不受每用户数量/频率上限限制。
	code, resp := callBridge(t, router, http.MethodPost, "/api/v1/internal/anytoken/api-keys", map[string]any{
		"user_id": 7, "name": "dept", "group_id": 10, "quota": 50,
		"rpm_limit": 60, "tpm_limit": 100000, "overflow_group_id": 20,
	})
	require.Equal(t, http.StatusOK, code, resp.Reason)
	requireBridgeKeyEcho(t, resp.Data, service.StatusActive, 0, 60, 100000, float64(20))
	keyID := int64(resp.Data["id"].(float64))

	// 更新：0 = 清为不限 / 清除溢出；reset_quota 清零已用额度。
	repo.keys[keyID].QuotaUsed = 42
	code, resp = callBridge(t, router, http.MethodPut, "/api/v1/internal/anytoken/api-keys/1", map[string]any{
		"user_id": 7, "rpm_limit": 0, "tpm_limit": 500, "overflow_group_id": 0, "reset_quota": true,
	})
	require.Equal(t, http.StatusOK, code, resp.Reason)
	requireBridgeKeyEcho(t, resp.Data, service.StatusActive, 0, 0, 500, nil)

	// 缺省字段不改。
	code, resp = callBridge(t, router, http.MethodPut, "/api/v1/internal/anytoken/api-keys/1", map[string]any{
		"user_id": 7, "overflow_group_id": 20,
	})
	require.Equal(t, http.StatusOK, code, resp.Reason)
	requireBridgeKeyEcho(t, resp.Data, service.StatusActive, 0, 0, 500, float64(20))

	// 对账查询。
	code, resp = callBridge(t, router, http.MethodGet, "/api/v1/internal/anytoken/api-keys/1?user_id=7", nil)
	require.Equal(t, http.StatusOK, code)
	requireBridgeKeyEcho(t, resp.Data, service.StatusActive, 0, 0, 500, float64(20))

	code, resp = callBridge(t, router, http.MethodGet, "/api/v1/internal/anytoken/api-keys/1?user_id=8", nil)
	require.Equal(t, http.StatusForbidden, code)
	code, _ = callBridge(t, router, http.MethodGet, "/api/v1/internal/anytoken/api-keys/1", nil)
	require.Equal(t, http.StatusBadRequest, code)
}

func TestAnyTokenBridgeRejectsInvalidOverflowGroup(t *testing.T) {
	router, repo := newBridgeTestRouter(t)
	for _, overflow := range []int64{10, 999} {
		code, resp := callBridge(t, router, http.MethodPost, "/api/v1/internal/anytoken/api-keys", map[string]any{
			"user_id": 7, "name": "dept", "group_id": 10, "overflow_group_id": overflow,
		})
		require.Equal(t, http.StatusBadRequest, code)
		require.Equal(t, "API_KEY_OVERFLOW_GROUP_INVALID", resp.Reason)
	}
	require.Empty(t, repo.keys)
}

func TestAnyTokenBridgeRelaySessions(t *testing.T) {
	srv := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: srv.Addr()})
	defer client.Close()
	router, _ := newBridgeTestRouter(t, client)
	const path = "/api/v1/internal/anytoken/relay-sessions"
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest("POST", path, nil))
	require.Equal(t, 401, rec.Code)
	for _, left := range []int{-2, -1, 0, 3} {
		code, _ := callBridge(t, router, "POST", path, gin.H{"relay_id": 10 + left, "remaining": left, "observed_ms": time.Now().UnixMilli()})
		if left < -1 {
			require.Equal(t, 400, code)
			continue
		}
		require.Equal(t, 200, code)
		ok, err := service.CheckRelaySession(context.Background(), client, int64(10+left), "session", true)
		require.NoError(t, err)
		require.Equal(t, left != 0, ok)
	}
}
