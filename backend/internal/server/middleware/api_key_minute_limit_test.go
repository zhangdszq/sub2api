//go:build unit

package middleware

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/service"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

// minuteLimitAPIKeyCache 只实现鉴权链路会用到的分钟计数能力，其余方法不应被调用。
type minuteLimitAPIKeyCache struct {
	service.APIKeyCache
	rpm map[int64]int64
	tpm map[int64]int64
}

func (c *minuteLimitAPIKeyCache) IncrementAPIKeyRPM(_ context.Context, keyID int64) (int64, error) {
	c.rpm[keyID]++
	return c.rpm[keyID], nil
}

func (c *minuteLimitAPIKeyCache) GetAPIKeyTPM(_ context.Context, keyID int64) (int64, error) {
	return c.tpm[keyID], nil
}

func (c *minuteLimitAPIKeyCache) AddAPIKeyTPM(_ context.Context, keyID, tokens int64) error {
	c.tpm[keyID] += tokens
	return nil
}

func newMinuteLimitAuthFixture(t *testing.T, rpm, tpm int) (*service.APIKeyService, *minuteLimitAPIKeyCache, *service.APIKey, *config.Config) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	user := &service.User{ID: 11, Role: service.RoleUser, Status: service.StatusActive, Balance: 10}
	group := &service.Group{ID: 8, Platform: service.PlatformAnthropic, Status: service.StatusActive, Hydrated: true}
	apiKey := &service.APIKey{ID: 106, UserID: user.ID, Key: "minute-limited-key", Status: service.StatusActive,
		User: user, Group: group, GroupID: &group.ID, RPMLimit: rpm, TPMLimit: tpm}
	repo := &stubApiKeyRepo{getByKey: func(ctx context.Context, key string) (*service.APIKey, error) {
		if key != apiKey.Key {
			return nil, service.ErrAPIKeyNotFound
		}
		clone := *apiKey
		userClone := *user
		clone.User = &userClone
		return &clone, nil
	}}
	cache := &minuteLimitAPIKeyCache{rpm: map[int64]int64{}, tpm: map[int64]int64{}}
	cfg := &config.Config{RunMode: config.RunModeStandard}
	return service.NewAPIKeyService(repo, nil, nil, nil, nil, cache, cfg), cache, apiKey, cfg
}

func serveWithKey(router *gin.Engine, method, path, header, key string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	req := httptest.NewRequest(method, path, nil)
	req.Header.Set(header, key)
	router.ServeHTTP(w, req)
	return w
}

func TestAPIKeyAuthEnforcesKeyRPM(t *testing.T) {
	svc, cache, apiKey, cfg := newMinuteLimitAuthFixture(t, 2, 0)
	router := newAuthTestRouter(svc, nil, cfg)

	for i := 0; i < 2; i++ {
		require.Equal(t, http.StatusOK, serveWithKey(router, http.MethodPost, "/v1/messages", "x-api-key", apiKey.Key).Code)
	}
	w := serveWithKey(router, http.MethodPost, "/v1/responses", "x-api-key", apiKey.Key)
	require.Equal(t, http.StatusTooManyRequests, w.Code)
	requireAPIKeyAuthError(t, w, "API_KEY_RPM_EXCEEDED", "api key requests-per-minute limit exceeded")
	require.NotEmpty(t, w.Header().Get("Retry-After"))

	// GET 元数据请求与 /v1/usage 不占用分钟名额。
	require.Equal(t, http.StatusOK, serveWithKey(router, http.MethodGet, "/t", "x-api-key", apiKey.Key).Code)
	require.Equal(t, http.StatusOK, serveWithKey(router, http.MethodGet, "/v1/usage", "x-api-key", apiKey.Key).Code)
	require.Equal(t, int64(3), cache.rpm[apiKey.ID])
}

func TestAPIKeyAuthEnforcesKeyTPM(t *testing.T) {
	svc, cache, apiKey, cfg := newMinuteLimitAuthFixture(t, 0, 100)
	router := newAuthTestRouter(svc, nil, cfg)

	cache.tpm[apiKey.ID] = 99
	require.Equal(t, http.StatusOK, serveWithKey(router, http.MethodPost, "/v1/messages", "x-api-key", apiKey.Key).Code)
	cache.tpm[apiKey.ID] = 100
	w := serveWithKey(router, http.MethodPost, "/v1/messages", "x-api-key", apiKey.Key)
	require.Equal(t, http.StatusTooManyRequests, w.Code)
	requireAPIKeyAuthError(t, w, "API_KEY_TPM_EXCEEDED", "api key tokens-per-minute limit exceeded")
}

func TestGoogleAPIKeyAuthEnforcesKeyRPM(t *testing.T) {
	svc, _, apiKey, cfg := newMinuteLimitAuthFixture(t, 1, 0)
	router := gin.New()
	router.Use(APIKeyAuthWithSubscriptionGoogle(svc, nil, cfg))
	router.POST("/v1beta/models/*modelAction", func(c *gin.Context) { c.JSON(http.StatusOK, gin.H{"ok": true}) })

	path := "/v1beta/models/gemini-2.5-pro:generateContent"
	require.Equal(t, http.StatusOK, serveWithKey(router, http.MethodPost, path, "x-goog-api-key", apiKey.Key).Code)
	w := serveWithKey(router, http.MethodPost, path, "x-goog-api-key", apiKey.Key)
	require.Equal(t, http.StatusTooManyRequests, w.Code)
	var body struct {
		Error struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	require.Equal(t, http.StatusTooManyRequests, body.Error.Code)
	require.Contains(t, body.Error.Message, "API_KEY_RPM_EXCEEDED")
}
