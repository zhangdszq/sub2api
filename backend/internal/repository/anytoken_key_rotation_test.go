package repository

import (
	"context"
	"github.com/Wei-Shaw/sub2api/internal/server/middleware"
	"github.com/gin-gonic/gin"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/Wei-Shaw/sub2api/migrations"
	"github.com/stretchr/testify/require"
)

func TestEnterpriseRotationPreservesQuotaAndRevokesOldCredential(t *testing.T) {
	repo, client := newAPIKeyRepoSQLite(t)
	ctx := context.Background()
	user := mustCreateAPIKeyRepoUser(t, ctx, client, "rotate@example.test")
	key := &service.APIKey{UserID: user.ID, Name: "dept", Key: "test-original", Status: service.StatusActive, Quota: 10}
	require.NoError(t, repo.Create(ctx, key))
	_, err := client.APIKey.UpdateOneID(key.ID).SetQuotaUsed(4).Save(ctx)
	require.NoError(t, err)

	cfg := &config.Config{}
	cfg.APIKeyAuth.L1Size = 128
	cfg.APIKeyAuth.L1TTLSeconds = 60
	svc := service.NewAPIKeyService(repo, nil, nil, nil, nil, nil, cfg)
	_, err = svc.Rotate(ctx, key.ID, user.ID+1)
	require.ErrorIs(t, err, service.ErrInsufficientPerms)
	_, err = svc.GetByKey(ctx, key.Key)
	require.NoError(t, err)
	rotated, err := svc.Rotate(ctx, key.ID, user.ID)
	require.NoError(t, err)
	require.Equal(t, key.ID, rotated.ID)
	require.NotEqual(t, key.Key, rotated.Key)
	_, err = svc.GetByKey(ctx, key.Key)
	require.ErrorIs(t, err, service.ErrAPIKeyNotFound)
	fresh, err := svc.GetByKey(ctx, rotated.Key)
	require.NoError(t, err)
	require.Equal(t, float64(4), fresh.QuotaUsed)
	require.Equal(t, float64(10), fresh.Quota)

	// A racing rotation that read the old secret must not overwrite the winner.
	key.Key = "conflicting-write"
	require.ErrorIs(t, repo.Update(ctx, key, service.APIKeyUpdateFields{PreviousKey: "test-original"}), service.ErrAPIKeyNotFound)
	_, err = svc.GetByKey(ctx, rotated.Key)
	require.NoError(t, err)
}

func TestEnterpriseSuspensionRejectsPreviouslyAuthenticatedKey(t *testing.T) {
	repo, client := newAPIKeyRepoSQLite(t)
	ctx := context.Background()
	schema, err := migrations.FS.ReadFile("249_mcp_oauth.sql")
	require.NoError(t, err)
	_, err = repo.sql.ExecContext(ctx, string(schema))
	require.NoError(t, err)
	user := mustCreateAPIKeyRepoUser(t, ctx, client, "suspension@example.test")
	key := &service.APIKey{UserID: user.ID, Name: "dept", Key: "test-suspension", Status: service.StatusActive}
	require.NoError(t, repo.Create(ctx, key))
	users := newUserRepositoryWithSQL(client, repo.sql)
	cfg := &config.Config{}
	cfg.RunMode = config.RunModeSimple
	cfg.APIKeyAuth.L1Size = 128
	cfg.APIKeyAuth.L1TTLSeconds = 60
	auth := service.NewAPIKeyService(repo, users, nil, nil, nil, nil, cfg)
	admin := service.NewAdminService(cfg, users, nil, nil, nil, repo, nil, nil, nil, nil, nil, nil, auth,
		client, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil)
	router := gin.New()
	router.GET("/fixture", gin.HandlerFunc(middleware.NewAPIKeyAuthMiddleware(auth, nil, cfg)),
		func(c *gin.Context) { c.Status(http.StatusOK) })
	request := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/fixture", nil)
		req.Header.Set("X-Api-Key", key.Key)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}
	require.Equal(t, http.StatusOK, request().Code)
	_, err = admin.UpdateUser(ctx, user.ID, &service.UpdateUserInput{Status: service.StatusDisabled})
	require.NoError(t, err)
	denied := request()
	require.Equal(t, http.StatusUnauthorized, denied.Code)
	require.Contains(t, denied.Body.String(), "USER_INACTIVE")
	_, err = admin.UpdateUser(ctx, user.ID, &service.UpdateUserInput{Status: service.StatusActive})
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, request().Code)
}
