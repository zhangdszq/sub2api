package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/pkg/claude"
	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	middleware2 "github.com/Wei-Shaw/sub2api/internal/server/middleware"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

type claudeMicroModelsSettingsRepo struct {
	service.SettingRepository
	values map[string]string
}

func (r *claudeMicroModelsSettingsRepo) GetValue(_ context.Context, key string) (string, error) {
	if value, ok := r.values[key]; ok {
		return value, nil
	}
	return "", service.ErrSettingNotFound
}

func (r *claudeMicroModelsSettingsRepo) Set(_ context.Context, key, value string) error {
	r.values[key] = value
	return nil
}

func (r *claudeMicroModelsSettingsRepo) GetMultiple(_ context.Context, keys []string) (map[string]string, error) {
	values := make(map[string]string)
	for _, key := range keys {
		if value, ok := r.values[key]; ok {
			values[key] = value
		}
	}
	return values, nil
}

func TestGatewayModels_ClaudeCatalogAdmission(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const opus = "claude-opus-4-5-20251101"
	const sonnet = "claude-sonnet-4-5-20250929"
	const retained = "claude-sonnet-5-5"
	for _, source := range []string{"mapped", "allowlist", "fallback", "composite"} {
		t.Run(source, func(t *testing.T) {
			settings := service.NewSettingService(&claudeMicroModelsSettingsRepo{values: map[string]string{}}, nil)
			require.NoError(t, settings.SetClaudeOAuthInjectionModeForUser(context.Background(), 22, service.ClaudeInjectionModeFull))
			group := &service.Group{ID: 77, Platform: service.PlatformAnthropic}
			account := service.Account{ID: 1, Platform: service.PlatformAnthropic, Type: service.AccountTypeOAuth}
			if source != "fallback" {
				account.Credentials = map[string]any{"model_mapping": map[string]any{opus: opus, sonnet: sonnet, retained: retained}}
			}
			if source == "allowlist" {
				group.ModelAllowlist = service.GroupModelAllowlist{Enabled: true, Models: []string{opus, sonnet, retained}}
			}
			if source == "composite" {
				group.Platform = service.PlatformComposite
			}
			repo := &gatewayModelsAccountRepoStub{byGroup: map[int64][]service.Account{group.ID: {account}}}
			h := &GatewayHandler{gatewayService: service.NewGatewayService(
				repo, nil, nil, nil, nil, nil, nil, nil, nil,
				nil, nil, nil, nil, nil, nil,
				nil, nil, nil, nil, nil, nil, settings, nil, nil, nil, nil, nil, nil,
			)}
			request := func(userID int64, path, model string, codex bool) *httptest.ResponseRecorder {
				rec := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(rec)
				ctx := context.WithValue(context.Background(), ctxkey.UserID, userID)
				c.Request = httptest.NewRequest(http.MethodGet, path, nil).WithContext(ctx)
				c.Set(string(middleware2.ContextKeyAPIKey), &service.APIKey{UserID: userID, Group: group})
				if model != "" {
					c.Params = gin.Params{{Key: "model", Value: model}}
				}
				if codex {
					h.CodexModels(c)
				} else {
					h.Models(c)
				}
				if model == "" {
					require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
				}
				return rec
			}
			for _, codex := range []bool{false, true} {
				for _, path := range []string{"/v1/models", "/models"} {
					for _, userID := range []int64{11, 22, 11} {
						rec := request(userID, path, "", codex)
						var ids []string
						if codex {
							var response codexModelsResponseForTest
							require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &response))
							ids = codexModelSlugsForTest(response.Models)
						} else {
							var response gatewayModelsResponseForTest
							require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &response))
							ids = modelIDsForTest(response.Data)
						}
						require.Contains(t, ids, retained)
						if userID == 22 {
							require.Contains(t, ids, opus)
							require.Contains(t, ids, sonnet)
						} else {
							require.NotContains(t, ids, opus)
							require.NotContains(t, ids, sonnet)
						}
					}
				}
			}
			require.Equal(t, http.StatusNotFound, request(11, "/v1/models/"+opus, opus, false).Code)
			var retrieved claude.Model
			require.NoError(t, json.Unmarshal(request(22, "/v1/models/"+opus, opus, false).Body.Bytes(), &retrieved))
			require.Equal(t, opus, retrieved.ID)
			var upstreamCalls int
			router := gin.New()
			router.Use(func(c *gin.Context) {
				ctx := context.WithValue(c.Request.Context(), ctxkey.UserID, int64(11))
				c.Request = c.Request.WithContext(ctx)
				c.Set(string(middleware2.ContextKeyAPIKey), &service.APIKey{UserID: 11, Group: group})
			}, middleware2.RequireListedClaudeModel(h.IsListedClaudeModel))
			for _, path := range []string{"/v1/messages", "/messages/count_tokens", "/v1/chat/completions", "/responses"} {
				router.POST(path, func(c *gin.Context) { upstreamCalls++; c.Status(http.StatusNoContent) })
				for _, model := range []string{opus, "custom-unlisted", retained} {
					before := upstreamCalls
					req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"model":"`+model+`","max_tokens":1,"messages":[]}`))
					req.Header.Set("Content-Type", "application/json")
					rec := httptest.NewRecorder()
					router.ServeHTTP(rec, req)
					if model == retained {
						require.Equal(t, http.StatusNoContent, rec.Code)
						require.Equal(t, before+1, upstreamCalls)
					} else {
						require.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
						require.Equal(t, before, upstreamCalls)
					}
				}
			}
			for _, user := range []int64{11, 22} {
				ctx := context.WithValue(context.Background(), ctxkey.UserID, user)
				require.Equal(t, user == 22, h.IsListedClaudeModel(ctx, group, opus))
				require.True(t, h.IsListedClaudeModel(ctx, group, retained))
				require.False(t, h.IsListedClaudeModel(ctx, group, "custom-unlisted"))
			}
		})
	}
}
