package handler

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/pkg/tlsfingerprint"
	middleware2 "github.com/Wei-Shaw/sub2api/internal/server/middleware"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestCompatRelayMemberUnauthorizedIsNotAClient401(t *testing.T) {
	h := &GatewayHandler{}
	for name, write := range map[string]func(*gin.Context, *service.UpstreamFailoverError, bool){
		"responses": h.handleResponsesFailoverExhausted,
		"chat":      h.handleCCFailoverExhausted,
	} {
		t.Run(name, func(t *testing.T) {
			for _, stream := range []bool{false, true} {
				rec := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(rec)
				c.Request = httptest.NewRequest("POST", "/v1/"+name, nil)
				if stream {
					_, _ = c.Writer.Write([]byte("data: content\n\n"))
				}
				write(c, &service.UpstreamFailoverError{StatusCode: http.StatusUnauthorized,
					ResponseHeaders: http.Header{"Retry-After": []string{"30"}, "Www-Authenticate": []string{"Bearer"}},
					ResponseBody:    []byte("sensitive"), ClientMessage: "sensitive"}, stream)
				if stream {
					require.Equal(t, "data: content\n\n", rec.Body.String())
				} else {
					require.Equal(t, http.StatusBadGateway, rec.Code)
					require.Equal(t, "false", rec.Header().Get("X-Should-Retry"))
					require.Empty(t, rec.Header().Get("Retry-After"))
					require.Empty(t, rec.Header().Get("WWW-Authenticate"))
					require.NotContains(t, rec.Body.String(), "sensitive")
				}
			}
		})
	}
}

func TestGatewayModelsRelayProbeBypassesPinnedOpenAIModels(t *testing.T) {
	gin.SetMode(gin.TestMode)
	groupID := int64(77)
	group := &service.Group{
		ID:       groupID,
		Platform: service.PlatformOpenAI,
	}
	group.CodexModelsManifestConfig.Enabled = true
	apiKey := &service.APIKey{ID: 10, GroupID: &groupID, Group: group}
	// openAIGatewayService is intentionally nil: hitting pinnedOpenAIModels fails with 500,
	// whereas a relay probe must bypass external upstream discovery and return the local catalog.
	repo := &gatewayModelsAccountRepoStub{byGroup: map[int64][]service.Account{}}
	h := &GatewayHandler{gatewayService: service.NewGatewayService(
		repo, nil, nil, nil, nil, nil, nil, nil, nil,
		nil, nil, nil, nil, nil, nil,
		nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil,
	)}

	t.Run("relay_probe_returns_local_catalog", func(t *testing.T) {
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodGet, "/v1/models", nil)
		c.Request.Header.Set(service.RelayProbeHeader, "1")
		c.Set(string(middleware2.ContextKeyAPIKey), apiKey)

		h.Models(c)

		require.Equal(t, http.StatusOK, rec.Code)
		var payload struct {
			Data []json.RawMessage `json:"data"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &payload))
		require.NotNil(t, payload.Data)
	})

	t.Run("normal_client_still_uses_pinned_manifest", func(t *testing.T) {
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodGet, "/v1/models", nil)
		c.Set(string(middleware2.ContextKeyAPIKey), apiKey)

		h.Models(c)

		require.Equal(t, http.StatusInternalServerError, rec.Code)
	})
}

type geminiModelsRelayAccountRepoStub struct {
	service.AccountRepository
	account *service.Account
	holds   int
}

func (r *geminiModelsRelayAccountRepoStub) ListSchedulableByGroupIDAndPlatform(_ context.Context, _ int64, platform string) ([]service.Account, error) {
	if r.account == nil || r.account.Platform != platform {
		return nil, nil
	}
	return []service.Account{*r.account}, nil
}

func (r *geminiModelsRelayAccountRepoStub) ListSchedulableByPlatform(_ context.Context, platform string) ([]service.Account, error) {
	if r.account == nil || r.account.Platform != platform {
		return nil, nil
	}
	return []service.Account{*r.account}, nil
}

func (r *geminiModelsRelayAccountRepoStub) ListSchedulableByGroupIDAndPlatforms(_ context.Context, _ int64, platforms []string) ([]service.Account, error) {
	if r.account == nil {
		return nil, nil
	}
	for _, p := range platforms {
		if r.account.Platform == p {
			return []service.Account{*r.account}, nil
		}
	}
	return nil, nil
}

func (r *geminiModelsRelayAccountRepoStub) ListSchedulableByPlatforms(_ context.Context, platforms []string) ([]service.Account, error) {
	return r.ListSchedulableByGroupIDAndPlatforms(context.Background(), 0, platforms)
}

func (r *geminiModelsRelayAccountRepoStub) HoldRelayAuth(context.Context, *service.Account, string) (bool, error) {
	r.holds++
	return true, nil
}

func (r *geminiModelsRelayAccountRepoStub) RecordRelayProbe(context.Context, *service.Account, service.RelayAuthCheck, bool) (string, bool, error) {
	return "", false, nil
}

func (r *geminiModelsRelayAccountRepoStub) RecoverRelayAuth(context.Context, *service.Account, service.RelayAuthCheck) (bool, error) {
	return false, nil
}

type geminiModelsHTTPUpstreamStub struct {
	status  int
	headers http.Header
	body    string
}

func (u *geminiModelsHTTPUpstreamStub) Do(*http.Request, string, int64, int) (*http.Response, error) {
	return &http.Response{
		StatusCode: u.status,
		Header:     u.headers.Clone(),
		Body:       io.NopCloser(strings.NewReader(u.body)),
	}, nil
}

func (u *geminiModelsHTTPUpstreamStub) DoWithTLS(*http.Request, string, int64, int, *tlsfingerprint.Profile) (*http.Response, error) {
	return u.Do(nil, "", 0, 0)
}

func TestGeminiV1BetaModelsUnauthorizedHoldsRelayAndSanitizesResponse(t *testing.T) {
	gin.SetMode(gin.TestMode)
	groupID := int64(88)
	makeHandler := func(status int, hdrs http.Header, body string) (*GatewayHandler, *geminiModelsRelayAccountRepoStub) {
		acc := &service.Account{
			ID: 5, Platform: service.PlatformGemini, Type: service.AccountTypeAPIKey,
			Status: service.StatusActive, Schedulable: true,
			Credentials: map[string]any{"api_key": "relay-secret", "base_url": "https://region.example.com"},
			Extra:       map[string]any{"anytoken_relay_node_code": "jp-node", "anytoken_cluster_code": "GEM"},
		}
		repo := &geminiModelsRelayAccountRepoStub{account: acc}
		cfg := &config.Config{Security: config.SecurityConfig{URLAllowlist: config.URLAllowlistConfig{Enabled: false}}}
		rl := service.NewRateLimitService(repo, nil, cfg, nil, nil)
		up := &geminiModelsHTTPUpstreamStub{status: status, headers: hdrs, body: body}
		compat := service.NewGeminiMessagesCompatService(repo, nil, nil, nil, nil, rl, up, nil, cfg)
		return &GatewayHandler{geminiCompatService: compat}, repo
	}

	for _, tc := range []struct {
		name string
		call func(h *GatewayHandler, c *gin.Context)
	}{
		{
			name: "list_models_401_holds_and_sanitizes",
			call: func(h *GatewayHandler, c *gin.Context) {
				c.Request = httptest.NewRequest(http.MethodGet, "/v1beta/models", nil)
				h.GeminiV1BetaListModels(c)
			},
		},
		{
			name: "get_model_401_holds_and_sanitizes",
			call: func(h *GatewayHandler, c *gin.Context) {
				c.Request = httptest.NewRequest(http.MethodGet, "/v1beta/models/gemini-2.5-pro", nil)
				c.Params = gin.Params{{Key: "model", Value: "gemini-2.5-pro"}}
				h.GeminiV1BetaGetModel(c)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, repo := makeHandler(
				http.StatusUnauthorized,
				http.Header{"Www-Authenticate": []string{"Bearer error=invalid_token"}, "Retry-After": []string{"15"}},
				`{"error":{"message":"leaked relay token detail"}}`,
			)
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Set(string(middleware2.ContextKeyAPIKey), &service.APIKey{
				ID: 1, GroupID: &groupID, Group: &service.Group{ID: groupID, Platform: service.PlatformGemini},
			})
			tc.call(h, c)

			require.Equal(t, http.StatusBadGateway, rec.Code)
			require.Equal(t, "false", rec.Header().Get("X-Should-Retry"))
			require.Empty(t, rec.Header().Get("WWW-Authenticate"))
			require.Empty(t, rec.Header().Get("Retry-After"))
			require.NotContains(t, rec.Body.String(), "leaked relay token detail")
			require.Equal(t, 1, repo.holds, "managed Gemini relay 401 on models endpoint must hold relay")
		})
	}

	t.Run("managed_relay_401_with_insufficient_scope_still_holds_and_sanitizes", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			call func(h *GatewayHandler, c *gin.Context)
		}{
			{
				name: "list_models",
				call: func(h *GatewayHandler, c *gin.Context) {
					c.Request = httptest.NewRequest(http.MethodGet, "/v1beta/models", nil)
					h.GeminiV1BetaListModels(c)
				},
			},
			{
				name: "get_model",
				call: func(h *GatewayHandler, c *gin.Context) {
					c.Request = httptest.NewRequest(http.MethodGet, "/v1beta/models/gemini-2.5-pro", nil)
					c.Params = gin.Params{{Key: "model", Value: "gemini-2.5-pro"}}
					h.GeminiV1BetaGetModel(c)
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				h, repo := makeHandler(
					http.StatusUnauthorized,
					http.Header{"Www-Authenticate": []string{`Bearer error="insufficient_scope"`}},
					`{"error":{"message":"ACCESS_TOKEN_SCOPE_INSUFFICIENT"}}`,
				)
				rec := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(rec)
				c.Set(string(middleware2.ContextKeyAPIKey), &service.APIKey{
					ID: 1, GroupID: &groupID, Group: &service.Group{ID: groupID, Platform: service.PlatformGemini},
				})
				tc.call(h, c)

				require.Equal(t, http.StatusBadGateway, rec.Code)
				require.Equal(t, "false", rec.Header().Get("X-Should-Retry"))
				require.Empty(t, rec.Header().Get("WWW-Authenticate"))
				require.Empty(t, rec.Header().Get("Retry-After"))
				require.Equal(t, 1, repo.holds, "managed Gemini relay 401 must hold even with insufficient_scope payload")
			})
		}
	})

	t.Run("ordinary_account_401_with_insufficient_scope_still_falls_back_without_holding", func(t *testing.T) {
		acc := &service.Account{
			ID: 6, Platform: service.PlatformGemini, Type: service.AccountTypeAPIKey,
			Status: service.StatusActive, Schedulable: true,
			Credentials: map[string]any{"api_key": "direct-key", "base_url": "https://generativelanguage.googleapis.com"},
		}
		repo := &geminiModelsRelayAccountRepoStub{account: acc}
		cfg := &config.Config{Security: config.SecurityConfig{URLAllowlist: config.URLAllowlistConfig{Enabled: false}}}
		rl := service.NewRateLimitService(repo, nil, cfg, nil, nil)
		up := &geminiModelsHTTPUpstreamStub{
			status:  http.StatusUnauthorized,
			headers: http.Header{"Www-Authenticate": []string{`Bearer error="insufficient_scope"`}},
			body:    `{"error":{"message":"insufficient authentication scopes"}}`,
		}
		compat := service.NewGeminiMessagesCompatService(repo, nil, nil, nil, nil, rl, up, nil, cfg)
		h := &GatewayHandler{geminiCompatService: compat}

		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodGet, "/v1beta/models", nil)
		c.Set(string(middleware2.ContextKeyAPIKey), &service.APIKey{
			ID: 1, GroupID: &groupID, Group: &service.Group{ID: groupID, Platform: service.PlatformGemini},
		})
		h.GeminiV1BetaListModels(c)

		require.Equal(t, http.StatusOK, rec.Code)
		require.Zero(t, repo.holds)
	})
}

func TestAnthropicPoolModeManagedRelay401ExcludesAccountAtFailoverLoopBoundary(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("ANYTOKEN_BRIDGE_TOKEN", "test-bridge-token")
	relay := &service.Account{
		ID: 42, Platform: service.PlatformAnthropic, Type: service.AccountTypeAPIKey,
		Status: service.StatusActive, Schedulable: true,
		Credentials: map[string]any{
			"api_key":               "relay-secret",
			"base_url":              "https://region.example.com",
			"pool_mode":             true,
			"pool_mode_retry_count": 3,
		},
		Extra: map[string]any{
			"anytoken_relay_node_code": "jp-node",
			"anytoken_cluster_code":    "CLAUDE",
		},
	}
	repo := &geminiModelsRelayAccountRepoStub{account: relay}
	cfg := &config.Config{Security: config.SecurityConfig{URLAllowlist: config.URLAllowlistConfig{Enabled: false}}}
	rl := service.NewRateLimitService(repo, nil, cfg, nil, nil)
	up := &geminiModelsHTTPUpstreamStub{
		status:  http.StatusUnauthorized,
		headers: http.Header{"Www-Authenticate": []string{"Bearer"}},
		body:    `{"error":{"type":"authentication_error","message":"invalid key"}}`,
	}
	gw := service.NewGatewayService(
		repo, nil, nil, nil, nil, nil, nil, nil, cfg,
		nil, nil, nil, rl, nil, nil,
		up, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil,
	)

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	reqBody := []byte(`{"model":"claude-sonnet-4","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}`)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(string(reqBody)))
	parsed, parseErr := service.ParseGatewayRequest(service.NewRequestBodyRef(reqBody), service.PlatformAnthropic)
	require.NoError(t, parseErr)
	_, err := gw.Forward(c.Request.Context(), c, relay, parsed)
	var failoverErr *service.UpstreamFailoverError
	require.ErrorAs(t, err, &failoverErr)
	require.Equal(t, http.StatusUnauthorized, failoverErr.StatusCode)
	require.False(t, failoverErr.RetryableOnSameAccount)
	require.Equal(t, 1, repo.holds)

	state := NewFailoverState(3, false)
	action := state.HandleFailoverError(c.Request.Context(), &mockTempUnscheduler{}, relay.ID, relay.Platform, relay.GetPoolModeRetryCount(), failoverErr)
	require.Equal(t, FailoverContinue, action)
	require.Zero(t, state.SameAccountRetryCount[relay.ID], "failover loop must not retry managed relay on same account after 401")
	_, excluded := state.FailedAccountIDs[relay.ID]
	require.True(t, excluded, "failover loop must immediately exclude managed relay after 401")
	require.Equal(t, 1, state.SwitchCount, "failover loop must charge an account switch")
}
