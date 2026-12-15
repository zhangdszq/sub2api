package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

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
