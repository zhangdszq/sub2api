package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	"github.com/Wei-Shaw/sub2api/internal/server/middleware"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

const missingHistorySignature = `{"model":"claude-haiku-5-5","max_tokens":4,"stream":true,"messages":[{"role":"assistant","content":[{"type":"thinking","thinking":"hidden"},{"type":"text","text":"answer"}]},{"role":"user","content":"continue"}]}`

func TestEnterpriseThinkingPreflightScope(t *testing.T) {
	for _, tc := range []string{"messages", "count_tokens", "default", "other enterprise", "personal", "owner mismatch", "missing auth", "wrong auth", "wrong path", "foreign group", "other model", "fallback", "invalid fallback", "disabled", "signature disabled"} {
		t.Run(tc, func(t *testing.T) {
			h, key, repo := enterpriseAliasFixture()
			h.cfg.Gateway.EnterpriseThinkingPreflightUserIDs = []int64{42}
			c, rec := nativeProtocolHandlerContext(t, tc != "missing auth")
			src := missingHistorySignature

			switch tc {
			case "count_tokens":
				c.Request.URL.Path += "/count_tokens"

			case "default":
				h.cfg.Gateway.EnterpriseThinkingPreflightUserIDs = nil
			case "other enterprise":
				h.cfg.Gateway.EnterpriseThinkingPreflightUserIDs = []int64{41}
			case "personal":
				key.User.RestrictPublicGroups = false
			case "owner mismatch":
				key.User.ID = 64
			case "wrong auth":
				c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), ctxkey.UserID, int64(12)))
			case "wrong path":
				c.Request.URL.Path = "/v1/chat/completions"
			case "foreign group":
				key.Group.Platform = service.PlatformGemini
			case "other model":
				src = strings.Replace(src, "claude-haiku-5-5", "non-native", 1)
			case "fallback":
				g := int64(7)
				key.Group.FallbackGroupID = &g
			case "invalid fallback":
				g := int64(7)
				key.Group.FallbackGroupIDOnInvalidRequest = &g
			case "disabled":
				repo.values[service.SettingKeyRectifierSettings] = `{"enabled":false,"thinking_signature_enabled":true}`
			case "signature disabled":
				repo.values[service.SettingKeyRectifierSettings] = `{"enabled":true,"thinking_signature_enabled":false}`
			}
			p, err := service.ParseGatewayRequest(service.NewRequestBodyRef([]byte(src)), service.PlatformAnthropic)
			require.NoError(t, err)
			changed, err := h.preflightEnterpriseThinking(c, key, p, zap.NewNop())
			require.NoError(t, err)
			require.Equal(t, tc == "messages" || tc == "count_tokens", changed)
			require.Empty(t, rec.Body.String())
			require.True(t, p.Stream)
			require.Equal(t, 4, p.MaxTokens)
			if tc == "messages" || tc == "count_tokens" {
				require.Equal(t, strings.Replace(src, `{"type":"thinking","thinking":"hidden"},`, "", 1), string(p.Body.Bytes()))
			} else {
				require.Equal(t, src, string(p.Body.Bytes()))
			}
		})
	}
}

func TestEnterpriseThinkingPreflightRejectBeforeDispatch(t *testing.T) {
	h, key, _ := enterpriseAliasFixture()
	h.cfg.Gateway.EnterpriseThinkingPreflightUserIDs = []int64{42}
	router := gin.New()
	router.Use(middleware.ClientRequestID(), func(c *gin.Context) {
		c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), ctxkey.UserID, key.UserID))
		c.Set(string(middleware.ContextKeyAPIKey), key)
		c.Set(string(middleware.ContextKeyUser), middleware.AuthSubject{UserID: key.UserID, Concurrency: 1})
	})
	router.POST("/v1/messages", h.Messages)
	router.POST("/v1/messages/count_tokens", h.CountTokens)
	for _, path := range []string{"/v1/messages", "/v1/messages/count_tokens"} {
		rec := httptest.NewRecorder()
		body := strings.Replace(missingHistorySignature, `{"type":"text","text":"answer"}`, `{"type":"tool_use","id":"t","name":"f","input":{}}`, 1)
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)))
		require.Equal(t, 400, rec.Code)
		require.Equal(t, "false", rec.Header().Get("X-Should-Retry"))
		require.Contains(t, rec.Body.String(), "messages.0.content.0")
		require.NotContains(t, rec.Body.String(), "hidden")
	}
}
