package middleware

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/pkg/httputil"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestClaudeAdvisorAdmission(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const main = "claude-sonnet-5-5"
	const advisor = "claude-fable-5-1"
	const req = `{"model":"claude-sonnet-5-5","tools":[{"type":"advisor_20260301","name":"advisor","model":"claude-fable-5-1"}],"messages":[{"role":"user","content":"unchanged"}]}`
	const custom = `{"model":"claude-sonnet-5-5","tools":[{"name":"advisor","input_schema":{"type":"object","properties":{"note":{"default":"advisor_20260301"}}}}]}`
	for _, tc := range []struct {
		name, platform, path, body string
		groupAllowed, listed       bool
		want                       int
	}{
		{"group denies", service.PlatformAnthropic, "/v1/messages", req, false, true, 404},
		{"catalog denies", service.PlatformAnthropic, "/v1/messages/count_tokens", req, true, false, 404},
		{"root alias", service.PlatformAnthropic, "/messages/count_tokens", req, false, true, 404},
		{"composite catalog denies", service.PlatformComposite, "/v1/messages", req, true, false, 404},
		{"allowed", service.PlatformAnthropic, "/v1/messages", req, true, true, 200},
		{"allowed count", service.PlatformComposite, "/v1/messages/count_tokens", req, true, true, 200},
		{"custom tool", service.PlatformAnthropic, "/v1/messages", custom, false, false, 200},
		{"other advisor unchanged", service.PlatformAnthropic, "/v1/messages", strings.Replace(req, advisor, "claude-opus-5-5", 1), false, false, 200},
		{"other protocol", service.PlatformAnthropic, "/v1/chat/completions", req, false, false, 200},
		{"other platform", service.PlatformOpenAI, "/v1/messages", req, false, false, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := allowlistAPIKey(true, main)
			key.Group.Platform = tc.platform
			if tc.groupAllowed {
				key.Group.ModelAllowlist.Models = append(key.Group.ModelAllowlist.Models, advisor)
			}
			router := gin.New()
			router.Use(func(c *gin.Context) { c.Set(string(ContextKeyAPIKey), key); c.Next() })
			router.Use(GroupModelAllowlist())
			var checked []string
			router.Use(RequireListedClaudeModel(func(ctx context.Context, g *service.Group, model string) bool {
				checked = append(checked, model)
				return model == main || (model == advisor && tc.listed)
			}))
			called := false
			router.POST(tc.path, func(c *gin.Context) {
				called = true
				body, err := httputil.ReadRequestBodyWithPrealloc(c.Request)
				require.NoError(t, err)
				require.Equal(t, tc.body, string(body))
				c.Status(http.StatusOK)
			})
			rec := doJSON(t, router, http.MethodPost, tc.path, tc.body)
			require.Equal(t, tc.want, rec.Code)
			require.Equal(t, tc.want == 200, called)
			if tc.groupAllowed {
				require.Equal(t, []string{main, advisor}, checked)
			}
		})
	}
}
