//go:build unit

package middleware

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestAPIKeyAuthVerifiesClaudeInjectionRelayMode(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const secret = "test-relay-shared-secret"
	t.Setenv("ANYTOKEN_BRIDGE_TOKEN", secret)
	user := &service.User{ID: 7, Role: service.RoleUser, Status: service.StatusActive, Balance: 10, Concurrency: 3}
	group := &service.Group{ID: 101, Name: "relay", Status: service.StatusActive, Platform: service.PlatformAnthropic, Hydrated: true}
	apiKey := &service.APIKey{ID: 100, UserID: user.ID, Key: "test-key", Status: service.StatusActive, User: user, Group: group, GroupID: &group.ID}
	repo := &stubApiKeyRepo{getByKey: func(context.Context, string) (*service.APIKey, error) { return apiKey, nil }}
	cfg := &config.Config{RunMode: config.RunModeSimple}
	apiKeys := service.NewAPIKeyService(repo, nil, nil, nil, nil, nil, cfg)
	for _, tc := range []struct {
		name, mode string
		want       int
	}{
		{"valid full", "FULL", http.StatusOK},
		{"valid micro", "MICRO", http.StatusOK},
		{"absent", "", http.StatusOK},
		{"forged", "FULL", http.StatusForbidden},
		{"expired", "FULL", http.StatusForbidden},
		{"wrong secret", "FULL", http.StatusForbidden},
		{"raw mode only", "FULL", http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			router := gin.New()
			router.Use(gin.HandlerFunc(NewAPIKeyAuthMiddleware(apiKeys, nil, cfg)))
			router.POST("/v1/messages", func(c *gin.Context) {
				called = true
				mode, ok := service.TrustedClaudeInjectionModeFromContext(c.Request.Context())
				require.Equal(t, tc.mode != "", ok)
				if ok {
					require.Equal(t, tc.mode, mode)
				}
				require.False(t, service.HasClaudeInjectionRelayHeaders(c.Request.Header))
				c.Status(http.StatusOK)
			})
			req := httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
			req.Header.Set("x-api-key", apiKey.Key)
			if tc.name != "absent" {
				at := time.Now()
				if tc.name == "expired" {
					at = at.Add(-3 * time.Minute)
				}
				timestamp := strconv.FormatInt(at.Unix(), 10)
				signingSecret := secret
				if tc.name == "wrong secret" {
					signingSecret = "other-node-secret"
				}
				mac := hmac.New(sha256.New, []byte(signingSecret))
				_, _ = mac.Write([]byte("anytoken-claude-injection-v1\n" + tc.mode + "\n" + timestamp + "\n/v1/messages"))
				signature := hex.EncodeToString(mac.Sum(nil))
				if tc.name == "forged" {
					signature = "forged"
				}
				req.Header.Set(service.AnyTokenClaudeInjectionModeHeader, tc.mode)
				if tc.name != "raw mode only" {
					req.Header.Set(service.AnyTokenClaudeInjectionTimestampHeader, timestamp)
					req.Header.Set(service.AnyTokenClaudeInjectionSignatureHeader, signature)
				}
			}
			w := httptest.NewRecorder()
			router.ServeHTTP(w, req)
			require.Equal(t, tc.want, w.Code)
			require.Equal(t, tc.want == http.StatusOK, called)
			require.False(t, service.HasClaudeInjectionRelayHeaders(req.Header))
			if tc.want != http.StatusOK {
				require.Contains(t, w.Body.String(), "CLAUDE_INJECTION_RELAY_INVALID")
			}
		})
	}
}
