package middleware

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

type policyReader struct {
	service.SettingRepository
	policy service.EnterpriseMessagesPolicy
}

func (p policyReader) GetValue(context.Context, string) (string, error) {
	b, e := json.Marshal(p.policy)
	return string(b), e
}

func TestEnterpriseMessagesPolicyBeforeRewrite(t *testing.T) {
	p := service.EnterpriseMessagesPolicy{MaxMiB: 5, BlockFields: true, LimitBody: true, Fields: []string{"uid", "shared_space_id", "version"}}
	exact := cleanedEnterpriseBody + strings.Repeat(" ", (5<<20)-len(cleanedEnterpriseBody))
	for _, tc := range []struct {
		body     string
		personal bool
		status   int
	}{
		{cleanedEnterpriseBody, false, 200}, {enterpriseBody, true, 200}, {enterpriseBody, false, 400},
		{`{"u\u0069d":"","messages":[]}`, false, 400}, {`{"version":null}`, false, 400},
		{`{"shared_space_id":"PRIVATE"}`, false, 400}, {`{"stop":"END","max_completion_tokens":20}`, false, 200},
		{exact, false, 200}, {exact + " ", false, 413}, {exact + " ", true, 200},
	} {
		r := gin.New()
		key := &service.APIKey{ID: 11, UserID: 1, User: &service.User{ID: 1, RestrictPublicGroups: !tc.personal, Email: "org-one@enterprise.anytoken.internal"}}
		r.Use(func(c *gin.Context) { c.Set(string(ContextKeyAPIKey), key) }, RejectConflictingRequestFields(), EnterpriseMessagesCompatibility(service.NewSettingService(policyReader{policy: p}, nil)))
		forwarded := 0
		r.POST("/v1/messages", func(c *gin.Context) { forwarded++; c.Status(200) })
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/v1/messages?beta=true", strings.NewReader(tc.body))
		req.ContentLength = -1
		r.ServeHTTP(rec, req)
		require.Equal(t, tc.status, rec.Code)
		require.Equal(t, tc.status == 200, forwarded == 1)
		require.NotContains(t, rec.Body.String(), "PRIVATE")
	}
}
