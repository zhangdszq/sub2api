package admin

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

type enterprisePolicySettings struct {
	service.SettingRepository
	raw string
}

func (r *enterprisePolicySettings) GetValue(context.Context, string) (string, error) {
	if r.raw == "" {
		return "", service.ErrSettingNotFound
	}
	return r.raw, nil
}
func (r *enterprisePolicySettings) Set(_ context.Context, _ string, value string) error {
	r.raw = value
	return nil
}

func TestEnterpriseMessagesPolicyAdmin(t *testing.T) {
	repo := &enterprisePolicySettings{}
	h := SettingHandler{settingService: service.NewSettingService(repo, nil)}
	call := func(method, raw string, want int) string {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(method, "/settings/enterprise-messages-policy", strings.NewReader(raw))
		h.EnterpriseMessagesPolicy(c)
		require.Equal(t, want, w.Code)
		return gjson.Get(w.Body.String(), "data").Raw
	}
	orig := call("GET", "", 200)
	require.JSONEq(t, `{"blockFields":false,"fields":["shared_space_id","uid","version"],"limitBody":false,"maxMiB":5}`, orig)
	call("PUT", `{"maxMiB":1}`, 400)
	call("PUT", strings.Replace(orig, "version", "messages", 1), 400)
	call("PUT", strings.Replace(orig, "5", "33", 1), 400)
	require.Empty(t, repo.raw)
	update := `{"blockFields":true,"fields":["uid"],"limitBody":true,"maxMiB":6}`
	require.JSONEq(t, update, call("PUT", update, 200))
	require.JSONEq(t, update, call("GET", "", 200))
}
