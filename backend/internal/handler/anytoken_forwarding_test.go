//go:build unit

package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestManagedChannelExhaustedBeforeRules(t *testing.T) {
	a := &service.Account{Name: "AT-CHANNEL-a", Type: service.AccountTypeAPIKey, Platform: service.PlatformOpenAI, Extra: map[string]any{"anytoken_forwarding": map[string]any{"upstreamErrors": false}}}
	for _, stream := range []bool{true, false} {
		for _, anthropic := range []bool{true, false} {
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Request = httptest.NewRequest("POST", "/v1/responses", nil)
			h := newBodyLimitPassthroughHandler(t, newBodyLimitPassthroughRule(http.StatusBadRequest, "private rule"))
			raw := bodyLimitFailoverTestError()
			failure := raw.ForChannel(a)
			require.Nil(t, raw.ChannelFailure)
			require.Equal(t, raw.ResponseBody, failure.ResponseBody)
			if anthropic {
				h.handleAnthropicFailoverExhausted(c, failure, stream)
			} else {
				h.handleFailoverExhausted(c, failure, stream)
			}
			require.NotContains(t, rec.Body.String(), "private rule")
			require.NotContains(t, rec.Body.String(), "must-not-leak")
			require.Contains(t, rec.Body.String(), "Upstream request failed")
		}
	}
}
