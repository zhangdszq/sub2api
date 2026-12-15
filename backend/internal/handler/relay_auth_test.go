package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"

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
