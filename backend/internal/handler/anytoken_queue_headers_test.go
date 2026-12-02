package handler

import (
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/stretchr/testify/require"
	"net/http"
	"testing"
	"time"
)

func TestQueuedStreamsPreserveUpstreamHeaders(t *testing.T) {
	for _, path := range []string{"/v1/messages", "/v1/chat/completions"} {
		t.Run(path, func(t *testing.T) {
			cache := &helperConcurrencyCacheStub{accountSeq: []bool{false, true}}
			concurrency := service.NewConcurrencyService(cache)
			helper := NewConcurrencyHelper(concurrency, SSEPingFormatComment, time.Millisecond)
			c, rec := newHelperTestContext(http.MethodPost, path)
			started := false
			release, err := helper.waitForSlotWithPingTimeout(c, "account", 101, 2, 2*time.Second, true, &started, true)
			require.NoError(t, err)
			defer release()
			require.False(t, started)
			c.Header("Request-Id", "review-id")
			c.Header("Anthropic-Organization-Id", "org")
			c.Writer.WriteString("data: ok\n\n")
			require.Equal(t, "review-id", rec.Result().Header.Get("Request-Id"))
			require.Equal(t, "org", rec.Result().Header.Get("Anthropic-Organization-Id"))
			require.Equal(t, "data: ok\n\n", rec.Body.String())
		})
	}
}
