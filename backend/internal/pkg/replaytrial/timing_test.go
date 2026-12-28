package replaytrial

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestRollingTimingIncludesRetriesButSingleAttemptUsesOnlyLastPOST(t *testing.T) {
	tr := newTestTrial(t)
	tr.rolling = true
	generation := "on"
	tr.generation.Store(&generation)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest("POST", "/v1/messages", nil)
	require.Nil(t, BeginUpstream(c.Request))
	finish := tr.Observe(c, nil, "trace", time.Now().Add(-time.Second), 1)
	require.NotNil(t, finish)
	first := BeginUpstream(c.Request)
	req := c.Request.WithContext(context.WithoutCancel(c.Request.Context()))
	last := BeginUpstream(req)
	clock := req.Context().Value(timingKey{}).(*attemptClock)
	first()
	require.Zero(t, clock.last.Load().Load())
	time.Sleep(5 * time.Millisecond)
	last()
	measured := clock.last.Load().Load()
	require.GreaterOrEqual(t, measured, int64(5))
	last()
	require.Nil(t, BeginUpstream(httptest.NewRequestWithContext(req.Context(), "GET", "/probe", nil)))
	finish()
	r := <-tr.queue
	require.Equal(t, measured, r.upstreamMs)
	require.GreaterOrEqual(t, r.totalMs, measured+1000)
	srv := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: srv.Addr()})
	defer client.Close()
	require.NoError(t, srv.Set("replay:mode", generation))
	tr.slsMode = "primary"
	var meta recordMeta
	tr.putReplay = func(_ time.Time, fields map[string]string) error {
		return json.Unmarshal([]byte(fields["meta"]), &meta)
	}
	require.NoError(t, tr.writeConversation(client, r))
	require.Equal(t, r.totalMs, meta.TotalMs)
	require.Equal(t, measured, meta.UpstreamMs)
}

func TestRollingTimingWithoutUpstream(t *testing.T) {
	tr := newTestTrial(t)
	tr.rolling = true
	generation := "on"
	tr.generation.Store(&generation)
	invoke(t, tr, "local")
	r := <-tr.queue
	require.Zero(t, r.upstreamMs)
	require.Positive(t, r.totalMs)
}
