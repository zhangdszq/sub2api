package replaytrial

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/json"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func newTestTrial(t *testing.T) *Trial {
	t.Helper()
	block, err := aes.NewCipher(make([]byte, 32))
	require.NoError(t, err)
	aead, err := cipher.NewGCMWithRandomNonce(block)
	require.NoError(t, err)
	now := time.Now()
	return &Trial{start: now.Add(-time.Minute), stop: now.Add(59 * time.Minute), prefix: "{replay-test}:", aead: aead, permits: make(chan struct{}, 2), queue: make(chan *capture, 2)}
}
func invoke(t *testing.T, tr *Trial, id string) (*httptest.ResponseRecorder, *gin.Context) {
	t.Helper()
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest("POST", "/v1/messages", nil)
	c.Request.Header.Set("Authorization", "Bearer never-record-this")
	finish := tr.Observe(c, []byte(`{"messages":[{"content":"request marker"}],"api_key":"private-request-marker","pictures":[{"type":"image","source":{"data":"private-image-marker"}}]}`), id, time.Now(), 7)
	c.Writer.Header().Set("Content-Type", "text/event-stream")
	ObserveForward(c, []byte(`{"system":"upstream marker","messages":[{"content":"request marker"}]}`))
	_, err := c.Writer.WriteString("data: {\"delta\":\" hello \"}\n\n")
	require.NoError(t, err)
	c.Writer.Flush()
	_, err = c.Writer.Write([]byte("data: [DONE]\n\n"))
	require.NoError(t, err)
	if finish != nil {
		finish()
	}
	return w, c
}
func TestAsyncSlowStoreAndOverload(t *testing.T) {
	tr := newTestTrial(t)
	unblock := make(chan struct{})
	started := make(chan struct{})
	tr.save = func(ctx context.Context, r *capture, body []byte) (bool, error) {
		if r.Trace == "first" {
			close(started)
			<-unblock
		}
		return true, nil
	}
	// Deliberately stall the consumer; all three requests still finish and flush.
	w, _ := invoke(t, tr, "first")
	require.True(t, w.Flushed)
	done := make(chan struct{})
	go func() {
		for range 2 {
			r := <-tr.queue
			tr.store(r)
			<-tr.permits
		}
		close(done)
	}()
	<-started
	invoke(t, tr, "second")
	w, _ = invoke(t, tr, "third")
	require.Contains(t, w.Body.String(), "[DONE]")
	require.EqualValues(t, 1, tr.busy.Load())
	close(unblock)
	<-done
	require.EqualValues(t, 2, tr.recorded.Load())
}
func TestExpiryBudgetCiphertextAndRedaction(t *testing.T) {
	tr := newTestTrial(t)
	srv := miniredis.RunT(t)
	srv.SetTime(time.Now())
	cli := redis.NewClient(&redis.Options{Addr: srv.Addr()})
	defer cli.Close()
	tr.save = tr.redisStore(cli)
	_, _ = invoke(t, tr, "abc")
	r := <-tr.queue
	r.upstreamID = "upstream-id"
	tr.store(r)
	require.EqualValues(t, 1, tr.recorded.Load())
	key := tr.prefix + "abc"
	raw, err := srv.Get(key)
	require.NoError(t, err)
	require.NotContains(t, raw, "request marker")
	clear, err := tr.aead.Open(nil, nil, []byte(raw), []byte(key))
	require.NoError(t, err)
	z, err := gzip.NewReader(bytes.NewReader(clear))
	require.NoError(t, err)
	data, err := io.ReadAll(z)
	require.NoError(t, err)
	assert := require.New(t)
	for _, v := range []string{"private-request-marker", "private-image-marker", "never-record-this"} {
		assert.NotContains(string(data), v)
	}
	assert.Contains(string(data), "request marker")
	assert.Contains(string(data), "upstream marker")
	assert.Contains(string(data), " hello ")
	var record map[string]any
	assert.NoError(json.Unmarshal(data, &record))
	assert.Equal(true, record["stream"])
	assert.InDelta(time.Hour.Seconds(), srv.TTL(key).Seconds(), 1)
	_ = srv.Set(tr.prefix+"budget", "1073741824")
	ok, err := tr.save(context.Background(), &capture{Trace: "overflow", Start: time.Now()}, []byte("x"))
	assert.NoError(err)
	assert.False(ok)
	assert.False(srv.Exists(tr.prefix + "overflow"))
	srv.FastForward(time.Hour + time.Second)
	assert.False(srv.Exists(key))
}
func TestWindowAndTruncation(t *testing.T) {
	tr := newTestTrial(t)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest("POST", "/v1/messages", nil)
	require.Nil(t, tr.Observe(c, nil, "past", tr.start.Add(-1), 1))
	tr.stop = time.Now().Add(-time.Second)
	require.False(t, tr.Active())
	tr.stop = time.Now().Add(time.Minute)
	finish := tr.Observe(c, make([]byte, bodyLimit+1), "one", time.Now(), 2)
	n, err := c.Writer.WriteString(strings.Repeat("x", replyLimit+11))
	require.NoError(t, err)
	require.Equal(t, replyLimit+11, n)
	finish()
	r := <-tr.queue
	require.True(t, r.Partial)
	require.Len(t, r.output, replyLimit)
	require.Nil(t, r.input)
}

func BenchmarkRequestHandoff(b *testing.B) {
	gin.SetMode(gin.ReleaseMode)
	payload := bytes.Repeat([]byte("x"), 256<<10)
	for _, active := range []bool{false, true} {
		name := "off"
		if active {
			name = "on"
		}
		b.Run(name, func(b *testing.B) {
			now := time.Now()
			var tr *Trial
			if active {
				tr = &Trial{start: now.Add(-time.Minute), stop: now.Add(time.Hour), permits: make(chan struct{}, 1), queue: make(chan *capture, 1)}
			}
			b.ReportAllocs()
			for b.Loop() {
				c, _ := gin.CreateTestContext(httptest.NewRecorder())
				c.Request = httptest.NewRequest("POST", "/v1/messages", nil)
				var end func()
				if tr.Active() {
					end = tr.Observe(c, payload, "bench", time.Now(), 1)
				}
				_, _ = c.Writer.WriteString("data: [DONE]\n\n")
				if end != nil {
					end()
					<-tr.queue
					<-tr.permits
				}
			}
		})
	}
}
