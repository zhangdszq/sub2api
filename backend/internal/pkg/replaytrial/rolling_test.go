package replaytrial

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestRollingVisibleText(t *testing.T) {
	r := &capture{input: []byte(`{"system":"hidden-system","messages":[{"role":"user","content":[{"type":"text","text":"question"},{"type":"tool_result","content":"hidden-tool"}]},{"role":"assistant","content":[{"type":"thinking","thinking":"hidden-reason"},{"type":"text","text":"prior answer"}]}]}`), Stream: true, output: []byte("data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"hidden-stream\"}}\n" + "data: {\"choices\":[{\"delta\":{\"content\":\"reply sk-abcd\"}}]}\n" + "data: {\"choices\":[{\"delta\":{\"content\":\"567890\"}}]}\n")}
	c, _ := extractConversation(r)
	require.Equal(t, []message{{"user", "question"}, {"assistant", "prior answer"}}, c.Messages)
	require.Contains(t, c.Reply, "reply")
	require.NotContains(t, c.Reply, "sk-")
	out, _ := json.Marshal(c)
	require.NotContains(t, string(out), "hidden")
}
func TestRollingRetentionAndSwitchFence(t *testing.T) {
	srv := miniredis.RunT(t)
	now := time.Now().Truncate(time.Millisecond)
	srv.SetTime(now)
	cli := redis.NewClient(&redis.Options{Addr: srv.Addr()})
	defer cli.Close()
	tr := newTestTrial(t)
	require.NoError(t, srv.Set("replay:mode", "generation-two"))
	r := &capture{Start: now.Add(-59 * time.Minute), generation: "generation-one", Trace: "trace", input: []byte(`{"input":"marker"}`)}
	require.NoError(t, tr.writeConversation(cli, r))
	require.Zero(t, tr.recorded.Load())
	r.generation = "generation-two"
	require.NoError(t, tr.writeConversation(cli, r))
	require.EqualValues(t, 1, tr.recorded.Load())
	ids, err := cli.ZRange(context.Background(), "replay:index", 0, -1).Result()
	require.NoError(t, err)
	require.Len(t, ids, 1)
	k := recordPrefix + ids[0]
	require.Equal(t, time.Minute, srv.TTL(k))
	require.NotContains(t, srv.HGet(k, "data"), "marker")
	srv.FastForward(61 * time.Second)
	srv.SetTime(now.Add(61 * time.Second))
	require.False(t, srv.Exists(k))
	require.NoError(t, tr.writeConversation(cli, r))
	require.EqualValues(t, 1, tr.recorded.Load())
	r.Start = now.Add(61 * time.Second)
	require.NoError(t, tr.writeConversation(cli, r))
	require.EqualValues(t, 2, tr.recorded.Load())
	require.EqualValues(t, 1, cli.ZCard(context.Background(), "replay:index").Val())
}
