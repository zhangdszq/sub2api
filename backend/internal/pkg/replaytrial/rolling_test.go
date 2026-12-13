package replaytrial

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestSLSModeKeepsCiphertextAndHonorsSwitch(t *testing.T) {
	for _, mode := range []string{"shadow", "primary"} {
		t.Run(mode, func(t *testing.T) {
			srv := miniredis.RunT(t)
			client := redis.NewClient(&redis.Options{Addr: srv.Addr()})
			defer client.Close()
			tr := newTestTrial(t)
			tr.slsMode = mode
			var written map[string]string
			tr.putReplay = func(_ time.Time, fields map[string]string) error { written = fields; return nil }
			r := &capture{Start: time.Now(), generation: "old", Trace: "sls-test", input: []byte(`{"input":"visible-test"}`)}
			require.NoError(t, srv.Set("replay:mode", "current"))
			require.NoError(t, tr.writeConversation(client, r))
			require.Nil(t, written)
			r.generation = "current"
			require.NoError(t, tr.writeConversation(client, r))
			require.Equal(t, "sls-test", written["trace_id"])
			require.NotContains(t, written["meta"], "visible-test")
			sealed, err := base64.StdEncoding.DecodeString(written["data"])
			require.NoError(t, err)
			id := recordPrefix + written["replay_id"]
			compressed, err := tr.aead.Open(nil, nil, sealed, []byte(id))
			require.NoError(t, err)
			gz, err := gzip.NewReader(bytes.NewReader(compressed))
			require.NoError(t, err)
			body, err := io.ReadAll(gz)
			require.NoError(t, err)
			require.NoError(t, gz.Close())
			require.Contains(t, string(body), "visible-test")
			require.Equal(t, mode == "shadow", srv.Exists(id))
		})
	}
}

func TestRollingVisibleText(t *testing.T) {
	r := &capture{input: []byte(`{"system":"hidden-system","messages":[{"role":"user","content":[{"type":"text","text":"question"},{"type":"tool_result","content":"hidden-tool"}]},{"role":"assistant","content":[{"type":"thinking","thinking":"hidden-reason"},{"type":"text","text":"prior answer"}]}]}`), Stream: true, output: []byte("data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"hidden-stream\"}}\n" + "data: {\"choices\":[{\"delta\":{\"content\":\"reply sk-abcd\"}}]}\n" + "data: {\"choices\":[{\"delta\":{\"content\":\"567890\"}}]}\n")}
	c, _ := extractConversation(r)
	require.Equal(t, []message{{"user", "question"}, {"assistant", "prior answer"}}, c.Messages)
	require.Contains(t, c.Reply, "reply")
	require.NotContains(t, c.Reply, "sk-")
	out, _ := json.Marshal(c)
	require.NotContains(t, string(out), "hidden")
}

func TestRollingKeepsLargeVisibleTextAndMarksOversize(t *testing.T) {
	large := strings.Repeat("abc中文", 40000)
	input, err := json.Marshal(map[string]any{"messages": []any{map[string]any{"role": "user", "content": large}}})
	require.NoError(t, err)
	c, _ := extractConversation(&capture{input: input})
	require.False(t, c.Partial)
	require.Equal(t, large, c.Messages[0].Text)

	oversize := strings.Repeat("中", bodyLimit/3+1)
	input, err = json.Marshal(map[string]any{"messages": []any{map[string]any{"role": "user", "content": oversize}}})
	require.NoError(t, err)
	c, _ = extractConversation(&capture{input: input})
	require.True(t, c.Partial)
	require.Contains(t, c.Reasons, "request_text_limit")
	require.LessOrEqual(t, len(c.Messages[0].Text), bodyLimit)
	require.True(t, strings.HasPrefix(oversize, c.Messages[0].Text))

	c, _ = extractConversation(&capture{Interrupted: true, Partial: true})
	require.True(t, c.Partial)
	require.Contains(t, c.Reasons, "request_unavailable")
	require.Contains(t, c.Reasons, "response_interrupted")
}

func TestRollingStopsAtFirstTextCut(t *testing.T) {
	// Nested JSON is re-encoded by the scrubber, expanding each '<' to
	// six bytes. The captured body itself stays well under the input limit.
	for _, remaining := range []int{0, 1, 2} {
		n := bodyLimit - remaining - len(`[""]`)
		first := `["` + strings.Repeat("<", n/6) + strings.Repeat("x", n%6) + `"]`
		raw := `{"messages":[{"role":"user","content":` + strconv.Quote(first)
		c, _ := extractConversation(&capture{input: []byte(raw + `}]}`)})
		require.False(t, c.Partial)
		require.Len(t, c.Messages, 1)
		require.Len(t, c.Messages[0].Text, bodyLimit-remaining)
		input := raw + `}` + strings.Repeat(`,{"role":"assistant","content":"中"}`, 5) + `],"prompt":"x"}`
		require.Less(t, len(input), bodyLimit)
		c, _ = extractConversation(&capture{input: []byte(input), output: []byte(`{"content":[{"type":"text","text":"ok"}]}`)})
		require.True(t, c.Partial)
		require.Equal(t, []string{"request_text_limit"}, c.Reasons)
		require.Len(t, c.Messages, 1)
		require.Equal(t, "ok", c.Reply)
	}
}

func TestRollingMessageLimitOnlyWhenOmittingMessages(t *testing.T) {
	for _, count := range []int{128, 130} {
		input := `{"messages":[` + strings.TrimSuffix(strings.Repeat(`{"role":"user","content":"x"},`, count), ",") + `]}`
		c, _ := extractConversation(&capture{input: []byte(input)})
		require.Len(t, c.Messages, 128)
		require.Equal(t, count > 128, c.Partial)
		if c.Partial {
			require.Equal(t, []string{"message_limit"}, c.Reasons)
		}
	}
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
