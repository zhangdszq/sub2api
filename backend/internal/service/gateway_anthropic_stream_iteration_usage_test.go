package service

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestAnthropicCompactionStreamBilling(t *testing.T) {
	const compact = `{"type":"compaction","input_tokens":144,"output_tokens":276,"cache_read_input_tokens":100,"cache_creation_input_tokens":30,"cache_creation":{"ephemeral_5m_input_tokens":10,"ephemeral_1h_input_tokens":20}}`
	const message = `{"type":"message","input_tokens":23,"output_tokens":4,"cache_read_input_tokens":7,"cache_creation_input_tokens":3,"cache_creation":{"ephemeral_5m_input_tokens":2,"ephemeral_1h_input_tokens":1}}`
	ordinary := `{"input_tokens":23,"output_tokens":1}`
	compactOnly := `{"input_tokens":0,"output_tokens":0,"iterations":[` + compact + `]}`
	mixed := `{"input_tokens":23,"output_tokens":4,"iterations":[` + compact + "," + message + `]}`
	start := func(usage string) string {
		return `{"type":"message_start","message":{"id":"msg_test","type":"message","role":"assistant","model":"model","content":[],"stop_reason":null,"stop_sequence":null,"usage":` + usage + "}}"
	}
	delta := func(usage string) string {
		return `{"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":` + usage + "}"
	}
	const stop = `{"type":"message_stop"}`
	const compactStop = `{"type":"message_delta","delta":{"stop_reason":"compaction","stop_sequence":null},"usage":`

	for _, tt := range []struct {
		name        string
		events      []string
		interrupted bool
		tokens      [6]int // input, output, cache read, cache write, 5m, 1h
	}{
		{
			"on demand compaction",
			[]string{start(`{"input_tokens":0,"output_tokens":0}`), `{"type":"content_block_start","index":0,"content_block":{"type":"compaction","content":"Summary","signature":"test"}}`,
				`{"type":"content_block_stop","index":0}`, compactStop + compactOnly + "}", stop},
			false, [6]int{144, 276, 100, 30, 10, 20},
		},
		{
			"repeated cumulative iterations and partial final delta",
			[]string{start(ordinary), delta(mixed), delta(mixed), delta(`{"output_tokens":8,"cache_read_input_tokens":11}`), stop},
			false, [6]int{167, 284, 111, 33, 12, 21},
		},
		{
			"start snapshot retained when upstream ends early",
			[]string{start(mixed), delta(`{"output_tokens":9}`)},
			true, [6]int{167, 285, 107, 33, 12, 21},
		},
		{
			"incomplete iteration uses observed top-level counts",
			[]string{start(mixed), delta(`{"output_tokens":10,"iterations":[{"type":"compaction","input_tokens":144}]}`), stop},
			false, [6]int{167, 286, 107, 33, 12, 21},
		},
		{
			"new full snapshot replaces older cache and clears counts",
			[]string{start(mixed), delta(`{"output_tokens":0,"iterations":[{"type":"compaction","input_tokens":0,"output_tokens":0}]}`), stop},
			false, [6]int{},
		},
	} {
		for _, native := range []bool{false, true} {
			path := "gateway"
			if native {
				path = "protocol passthrough"
			}
			t.Run(tt.name+"/"+path, func(t *testing.T) {
				ctx, c, recorder := protocolResponseContext(t)
				if !native {
					ctx = context.Background()
					c.Request = c.Request.WithContext(ctx)
				}
				var wire strings.Builder
				for _, event := range tt.events {
					wire.WriteString("event: " + gjson.Get(event, "type").String() + "\ndata: " + event + "\n\n")
				}
				resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(wire.String()))}
				service := &GatewayService{cfg: &config.Config{}, rateLimitService: &RateLimitService{}}
				result, err := service.handleStreamingResponse(ctx, resp, c, &Account{ID: 1}, time.Now(), "model", "model", false)
				if tt.interrupted {
					require.ErrorContains(t, err, "missing terminal event")
				} else {
					require.NoError(t, err)
				}
				require.NotNil(t, result)
				usage := result.usage
				require.Equal(t, tt.tokens, [6]int{usage.InputTokens, usage.OutputTokens, usage.CacheReadInputTokens, usage.CacheCreationInputTokens, usage.CacheCreation5mTokens, usage.CacheCreation1hTokens})
				require.Equal(t, wire.String(), recorder.Body.String())
			})
		}
	}
}
