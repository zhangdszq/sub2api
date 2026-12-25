package service

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

func TestMessagesSignedSearchContinuation(t *testing.T) {
	enableDirectSearchTest(t)
	// The first tool call was direct. Its result, signature and the entire
	// preceding history must survive both the generation and count paths.
	const history = `[{"role":"user","content":"Find an example."},
		{"role":"assistant","content":[
			{"type":"thinking","thinking":"plan","signature":"opaque+/=="},
			{"type":"server_tool_use","name":"web_search","id":"srv_1","input":{"query":"example"},"caller":{"type":"direct"}},
			{"type":"web_search_tool_result","tool_use_id":"srv_1","content":[{"type":"web_search_result","url":"https://example.org","title":"Example","encrypted_content":"opaque-data"}]},
			{"type":"text","text":"Found."}]},
		{"role":"user","content":"Summarize."}]`
	for _, version := range []string{"web_search_20260209", "web_search_20260318"} {
		raw := []byte(`{"model":"claude-sonnet-5-5","tools":[{"type":"` + version + `","name":"web_search"}],"messages":` + history + `}`)
		for _, count := range []bool{true, false} {
			if !count {
				var err error
				raw, err = sjson.SetBytes(raw, "max_tokens", 512)
				require.NoError(t, err)
			}
			wire, header := captureDirectSearchEgress(t, raw, count, dualAnchorIdentity{35, 2, 48})
			require.Equal(t, "direct", header)
			require.Equal(t, `["direct"]`, gjson.GetBytes(wire, "tools.0.allowed_callers").Raw)
			require.JSONEq(t, history, gjson.GetBytes(wire, "messages").Raw)
		}
	}
}

func TestMessagesStreamBoundary(t *testing.T) {
	const start = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":7}}}\n\n"
	const usage = "event: message_delta\ndata: {\"type\":\"message_delta\",\ndata: \"usage\":{\"output_tokens\":17}}\n"
	const truncated = "event: message_delta\ndata: {\"type\":\"message_delta\",\ndata: \"usage\":{\"output_tokens\":17\n"
	const ping = "event: ping\ndata:\ndata:  \n\n"
	for _, mode := range []string{"native", "compat", "passthrough"} {
		for _, tc := range []struct {
			name, stream, end, wantErr string
			output                     int
		}{
			{"empty stop", ping + "event: message_stop\n\n", "", "", 0},
			{"empty stop data", ping + "event: message_stop\ndata:\n\n", "", "", 0},
			{"complete usage", start + usage, "", "missing terminal event", 17},
			{"truncated usage", start + truncated, "", "missing terminal event", 0},
			{"complete reset", start + usage, "reset", "stream read error", 17},
			{"truncated reset", start + truncated, "reset", "stream read error", 0},
			{"complete timeout", start + usage, "timeout", "stream data interval timeout", 17},
			{"truncated timeout", start + truncated, "timeout", "stream data interval timeout", 0},
			{"nested refusal", start + "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"content_block\":{\"input\":\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"refusal\"}}\ndata: }}\n\n", "", "missing terminal event", 0},
			{"stop reset", start + "event: message_stop\n", "reset", "", 0},
		} {
			// Compat has not emitted the unterminated stop header to the client.
			if mode == "compat" && tc.name == "stop reset" {
				tc.wantErr = "stream read error"
			}
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				ctx, c, rec := protocolResponseContext(t)
				t.Parallel()
				if mode != "native" {
					ctx = context.Background()
					c.Request = c.Request.WithContext(ctx)
				}
				svc := newStreamingResponseTestGatewayService()
				resp := protocolFixtureResponse(200, "text/event-stream", tc.stream)
				switch tc.end {
				case "reset":
					resp.Body = io.NopCloser(io.MultiReader(resp.Body, iotest.ErrReader(io.ErrUnexpectedEOF)))
				case "timeout":
					svc.cfg.Gateway.StreamDataIntervalTimeout = 1
					pr, pw := io.Pipe()
					defer pr.Close()
					defer pw.Close()
					resp.Body = io.NopCloser(io.MultiReader(resp.Body, pr))
				}
				var r *streamingResult
				var err error
				if mode == "passthrough" {
					r, err = svc.handleStreamingResponseAnthropicAPIKeyPassthrough(ctx, resp, c, &Account{ID: 1}, time.Now(), "model")
				} else {
					r, err = svc.handleStreamingResponse(ctx, resp, c, &Account{ID: 1}, time.Now(), "model", "model", false)
				}
				if tc.wantErr == "" {
					require.NoError(t, err)
					require.NotContains(t, rec.Body.String(), "stream_read_error")
				} else {
					require.ErrorContains(t, err, tc.wantErr)
				}
				require.NotNil(t, r)
				if strings.HasPrefix(tc.stream, ping) {
					require.Nil(t, r.firstTokenMs)
				} else {
					require.Equal(t, 7, r.usage.InputTokens)
				}
				require.Equal(t, tc.output, r.usage.OutputTokens)
			})
		}
	}
}

func TestMessagesCompatToolName(t *testing.T) {
	c, rec, _ := newToolNameSplitContext(t)
	const stream = "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\ndata: \"delta\":{\"type\":\"text_delta\",\"text\":\"analyze_rea01 done\"}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
	resp := protocolFixtureResponse(200, "text/event-stream", stream)
	_, err := newStreamingResponseTestGatewayService().handleStreamingResponse(context.Background(), resp, c, &Account{ID: 1}, time.Now(), "model", "model", true)
	require.NoError(t, err)
	require.Contains(t, rec.Body.String(), "read done")
	require.NotContains(t, rec.Body.String(), toolNameSplitFake)
}

func TestMessagesEventIntegrity(t *testing.T) {
	const start = "event: message_start\ndata: {\"type\":\"message_start\",\ndata: \"message\":{\"model\":\"claude-sonnet-5-5\",\"usage\":{\"input_tokens\":9,\"cache_creation_input_tokens\":36,\"cache_read_input_tokens\":123}}}\n\n"
	const signature = "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\ndata: \"delta\":{\"type\":\"signature_delta\",\"signature\":\"opaque+/==\"}}\n\n"
	const search = "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":2,\ndata: \"content_block\":{\"type\":\"web_search_tool_result\",\"tool_use_id\":\"srv_1\",\"content\":[{\"url\":\"https://example.org\"}]}}\n\n"
	const delta = "event: message_delta\ndata: {\"type\":\"message_delta\",\ndata: \"usage\":{\"output_tokens\":21}}\n\n"
	const stop = "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
	// A tool can return JSON of its own. A line inside it is not a Messages event.
	const nested = "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"content_block\":{\"type\":\"tool_use\",\"input\":\ndata: {\"type\":\"message_delta\",\"usage\":{\"input_tokens\":98765,\"cache_read_input_tokens\":80000}}\ndata: }}\n\n"
	for _, mode := range []string{"native", "compat", "passthrough"} {
		t.Run(mode, func(t *testing.T) {
			ctx, c, rec := protocolResponseContext(t)
			if mode != "native" {
				ctx = context.Background()
				c.Request = c.Request.WithContext(ctx)
			}
			stream := start + signature + search + nested + delta + stop
			svc := newStreamingResponseTestGatewayService()
			resp := &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(stream))}
			acct := &Account{ID: 1, Platform: PlatformAnthropic, Type: AccountTypeOAuth}
			var result *streamingResult
			var err error
			if mode == "passthrough" {
				result, err = svc.handleStreamingResponseAnthropicAPIKeyPassthrough(ctx, resp, c, acct, time.Now(), "claude-sonnet-5-5")
			} else {
				result, err = svc.handleStreamingResponse(ctx, resp, c, acct, time.Now(), "claude-sonnet-5-5", "claude-sonnet-5-5", true)
			}
			require.NoError(t, err)
			if mode != "compat" {
				require.Equal(t, stream, rec.Body.String())
			}
			events := strings.Split(strings.TrimSuffix(rec.Body.String(), "\n\n"), "\n\n")
			require.Len(t, events, 6)
			for i, event := range events {
				var fields []string
				for _, line := range strings.Split(event, "\n") {
					if d, ok := extractAnthropicSSEDataLine(line); ok {
						fields = append(fields, d)
					}
				}
				data := strings.Join(fields, "\n")
				require.True(t, gjson.Valid(data), "broken event %d: %q", i, data)
				if i == 1 {
					require.Equal(t, "opaque+/==", gjson.Get(data, "delta.signature").String())
				}
				if i == 2 {
					require.Equal(t, "srv_1", gjson.Get(data, "content_block.tool_use_id").String())
				}
			}
			require.Equal(t, 9, result.usage.InputTokens)
			require.Equal(t, 36, result.usage.CacheCreationInputTokens)
			require.Equal(t, 123, result.usage.CacheReadInputTokens)
			require.Equal(t, 21, result.usage.OutputTokens)
		})
	}
}

func TestMessagesMultiLineModelAlias(t *testing.T) {
	const start = "event: message_start\nid: test\ndata: {\"type\":\"message_start\",\"message\":{"
	const field = "\"model\":\"upstream\","
	const end = "\"usage\":{\"input_tokens\":10}}}\n\n"
	const nested = "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"content_block\":{\"input\":\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"upstream\"}}\ndata: }}\n\n"
	const stop = "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
	for _, mode := range []string{"native", "compat", "passthrough"} {
		for _, raw := range []string{
			start + field + end,
			start + field + "\ndata: " + end,
			start + "\n: keep this comment\ndata:\t  " + field + end,
		} {
			ctx, c, rec := protocolResponseContext(t)
			if mode != "native" {
				ctx = context.Background()
				if mode == "passthrough" {
					ctx = WithCompositeRouteDecision(ctx, CompositeRouteDecision{Matched: true, PublicModel: "client-alias", UpstreamModel: "upstream"})
				}
				c.Request = c.Request.WithContext(ctx)
			}
			resp := protocolFixtureResponse(200, "text/event-stream", raw+nested+stop)
			svc := newStreamingResponseTestGatewayService()
			var result *streamingResult
			var err error
			if mode == "passthrough" {
				result, err = svc.handleStreamingResponseAnthropicAPIKeyPassthrough(ctx, resp, c, &Account{ID: 1}, time.Now(), "upstream")
			} else {
				result, err = svc.handleStreamingResponse(ctx, resp, c, &Account{ID: 1}, time.Now(), "client-alias", "upstream", false)
			}
			require.NoError(t, err)
			require.Equal(t, 10, result.usage.InputTokens)
			if mode == "compat" {
				require.Equal(t, 1, strings.Count(rec.Body.String(), "client-alias"))
				require.Equal(t, 1, strings.Count(rec.Body.String(), "upstream"))
			} else {
				require.Equal(t, strings.Replace(raw, "upstream", "client-alias", 1)+nested+stop, rec.Body.String())
			}
			require.Equal(t, "upstream", observedUpstreamResponseModel(c))
		}
	}
}
