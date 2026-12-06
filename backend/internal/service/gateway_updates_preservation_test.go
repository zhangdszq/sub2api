package service

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

// These are synthetic transport fixtures. They prove that the gateway retains
// a provider's dedicated progress blocks, not that a model will generate one.
func updatesPreservationRequest(stream bool) string {
	return fmt.Sprintf(`{"model":"claude-opus-5-5","max_tokens":2048,"stream":%t,"thinking":{"type":"adaptive","display":"updates"},"output_config":{"effort":"medium"},"tools":[{"name":"alpha","description":"Read a synthetic value","input_schema":{"type":"object","properties":{},"additionalProperties":false}}],"messages":[{"role":"user","content":"Read alpha and report its value."}]}`, stream)
}

func assertUpdatesPreservationWire(t *testing.T, req *http.Request, body []byte) {
	t.Helper()
	require.Contains(t, parseAnthropicBetaHeader(getHeaderRaw(req.Header, "anthropic-beta")), anthropicBetaThinkingDisplayUpdates)
	require.Equal(t, "2023-06-01", getHeaderRaw(req.Header, "anthropic-version"))
	require.JSONEq(t, `{"type":"adaptive","display":"updates"}`, gjson.GetBytes(body, "thinking").Raw)
	require.JSONEq(t, `{"effort":"medium"}`, gjson.GetBytes(body, "output_config").Raw)
}

func TestProtocolPreservationDedicatedUpdatesNonStreamingRoundTrip(t *testing.T) {
	for _, progress := range []string{"Alpha is next; I will read its value.", ""} {
		name := "readable_update"
		if progress == "" {
			name = "empty_update_is_not_fabricated"
		}
		t.Run(name, func(t *testing.T) {
			content := fmt.Sprintf(`[{"type":"thinking","thinking":"","signature":"synthetic-reasoning-signature"},{"type":"thinking","thinking":%q,"signature":"synthetic-progress-signature","future_progress_field":{"keep":true}},{"type":"tool_use","id":"tool_alpha_updates_fixture","name":"alpha","input":{}}]`, progress)
			response := fmt.Sprintf(`{"id":"msg_updates_fixture","type":"message","role":"assistant","model":"claude-opus-5-5","content":%s,"stop_reason":"tool_use","usage":{"input_tokens":857,"output_tokens":1063,"output_tokens_details":{"thinking_tokens":997}}}`, content)
			const finalResponse = `{"id":"msg_updates_final_fixture","type":"message","role":"assistant","model":"claude-opus-5-5","content":[{"type":"text","text":"17"}],"stop_reason":"end_turn","usage":{"input_tokens":1931,"output_tokens":2}}`
			calls := 0
			upstream := &protocolFixtureUpstream{respond: func(req *http.Request, body []byte) (*http.Response, error) {
				assertUpdatesPreservationWire(t, req, body)
				calls++
				if calls == 1 {
					return protocolFixtureResponse(http.StatusOK, "application/json", response), nil
				}
				require.JSONEq(t, content, gjson.GetBytes(body, "messages.1.content").Raw, "both signatures and progress text must be sent back unchanged")
				require.Equal(t, "tool_alpha_updates_fixture", gjson.GetBytes(body, "messages.2.content.0.tool_use_id").String())
				return protocolFixtureResponse(http.StatusOK, "application/json", finalResponse), nil
			}}
			svc, account := newProtocolFixtureService(t, upstream)
			first := updatesPreservationRequest(false)
			rec, err := protocolFixtureCall(t, svc, account, first, anthropicBetaThinkingDisplayUpdates)
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, rec.Code)
			require.Equal(t, response, rec.Body.String(), "native response body must remain byte-for-byte identical")

			var continuation map[string]any
			var answer map[string]any
			require.NoError(t, json.Unmarshal([]byte(first), &continuation))
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &answer))
			continuation["messages"] = append(continuation["messages"].([]any),
				map[string]any{"role": "assistant", "content": answer["content"]},
				map[string]any{"role": "user", "content": []any{map[string]any{
					"type": "tool_result", "tool_use_id": "tool_alpha_updates_fixture", "content": "17",
				}}})
			second, err := json.Marshal(continuation)
			require.NoError(t, err)
			rec, err = protocolFixtureCall(t, svc, account, string(second), anthropicBetaThinkingDisplayUpdates)
			require.NoError(t, err)
			require.Equal(t, finalResponse, rec.Body.String())
			require.Equal(t, 2, calls)
			require.JSONEq(t, gjson.GetBytes(second, "messages").Raw, gjson.GetBytes(upstream.bodies[1], "messages").Raw)
		})
	}
}

func TestProtocolPreservationDedicatedUpdatesSSE(t *testing.T) {
	var stream strings.Builder
	write := func(event, data string) {
		fmt.Fprintf(&stream, "event: %s\ndata: %s\n\n", event, data)
	}
	write("message_start", `{"type":"message_start","message":{"id":"msg_updates_stream_fixture","type":"message","role":"assistant","model":"claude-opus-5-5","content":[],"usage":{"input_tokens":857,"output_tokens":0}}}`)
	write("content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"","signature":""}}`)
	write("content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":""}}`)
	write("content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"synthetic-reasoning-signature"}}`)
	write("content_block_stop", `{"type":"content_block_stop","index":0}`)
	write("content_block_start", `{"type":"content_block_start","index":1,"content_block":{"type":"thinking","thinking":"","signature":""},"future_progress_field":{"keep":true}}`)
	write("content_block_delta", `{"type":"content_block_delta","index":1,"delta":{"type":"thinking_delta","thinking":"Alpha is next; "}}`)
	write("content_block_delta", `{"type":"content_block_delta","index":1,"delta":{"type":"thinking_delta","thinking":"I will read its value."}}`)
	write("content_block_delta", `{"type":"content_block_delta","index":1,"delta":{"type":"signature_delta","signature":"synthetic-progress-signature"}}`)
	write("content_block_stop", `{"type":"content_block_stop","index":1}`)
	write("content_block_start", `{"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"tool_alpha_updates_fixture","name":"alpha","input":{}}}`)
	write("content_block_delta", `{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"{}"}}`)
	write("content_block_stop", `{"type":"content_block_stop","index":2}`)
	write("message_delta", `{"type":"message_delta","delta":{"stop_reason":"tool_use","stop_sequence":null},"usage":{"output_tokens":1063,"output_tokens_details":{"thinking_tokens":997}}}`)
	write("message_stop", `{"type":"message_stop"}`)
	upstream := &protocolFixtureUpstream{respond: func(req *http.Request, body []byte) (*http.Response, error) {
		assertUpdatesPreservationWire(t, req, body)
		require.True(t, gjson.GetBytes(body, "stream").Bool())
		return protocolFixtureResponse(http.StatusOK, "text/event-stream", stream.String()), nil
	}}
	svc, account := newProtocolFixtureService(t, upstream)
	rec, err := protocolFixtureCall(t, svc, account, updatesPreservationRequest(true), anthropicBetaThinkingDisplayUpdates)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, stream.String(), rec.Body.String(), "empty reasoning, readable progress, signatures, tool events and usage must survive unchanged")
	require.Len(t, upstream.bodies, 1)
}
