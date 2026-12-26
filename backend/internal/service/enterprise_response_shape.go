package service

import (
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/Wei-Shaw/sub2api/internal/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
	"go.uber.org/zap"
)

// This is an upstream observation, not a copy of the response. Keep the first
// 32 allowlisted block types and continue counting the entire message. Never
// retain values borrowed from the JSON view, including names and stop sequences.
type messageResponseShape struct {
	kinds                                          []string
	nativeTools                                    *nativeToolObservations
	stopReason                                     string
	blocks, toolCalls, serverTools, thinkingBlocks int
	textBytes, textChars, outputTokens             int
	stream, complete, hasNonSpace, invalid         bool
}

func beginMessageShape(c *gin.Context, account *Account, resp *http.Response, stream bool) *messageResponseShape {
	d := messagesDiagnosticFor(c)
	if d == nil {
		return nil
	}
	d.shape, d.response, d.wire = nil, nil, nil
	if account == nil || resp == nil || resp.StatusCode != http.StatusOK {
		return nil
	}
	d.identify(account, resp)
	d.shape = &messageResponseShape{stream: stream, stopReason: "missing", kinds: make([]string, 0, 4)}
	return d.shape
}

func diagnosticStopReason(v gjson.Result) string {
	return diagnosticEnum(v, "end_turn", "max_tokens", "stop_sequence", "tool_use", "pause_turn", "refusal", "model_context_window_exceeded", "compaction")
}

func (s *messageResponseShape) stop(obj gjson.Result) {
	v := obj.Get("stop_reason")
	// A null message_start is distinct from an absent field. An empty
	// trailing delta must not erase a reason already supplied upstream.
	if v.Exists() && (v.Type != gjson.Null || s.stopReason == "missing") {
		s.stopReason = diagnosticStopReason(v)
	}
	if obj.Get("stop_details.type").Str == "refusal" {
		s.stopReason = "refusal"
	}
}

func (s *messageResponseShape) text(v gjson.Result) {
	if v.Type != gjson.String {
		s.invalid = true
		return
	}
	s.textBytes += len(v.Str)
	s.textChars += utf8.RuneCountInString(v.Str)
	s.hasNonSpace = s.hasNonSpace || strings.TrimSpace(v.Str) != ""
}

func (s *messageResponseShape) block(b gjson.Result) {
	kind := diagnosticEnum(b.Get("type"), "text", "thinking", "redacted_thinking", "tool_use", "server_tool_use", "mcp_tool_use", "tool_result", "web_search_tool_result", "web_fetch_tool_result", "mcp_tool_result", "code_execution_tool_result", "bash_code_execution_tool_result", "text_editor_code_execution_tool_result", "advisor_tool_result", "compaction", "refusal")
	s.blocks++
	if len(s.kinds) < 32 {
		s.kinds = append(s.kinds, kind)
	}
	switch kind {
	case "text":
		s.text(b.Get("text"))
	case "thinking", "redacted_thinking":
		s.thinkingBlocks++
	case "tool_use", "mcp_tool_use":
		s.toolCalls++
	case "server_tool_use":
		s.toolCalls++
		s.serverTools++
		s.observeNativeTool(kind, b)
	case "web_search_tool_result", "web_fetch_tool_result", "code_execution_tool_result", "bash_code_execution_tool_result", "text_editor_code_execution_tool_result", "advisor_tool_result":
		s.observeNativeTool(kind, b)
	}
}

func (s *messageResponseShape) message(root gjson.Result) {
	s.stop(root)
	content := root.Get("content")
	if !content.IsArray() {
		s.invalid = true
		return
	}
	content.ForEach(func(_, block gjson.Result) bool {
		s.block(block)
		return true
	})
}

// Observe original SSE data once. Tool arguments and thinking deltas can
// span many frames; only the block start constitutes a tool call.
func (s *messageResponseShape) event(data string) {
	if s == nil {
		return
	}
	data = strings.TrimSpace(data)
	if data == "" || data == "[DONE]" {
		return
	}
	if !gjson.Valid(data) {
		s.invalid = true
		return
	}
	root := gjson.Parse(data)
	switch root.Get("type").Str {
	case "message_start":
		s.message(root.Get("message"))
	case "content_block_start":
		s.block(root.Get("content_block"))
	case "content_block_delta":
		delta := root.Get("delta")
		if delta.Get("type").Str == "text_delta" {
			s.text(delta.Get("text"))
		}
	case "message_delta":
		s.stop(root.Get("delta"))
	case "error":
		s.invalid = true
	}
}

func (d *messagesDiagnostic) logResponseShape(c *gin.Context) {
	s := d.shape
	ctx := c.Request.Context()
	fields := []zap.Field{
		zap.String("trace_id", resolveAnyTokenClientTraceID(ctx, "")),
		zap.Int64("api_key_id", d.keyID), zap.Int64("account_id", d.accountID),
		zap.Int64("pool_account_id", d.poolID), zap.Bool("relay", d.relay),
		zap.Bool("stream", s.stream), zap.Int("output_tokens", s.outputTokens),
		zap.String("stop_reason", s.stopReason), zap.Strings("block_types", s.kinds),
		zap.Int("block_count", s.blocks), zap.Bool("blocks_truncated", s.blocks > len(s.kinds)),
		zap.Int("text_bytes", s.textBytes), zap.Int("text_chars", s.textChars),
		zap.Bool("has_visible_text", s.hasNonSpace), zap.Int("thinking_blocks", s.thinkingBlocks),
		zap.Int("tool_calls", s.toolCalls), zap.Int("server_tool_calls", s.serverTools),
		zap.Bool("shape_invalid", s.invalid),
	}
	if d.samplingDefault != "" {
		fields = append(fields, zap.String("claude56_sampling_default", d.samplingDefault))
	}
	if o := s.nativeTools; o != nil {
		fields = append(fields, zap.Strings("server_tool_outcomes", o.outcomes),
			zap.Strings("server_tool_continuation_outcomes", o.continued),
			zap.Int("server_tool_rate_limited", o.limited), zap.Int("server_tool_pending", len(o.calls)-len(o.outcomes)),
			zap.Int("server_tool_unmatched", o.unmatched), zap.Bool("server_tool_truncated", o.truncated))
		if o.limited > 0 {
			fields = append(fields,
				zap.String("server_tool_search_declaration", o.declarations.search),
				zap.String("server_tool_fetch_declaration", o.declarations.fetch),
				zap.String("server_tool_execution_declaration", o.declarations.execution))
		}
	}
	logger.FromContext(ctx).Info("gateway.messages_response_shape", fields...)
}
