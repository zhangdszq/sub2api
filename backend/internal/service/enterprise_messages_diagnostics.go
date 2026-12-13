package service

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/Wei-Shaw/sub2api/internal/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
	"go.uber.org/zap"
)

const messagesDiagnosticKey = "anytoken.enterprise_messages_diagnostic"

// Only fixed keys, bounded counters and allowlisted constants can enter this
// event. Never store a gjson.Result (a borrowed view of a body) in the context.
type messagesDiagnostic struct {
	response          map[string]any
	wire              map[string]any
	accountID, poolID int64
	relay             bool
}

// ObserveEnterpriseMessages is installed by the authenticated Messages middleware.
// The caller defers the returned function until the request completes. No payload
// is sent to a worker, and normal responses never need a diagnostic JSON scan.
func ObserveEnterpriseMessages(c *gin.Context, keyID int64, original []byte) func() {
	d := &messagesDiagnostic{}
	c.Set(messagesDiagnosticKey, d)
	return func() {
		if d.response == nil || d.wire == nil || c.Writer.Status() != http.StatusOK {
			return
		}
		ctx := c.Request.Context()
		logger.FromContext(ctx).Info("gateway.messages_zero_output",
			zap.String("trace_id", resolveAnyTokenClientTraceID(ctx, "")),
			zap.Int64("api_key_id", keyID), zap.Int64("account_id", d.accountID),
			zap.Int64("pool_account_id", d.poolID), zap.Bool("relay", d.relay),
			zap.Int("status", c.Writer.Status()), zap.Bool("stream", false),
			zap.Int("parsed_output_tokens", 0), zap.Any("upstream", d.response),
			zap.Any("client", messagesRequestShape(original)), zap.Any("forwarded", d.wire))
	}
}

func messagesDiagnosticFor(c *gin.Context) *messagesDiagnostic {
	if c == nil {
		return nil
	}
	v, _ := c.Get(messagesDiagnosticKey)
	d, _ := v.(*messagesDiagnostic)
	return d
}

// Read the original response before any cache accounting, tool name or model rewrites.
// The final parsed count may come from usage.iterations, not the top-level field.
func observeMessagesResponse(c *gin.Context, account *Account, resp *http.Response, raw []byte, output int) {
	if output != 0 || resp.StatusCode != http.StatusOK {
		return
	}
	d := messagesDiagnosticFor(c)
	if d == nil || account == nil {
		return
	}
	d.accountID = account.ID
	d.relay = account.Type == AccountTypeAPIKey && account.GetExtraString("anytoken_relay_node_code") != ""
	if d.relay {
		if src := ExtractAnyTokenRelaySourceFromHeaders(account, resp.Header); src != nil && src.AccountID != nil {
			d.poolID = *src.AccountID
		}
	} else {
		d.poolID, _ = anyTokenExtraInt64(account.Extra, "anytoken_account_id")
	}
	root := parseRawJSONView(raw)
	usage, content := root.Get("usage"), root.Get("content")
	fields := map[string]any{
		"bytes":             len(raw),
		"type":              diagnosticEnum(root.Get("type"), "message", "error"),
		"stop_details_type": diagnosticEnum(root.Get("stop_details.type"), "refusal"),
		"stop_reason":       diagnosticEnum(root.Get("stop_reason"), "end_turn", "max_tokens", "stop_sequence", "tool_use", "pause_turn", "refusal", "model_context_window_exceeded", "compaction"),
		"content_kind":      diagnosticKind(content),
		"usage_kind":        diagnosticKind(usage),
		"iterations":        usage.Get("iterations").IsArray(),
	}
	for _, name := range []string{"input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens", "completion_tokens"} {
		fields[name] = diagnosticCounter(usage.Get(name))
	}
	blocks := make([]string, 0, 4)
	textBytes := 0
	if content.IsArray() {
		content.ForEach(func(_, b gjson.Result) bool {
			if len(blocks) == 32 {
				fields["blocks_truncated"] = true
				return false
			}
			kind := diagnosticEnum(b.Get("type"), "text", "thinking", "redacted_thinking", "tool_use", "server_tool_use", "tool_result", "web_search_tool_result", "compaction", "refusal")
			blocks = append(blocks, kind)
			if kind == "text" {
				textBytes += len(b.Get("text").Str)
			}
			return true
		})
	}
	fields["block_types"] = blocks
	fields["text_bytes"] = textBytes
	d.response = fields
}

// Only called on a completed non-streaming forward. Use the successful attempt,
// including any existing rectification, rather than the first body built.
func observeMessagesWire(c *gin.Context, wire []byte, usage *ClaudeUsage) {
	if usage == nil || usage.OutputTokens != 0 {
		return
	}
	if d := messagesDiagnosticFor(c); d != nil && d.response != nil {
		d.wire = messagesRequestShape(wire)
	}
}

func diagnosticKind(v gjson.Result) string {
	switch {
	case !v.Exists():
		return "missing"
	case v.Type == gjson.Null:
		return "null"
	case v.IsArray():
		return "array"
	case v.IsObject():
		return "object"
	case v.Type == gjson.String:
		return "string"
	case v.Type == gjson.Number:
		return "number"
	default:
		return "boolean"
	}
}

func diagnosticEnum(v gjson.Result, known ...string) string {
	if v.Type != gjson.String {
		return diagnosticKind(v)
	}
	for _, allowed := range known {
		if v.Str == allowed {
			return allowed
		}
	}
	return "other"
}

func diagnosticCounter(v gjson.Result) any {
	if v.Type != gjson.Number {
		return diagnosticKind(v)
	}
	if n, err := strconv.ParseUint(v.Raw, 10, 32); err == nil {
		return n
	}
	return "invalid"
}

func messagesRequestShape(body []byte) map[string]any {
	f := map[string]any{"bytes": len(body)}
	if len(body) > 8<<20 {
		f["size_limit"] = true
		return f
	}
	parseRawJSONView(body).ForEach(func(k, v gjson.Result) bool {
		switch k.Str {
		case "model":
			f["model"] = diagnosticEnum(v, "claude-opus-5-5", "claude-sonnet-5-5")
		case "max_tokens":
			f["max_tokens"] = diagnosticCounter(v)
		case "max_completion_tokens":
			f["max_completion_tokens"] = diagnosticCounter(v)
		case "max_output_tokens":
			f["max_output_tokens"] = diagnosticCounter(v)
		case "tool_choice":
			f["tool_choice_kind"] = diagnosticKind(v)
			if v.IsObject() {
				v = v.Get("type")
			}
			f["tool_choice"] = diagnosticEnum(v, "auto", "none", "any", "tool", "required", "function")
		case "thinking":
			f["thinking"] = diagnosticEnum(v.Get("type"), "enabled", "disabled", "adaptive")
			f["budget_tokens"] = diagnosticCounter(v.Get("budget_tokens"))
		case "output_config":
			f["effort"] = diagnosticEnum(v.Get("effort"), "low", "medium", "high", "xhigh", "max")
			f["format"] = diagnosticEnum(v.Get("format.type"), "json_schema")
		case "system", "shared_space_id", "uid", "stop", "stop_sequences", "temperature", "top_p", "tools", "messages":
			// Clone only the allowlisted key, never retain the request buffer.
			f[strings.Clone(k.Str)] = diagnosticKind(v)
			if k.Str == "messages" && v.IsArray() {
				f["first_role"] = diagnosticEnum(v.Get("0.role"), "user", "assistant")
				f["first_content"] = diagnosticKind(v.Get("0.content"))
			}
			if v.IsArray() && (k.Str == "messages" || k.Str == "tools" || k.Str == "stop_sequences") {
				n := 0
				v.ForEach(func(_, _ gjson.Result) bool { n++; return n < 1024 })
				f[k.Str+"_count"] = n
				if n == 1024 {
					f["count_limit"] = true
				}
			}
		}
		return true
	})
	return f
}
