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
	keyID             int64
	samplingDefault   string // Fixed field name only, never the input value.
	refused           bool
	shape             *messageResponseShape
	response          map[string]any
	wire              map[string]any
	accountID, poolID int64
	relay             bool
}

// ObserveEnterpriseMessages is installed by the authenticated Messages middleware.
// The caller defers the returned function until the request completes. Only
// zero-output diagnostics inspect the original request. Matched server tool
// limits also inspect the final forwarded tool declarations.
func ObserveEnterpriseMessages(c *gin.Context, keyID int64, original []byte) func() {
	d := &messagesDiagnostic{keyID: keyID}
	c.Set(messagesDiagnosticKey, d)
	return func() {
		if c.Writer.Status() != http.StatusOK {
			return
		}
		if d.shape != nil && d.shape.complete {
			d.logResponseShape(c)
		}
		if d.response == nil || d.wire == nil {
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
	shape := beginMessageShape(c, account, resp, false)
	if shape == nil {
		return
	}
	root := parseRawJSONView(raw)
	shape.message(root)
	if output != 0 {
		return
	}
	d := messagesDiagnosticFor(c)
	usage, content := root.Get("usage"), root.Get("content")
	fields := map[string]any{
		"bytes":             len(raw),
		"type":              diagnosticEnum(root.Get("type"), "message", "error"),
		"stop_details_type": diagnosticEnum(root.Get("stop_details.type"), "refusal"),
		"stop_reason":       diagnosticStopReason(root.Get("stop_reason")),
		"content_kind":      diagnosticKind(content),
		"usage_kind":        diagnosticKind(usage),
		"iterations":        usage.Get("iterations").IsArray(),
	}
	if isRefusal(root) {
		fields["refusal_category"], fields["refusal_reason"], fields["explanation_state"] = refusalSummary(root.Get("stop_details"))
	}
	for _, name := range []string{"input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens", "completion_tokens"} {
		fields[name] = diagnosticCounter(usage.Get(name))
	}
	if shape.blocks > len(shape.kinds) {
		fields["blocks_truncated"] = true
	}
	fields["block_types"] = shape.kinds
	fields["text_bytes"] = shape.textBytes
	fields["text_chars"] = shape.textChars
	fields["tool_calls"] = shape.toolCalls
	d.response = fields
}

// Only commit the attempt that completed successfully. Failed streams and
// earlier account selections must not be combined with the final response.
func finishMessagesDiagnostics(c *gin.Context, wire []byte, usage *ClaudeUsage, disconnected bool) {
	d := messagesDiagnosticFor(c)
	if d == nil || d.shape == nil || usage == nil || disconnected {
		return
	}
	d.shape.complete = true
	d.shape.outputTokens = usage.OutputTokens
	if o := d.shape.nativeTools; o != nil {
		o.correlateContinuation(wire)
		if o.limited > 0 {
			o.declarations = inspectNativeToolDeclarations(wire)
		}
	}
	if !d.shape.stream && usage.OutputTokens == 0 && d.response != nil {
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
			f["model"] = diagnosticEnum(v, "claude-opus-5-5", "claude-sonnet-5-5", "claude-opus-5-6", "claude-sonnet-5-6")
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
