package service

import (
	"net/http"
	"strings"

	"github.com/Wei-Shaw/sub2api/internal/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
	"go.uber.org/zap"
)

// Explanation is arbitrary provider text and can quote a prompt, identifiers
// or credentials. Persist only a fixed policy summary and its provenance.
// https://platform.claude.com/docs/en/build-with-claude/refusals-and-fallback
var refusalSummaries = map[string]string{
	"cyber":                "Potential cyber harm",
	"cryptanalysis":        "Cryptographic security risk",
	"bio":                  "Potential biological harm",
	"frontier_llm":         "Restricted model development",
	"reasoning_extraction": "Request for private reasoning",
	"general_harms":        "Other usage policy concern",
}

func refusalSummary(details gjson.Result) (category, reason, explanation string) {
	v := details.Get("category")
	category = diagnosticKind(v)
	reason = "Category unavailable"
	if v.Type == gjson.String {
		if summary, ok := refusalSummaries[v.Str]; ok {
			category, reason = strings.Clone(v.Str), summary
		} else {
			category = "other"
		}
	}
	exp := details.Get("explanation")
	explanation = diagnosticKind(exp)
	if exp.Type == gjson.String {
		explanation = "redacted"
		if exp.Str == "" {
			explanation = "empty"
		}
	}
	return
}

func isRefusal(stop gjson.Result) bool {
	return stop.Get("stop_reason").Str == "refusal" || stop.Get("stop_details.type").Str == "refusal"
}

func (d *messagesDiagnostic) identify(account *Account, resp *http.Response) {
	d.accountID = account.ID
	d.poolID = 0
	d.relay = account.Type == AccountTypeAPIKey && account.GetExtraString("anytoken_relay_node_code") != ""
	if d.relay {
		if src := ExtractAnyTokenRelaySourceFromHeaders(account, resp.Header); src != nil && src.AccountID != nil {
			d.poolID = *src.AccountID
		}
	} else {
		d.poolID, _ = anyTokenExtraInt64(account.Extra, "anytoken_account_id")
	}
}

// Observe the parsed envelope only. A refusal terminates inference even if
// usage is absent, partial output was generated, or a stream ends at the delta.
func observeRefusal(c *gin.Context, account *Account, resp *http.Response, stop gjson.Result, stream bool) bool {
	if resp.StatusCode != http.StatusOK || !isRefusal(stop) {
		return false
	}
	d := messagesDiagnosticFor(c)
	if d != nil && !d.refused && account != nil {
		d.refused = true
		d.identify(account, resp)
		cat, reason, exp := refusalSummary(stop.Get("stop_details"))
		ctx := c.Request.Context()
		logger.FromContext(ctx).Info("gateway.messages_refusal",
			zap.String("trace_id", resolveAnyTokenClientTraceID(ctx, "")), zap.Int64("api_key_id", d.keyID),
			zap.Int64("account_id", d.accountID), zap.Int64("pool_account_id", d.poolID), zap.Bool("relay", d.relay),
			zap.Int("status", resp.StatusCode), zap.Bool("stream", stream), zap.String("stop_reason", "refusal"),
			zap.String("refusal_category", cat), zap.String("refusal_reason", reason), zap.String("explanation_state", exp))
	}
	return true
}

func observeRefusalEvent(c *gin.Context, account *Account, resp *http.Response, data string) bool {
	if !strings.Contains(data, "stop_") {
		return false
	}
	event := gjson.Parse(data)
	switch event.Get("type").Str {
	case "message_delta":
		return observeRefusal(c, account, resp, event.Get("delta"), true)
	case "message_start":
		return observeRefusal(c, account, resp, event.Get("message"), true)
	default:
		return false
	}
}
