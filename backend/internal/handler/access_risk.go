package handler

import (
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	"github.com/Wei-Shaw/sub2api/internal/pkg/ip"
	"github.com/Wei-Shaw/sub2api/internal/server/middleware"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
)

// The standalone AnyToken nginx overwrites X-Real-IP on the loopback hop.
// Explicit trusted proxy configuration always takes priority.
func accessClientIP(c *gin.Context, localProxy bool, loadBalancers []string) string {
	raw := ip.GetTrustedClientIP(c)
	if peer, err := netip.ParseAddr(c.RemoteIP()); localProxy && err == nil && peer.Unmap().IsLoopback() && c.GetHeader("X-Real-IP") != "" {
		raw = canonicalAccessIP(c.GetHeader("X-Real-IP"))
		// nginx appends its direct peer and overwrites X-Real-IP. The ALB
		// appends the client immediately before it. Ignore any client-supplied prefix.
		if slices.Contains(loadBalancers, raw) {
			chain := strings.Split(strings.Join(c.Request.Header.Values("X-Forwarded-For"), ","), ",")
			n := len(chain)
			if n < 2 || canonicalAccessIP(chain[n-1]) != raw {
				return ""
			}
			raw = canonicalAccessIP(chain[n-2])
			if slices.Contains(loadBalancers, raw) {
				return ""
			}
		}
		return raw
	}
	return canonicalAccessIP(raw)
}

func canonicalAccessIP(raw string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || addr.Zone() != "" {
		return ""
	}
	return addr.Unmap().String()
}

func accessFailure(status int) bool { return status >= 300 }

func recordAccessEvent(c *gin.Context, risk *service.AccessRisk, ip string, status int, writer *opsCaptureWriter) {
	if ip == "" {
		return
	}
	blocked := writer == nil
	var streamMessage string
	var streamFailed bool
	if !blocked && !accessFailure(status) {
		if terminal, ok := writer.capturedTerminalError(); ok {
			streamFailed, streamMessage = true, terminal.Message
		} else if failure, ok := service.GetOpsStreamError(c); ok {
			streamFailed, streamMessage = true, failure.Message
		}
		if !streamFailed && !hasOpsUpstreamErrorContext(c) {
			return
		}
	}
	requestID, _ := c.Request.Context().Value(ctxkey.RequestID).(string)
	if requestID == "" {
		requestID, _ = c.Request.Context().Value(ctxkey.ClientRequestID).(string)
	}
	event := service.AccessEvent{Time: time.Now(), IP: ip, Status: status, Route: c.FullPath(), RequestID: requestID, Category: "blocked"}
	if blocked {
		risk.Record(event)
		return
	}
	event.Platform = resolveOpsPlatform(c.Request.Context(), getOpsAPIKey(c), guessPlatformFromPath(event.Route))
	model := c.GetString(opsModelKey)
	if len(model) <= 128 && !strings.ContainsRune(model, 0) {
		event.Model = model
	}
	if event.Platform == "" && strings.HasPrefix(model, "claude-") {
		event.Platform = service.PlatformAnthropic
	}
	var upstream service.OpsInsertErrorLogInput
	applyOpsUpstreamFieldsFromContext(c, &upstream)
	// Record provider failures even when a later attempt recovered. For the
	// final attempt use the same status attribution as the Ops error log.
	for i, attempt := range upstream.UpstreamErrors {
		if attempt == nil || attempt.Stage == string(service.GatewayFailureStageAccountAuth) {
			continue
		}
		if i == len(upstream.UpstreamErrors)-1 {
			if attempt.Platform != "" {
				event.Platform = attempt.Platform
			}
			break
		}
		if !accessFailure(attempt.UpstreamStatusCode) {
			continue
		}
		earlier := event
		if attempt.Platform != "" {
			earlier.Platform = attempt.Platform
		}
		earlier.Upstream = attempt.UpstreamStatusCode
		earlier.Category = accessCategory(status, earlier.Upstream, attempt.Message)
		risk.Record(earlier)
	}
	if upstream.UpstreamStatusCode != nil {
		event.Upstream = *upstream.UpstreamStatusCode
	}
	if streamFailed && !accessFailure(event.Upstream) {
		failure := event
		failure.Upstream = 0
		failure.Category = "stream_error"
		if extraUsageMessage(strings.ToLower(streamMessage)) {
			failure.Category = "extra_usage"
		}
		risk.Record(failure)
	}
	if !accessFailure(status) && !accessFailure(event.Upstream) {
		return
	}
	parsed := parseOpsErrorResponse(writer.capturedBytes())
	message := parsed.Message
	if reason, rejected := middleware.GetIngressRejectReason(c); event.Upstream == 0 && len(upstream.UpstreamErrors) == 0 && (rejected || c.GetBool(service.AnthropicValidationRejectedKey)) {
		kind := parsed.ErrorType
		if kind == "" {
			kind = string(reason)
			message = ""
		}
		event.LocalRejection = service.RedactedAccessMessage(kind, message)
	}
	if upstream.UpstreamErrorMessage != nil {
		message = *upstream.UpstreamErrorMessage
	}
	event.Category = accessCategory(status, event.Upstream, message)
	risk.Record(event)
}

func extraUsageMessage(msg string) bool {
	return strings.Contains(msg, "third-party apps now draw from your extra usage") ||
		strings.Contains(msg, "extra usage required") || strings.Contains(msg, "out of extra usage")
}

// Never store provider response bodies or request text in the access log.
func accessCategory(status, upstream int, message string) string {
	msg := strings.ToLower(message)
	if upstream > 0 {
		status = upstream
	}
	switch {
	case (status == 400 || status == 429) && extraUsageMessage(msg):
		return "extra_usage"
	case status == 429 || strings.Contains(msg, "rate_limit_error"):
		return "rate_limit"
	case status == 529 || strings.Contains(msg, "overloaded_error"):
		return "overloaded"
	case status == 401:
		return "authentication"
	case status == 402 || strings.Contains(msg, "credit balance") || strings.Contains(msg, "insufficient_quota"):
		return "billing"
	case status == 403:
		return "permission"
	case status == 404:
		return "not_found"
	case status == 408 || status == 504 || status == 524:
		return "timeout"
	case status == 413 || strings.Contains(msg, "prompt is too long") || strings.Contains(msg, "context_length_exceeded"):
		return "too_large"
	case status == 400 && (strings.Contains(msg, "signature") || strings.Contains(msg, "thinking block")):
		return "thinking"
	case status == 400 && (strings.Contains(msg, "tool_use") || strings.Contains(msg, "tool_result")):
		return "tools"
	case status == 400 || status == 422:
		return "invalid_request"
	case status == 499:
		return "disconnected"
	case status >= 500:
		return "server_error"
	default:
		return "other"
	}
}
