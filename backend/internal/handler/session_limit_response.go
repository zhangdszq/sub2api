package handler

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"

	"github.com/Wei-Shaw/sub2api/internal/service"
)

const (
	gatewaySessionLimitCode    = "gateway_session_limit"
	gatewaySessionLimitMessage = "All available accounts have reached their session limit, please retry later"
	// A session slot frees once an idle session expires (60s on production pools).
	// The Anthropic SDKs and Claude Code honor Retry-After, so their retries wait
	// for it instead of failing at once. Retries are rejected locally and never
	// reach the provider; how many a client makes depends on its own retry budget.
	sessionLimitRetryAfterSeconds = 10
)

// selectionSessionLimited reports whether the first account selection of a request
// failed only because eligible accounts were at their session cap. Unlike an empty
// or cooled-down pool this is temporary capacity, so the client should back off and
// retry instead of failing.
//
// firstAttempt must be false once the request has reached an upstream (failover or
// fallback group), so a gateway-level retry is never multiplied by a client retry.
// Regional relay denials are not counted: they also cover stale capacity samples
// and Redis failures, which must keep alerting as a routing outage.
//
// The regional hop of a relay keeps answering 503: its caller fails over to another
// account, whereas a 429 with Retry-After makes the caller stop failover and
// rate-limit the whole relay, including sessions already bound to it.
func selectionSessionLimited(c *gin.Context, err error, stats service.SelectionDiagnostics, firstAttempt bool) bool {
	if !firstAttempt || stats.SessionDenied <= 0 || !errors.Is(err, service.ErrNoAvailableAccounts) {
		return false
	}
	return !service.IsAnyTokenRelayHopRequest(c)
}

// writeSessionLimitError answers a session-capped /v1/messages selection with a
// retryable 429 and a Retry-After hint. It never sets X-Should-Retry: false.
func (h *GatewayHandler) writeSessionLimitError(c *gin.Context, streamStarted bool) {
	setSessionLimitRetryAfter(c, streamStarted)
	h.handleStreamingAwareErrorWithCode(c, http.StatusTooManyRequests, "rate_limit_error",
		gatewaySessionLimitCode, gatewaySessionLimitMessage, streamStarted)
}

// writeResponsesSessionLimitError is writeSessionLimitError for /v1/responses. Once
// the stream has started it ends with a response.failed event.
func (h *GatewayHandler) writeResponsesSessionLimitError(c *gin.Context, streamStarted bool) {
	if streamStarted {
		h.writeSessionLimitError(c, true)
		return
	}
	setSessionLimitRetryAfter(c, false)
	h.responsesErrorResponse(c, http.StatusTooManyRequests, gatewaySessionLimitCode, gatewaySessionLimitMessage)
}

// writeChatCompletionsSessionLimitError is writeSessionLimitError for
// /v1/chat/completions, in the OpenAI error shape.
func (h *GatewayHandler) writeChatCompletionsSessionLimitError(c *gin.Context, streamStarted bool) {
	if streamStarted {
		h.writeSessionLimitError(c, true)
		return
	}
	setSessionLimitRetryAfter(c, false)
	c.JSON(http.StatusTooManyRequests, gin.H{"error": gin.H{
		"type":    "rate_limit_error",
		"code":    gatewaySessionLimitCode,
		"message": gatewaySessionLimitMessage,
	}})
}

// setSessionLimitRetryAfter adds the backoff hint while the response is uncommitted.
func setSessionLimitRetryAfter(c *gin.Context, streamStarted bool) {
	if !streamStarted && c.Writer != nil && !c.Writer.Written() {
		c.Header("Retry-After", strconv.Itoa(sessionLimitRetryAfterSeconds))
	}
}
