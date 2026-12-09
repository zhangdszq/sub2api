package handler

import (
	"fmt"
	"net/http"

	middleware2 "github.com/Wei-Shaw/sub2api/internal/server/middleware"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
)

func resolveMessagesTargetPlatform(c *gin.Context, key *service.APIKey) string {
	if forced, ok := middleware2.GetForcePlatformFromContext(c); ok {
		return forced
	}
	if c != nil && c.Request != nil {
		if resolved, ok := service.ResolvedTargetPlatformFromContext(c.Request.Context()); ok {
			return resolved
		}
	}
	if key != nil && key.Group != nil {
		return key.Group.Platform
	}
	return ""
}

// Both Messages and count_tokens must use the same account affinity. Apply the
// native policy only to authenticated MICRO requests targeting Anthropic; the
// Messages-compatible entry point also serves other providers.
func (h *GatewayHandler) generateMessagesSessionHash(c *gin.Context, key *service.APIKey, parsed *service.ParsedRequest) string {
	platform := resolveMessagesTargetPlatform(c, key)
	if platform == service.PlatformAnthropic && h.gatewayService.NativeAnthropicProtocolForUser(c.Request.Context()) {
		return h.gatewayService.GenerateNativeAnthropicSessionHash(parsed)
	}
	return h.gatewayService.GenerateSessionHash(parsed)
}

func (h *GatewayHandler) applyNativeAnthropicReasoningEffortPolicy(c *gin.Context, key *service.APIKey, body []byte) ([]byte, bool, error) {
	transformed, changed, err := applyAnthropicReasoningEffortPolicyForRequest(c, key, body)
	if err == nil && changed && h.gatewayService.NativeAnthropicProtocolForUser(c.Request.Context()) {
		return body, false, fmt.Errorf("requested reasoning effort conflicts with this channel's policy; the request was not modified")
	}
	return transformed, changed, err
}

func (h *GatewayHandler) handleBetaPolicyError(c *gin.Context, err *service.BetaBlockedError, streamStarted bool) {
	// The passthrough service may have already sent the rejection. A heartbeat
	// alone is not a committed semantic response and still needs one SSE error.
	if service.IsResponseCommitted(c) {
		return
	}
	h.handleStreamingAwareError(c, http.StatusBadRequest, "invalid_request_error", err.Message, streamStarted)
}

func (h *GatewayHandler) shouldInterceptNativeWarmup(c *gin.Context, account *service.Account) bool {
	return account.IsInterceptWarmupEnabled() &&
		(account.Platform != service.PlatformAnthropic || !h.gatewayService.NativeAnthropicProtocolForUser(c.Request.Context()))
}
