package handler

import (
	"errors"
	"net/http"
	"slices"

	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	"github.com/Wei-Shaw/sub2api/internal/server/middleware"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

// preflightEnterpriseThinking runs after duplicate and top-level checks, before
// scheduling. Neither the user's mode nor the retry policy is changed.
func (h *GatewayHandler) preflightEnterpriseThinking(c *gin.Context, key *service.APIKey, p *service.ParsedRequest, log *zap.Logger) (bool, error) {
	if h.cfg == nil || len(h.cfg.Gateway.EnterpriseThinkingPreflightUserIDs) == 0 ||
		h.settingService == nil || h.gatewayService == nil || !middleware.IsEnterpriseMessagesKey(key) ||
		!slices.Contains(h.cfg.Gateway.EnterpriseThinkingPreflightUserIDs, key.UserID) {
		return false, nil
	}
	ctx := c.Request.Context()
	owner, _ := ctx.Value(ctxkey.UserID).(int64)
	path := c.Request.URL.EscapedPath()
	if owner != key.UserID || c.Request.Method != http.MethodPost ||
		(path != "/v1/messages" && path != "/v1/messages/count_tokens") ||
		key.Group == nil || key.Group.Platform != service.PlatformAnthropic || key.Group.FallbackGroupID != nil || key.Group.FallbackGroupIDOnInvalidRequest != nil ||
		resolveMessagesTargetPlatform(c, key) != service.PlatformAnthropic {
		return false, nil
	}

	next, removed, issue := p.PreflightThinkingSignatures()
	if next == nil && issue == nil {
		return false, nil
	}
	// Only malformed requests require a settings lookup. Respect both switches
	// and leave the original body intact if the policy cannot be confirmed.
	if !h.gatewayService.NativeAnthropicProtocolForUser(ctx) {
		return false, nil
	}
	policy, err := h.settingService.GetRectifierSettings(ctx)
	if err != nil || !policy.Enabled || !policy.ThinkingSignatureEnabled {
		return false, nil
	}
	if issue != nil {
		log.Info("gateway.thinking_preflight_rejected")
		return false, issue
	}
	if err := p.ReplaceBody(next); err != nil {
		return false, errors.New("invalid message history after thinking cleanup")
	}
	log.Info("gateway.thinking_preflight_applied", zap.Int("removed_blocks", removed))
	return true, nil
}

func (h *GatewayHandler) rejectThinkingHistory(c *gin.Context, key *service.APIKey, model, kind string, err error) {
	service.MarkAnthropicValidationFailure(c)
	service.EmitAnyTokenLocalValidationError(c, key, model, kind)
	h.errorResponse(c, http.StatusBadRequest, "invalid_request_error", err.Error())
}
