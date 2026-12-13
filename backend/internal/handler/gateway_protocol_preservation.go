package handler

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"

	"github.com/Wei-Shaw/sub2api/internal/pkg/claude"
	"github.com/Wei-Shaw/sub2api/internal/pkg/requestmodel"
	middleware2 "github.com/Wei-Shaw/sub2api/internal/server/middleware"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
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

// Only the native Anthropic path preserves client fields and skips budget
// and signature retries. Keep the account's normal transport unchanged.
func (h *GatewayHandler) rectifyEnterpriseMessageAliases(c *gin.Context, key *service.APIKey, parsed *service.ParsedRequest) ([]string, error) {
	if h.cfg == nil || !h.cfg.Gateway.EnterpriseMessagesAliases || h.settingService == nil ||
		c.Request.Method != http.MethodPost || c.Request.URL.EscapedPath() != "/v1/messages" ||
		(!claude.IsOpus55(parsed.Model) && !claude.IsSonnet55(parsed.Model)) ||
		resolveMessagesTargetPlatform(c, key) != service.PlatformAnthropic {
		return nil, nil
	}
	body := parsed.Body.Bytes()
	// The parser already recorded unknown top-level fields. Avoid scanning
	// ordinary requests for aliases or fetching settings on that hot path.
	if service.ValidateParsedAnthropicMessagesTopLevelFields(parsed) == nil &&
		!bytes.Contains(body, []byte(`"output_format"`)) &&
		(!bytes.Contains(body, []byte(`"tool_choice"`)) || gjson.GetBytes(body, "tool_choice").Type != gjson.String) {
		return nil, nil
	}
	clean, fields, err := middleware2.RectifyEnterpriseMessagesAliases(key, body, c.Request.Header)
	if err == nil && len(fields) == 0 {
		return nil, nil
	}
	ctx := c.Request.Context()
	if !h.gatewayService.NativeAnthropicProtocolForUser(ctx) {
		return nil, nil
	}
	settings, settingsErr := h.settingService.GetRectifierSettings(ctx)
	if settingsErr != nil || !settings.Enabled {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if _, conflict := requestmodel.ConflictingField("application/json", clean); conflict {
		return nil, errors.New("conflicting Messages fields after normalization")
	}
	if err := parsed.ReplaceBody(clean); err != nil {
		return nil, errors.New("invalid normalized Messages request")
	}
	return fields, nil
}

func (h *GatewayHandler) validateMessagesTopLevelFields(c *gin.Context, key *service.APIKey, parsed *service.ParsedRequest, countOnly bool) (fieldErr, routeErr error) {
	fieldErr = service.ValidateParsedAnthropicMessagesTopLevelFields(parsed)
	if fieldErr == nil {
		return nil, nil
	}
	platform := resolveMessagesTargetPlatform(c, key)
	if _, forced := middleware2.GetForcePlatformFromContext(c); !forced {
		switch {
		case key.GroupID == nil && key.Group == nil:
			// Both selectors default admitted ungrouped keys to Anthropic.
			if platform == "" {
				platform = service.PlatformAnthropic
			}
		case key.GroupID != nil && key.Group != nil && key.Group.ClaudeCodeOnly && !service.IsClaudeCodeClient(c.Request.Context()):
			if key.Group.FallbackGroupID == nil {
				// The normal route restriction handles this client.
				return nil, nil
			}
			platform, routeErr = h.gatewayService.ResolveMessagesFallbackPlatform(c.Request.Context(), *key.Group.FallbackGroupID, parsed.Model, countOnly)
			if errors.Is(routeErr, service.ErrNoAvailableAccounts) || errors.Is(routeErr, service.ErrClaudeCodeOnly) {
				// No eligible initial target. Preserve the scheduler's routing error.
				return nil, nil
			}
			if routeErr != nil {
				return nil, routeErr
			}
		}
	}
	if platform == service.PlatformAnthropic {
		return fieldErr, nil
	}
	return nil, nil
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
