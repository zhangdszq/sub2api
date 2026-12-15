package middleware

import (
	"fmt"
	"net/http"
	"regexp"

	"github.com/Wei-Shaw/sub2api/internal/pkg/apicompat"
	"github.com/Wei-Shaw/sub2api/internal/pkg/httputil"
	"github.com/Wei-Shaw/sub2api/internal/pkg/logger"
	"github.com/Wei-Shaw/sub2api/internal/pkg/requestmodel"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
	"go.uber.org/zap"
)

// The control plane provisions one restricted identity per enterprise via
// ensureEnterpriseUserMapping. Neither key names nor client headers convey ownership.
var enterpriseIdentity = regexp.MustCompile(`^org-[a-z0-9-]+@enterprise[.]anytoken[.]internal$`)

// IsEnterpriseMessagesKey checks the owner persisted for the authenticated key.
func IsEnterpriseMessagesKey(key *service.APIKey) bool {
	return key != nil && key.User != nil && key.UserID > 0 && key.User.ID == key.UserID &&
		key.User.RestrictPublicGroups && enterpriseIdentity.MatchString(key.User.Email)
}

// EnterpriseMessagesCompatibility runs after authentication, original-body
// observation and duplicate-field rejection. Scheduling remains unchanged.
func EnterpriseMessagesCompatibility(settings ...*service.SettingService) gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.Request.Method != http.MethodPost || c.Request.URL.Path != "/v1/messages" {
			c.Next()
			return
		}
		key, _ := GetAPIKeyFromContext(c)
		body, ok := c.Request.Body.(*httputil.PrereadBody)
		if ok && IsEnterpriseMessagesKey(key) {
			raw := body.Bytes()
			if len(settings) > 0 && settings[0] != nil {
				p, err := settings[0].EnterprisePolicy(c.Request.Context(), false)
				if err != nil {
					c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"type": "error", "error": gin.H{"type": "api_error", "message": "Request policy unavailable"}})
					return
				}
				if rejectEnterpriseMessages(c, raw, p) {
					return
				}
			}
			defer service.ObserveEnterpriseMessages(c, key.ID, raw)()
			if clean := compatibleMessagesBody(raw); clean != nil {
				c.Set(originalMessagesBytes, len(raw))
				requestmodel.ResetRequestBody(c.Request, clean)
				c.Next()
				logger.FromContext(c.Request.Context()).Info("gateway.messages_enterprise_metadata_applied",
					zap.Int64("api_key_id", key.ID), zap.Int("body_bytes", len(raw)), zap.Int("status", c.Writer.Status()))
				return
			}
		}
		c.Next()
	}
}

const (
	enterpriseAliasesMaxBytes  = 512 << 10
	enterpriseMessagesMaxBytes = 8 << 20
	originalMessagesBytes      = "enterprise_original_messages_bytes"
)

// EnterpriseMessagesBodySize preserves the original limit even when removing
// client metadata made the remaining request much smaller.
func EnterpriseMessagesBodySize(c *gin.Context, body []byte) int {
	return max(len(body), c.GetInt(originalMessagesBytes))
}

// RectifyEnterpriseMessagesAliases runs after duplicate rejection and platform
// resolution. Keep the original byte limit even when a rewrite shrinks the body.
func RectifyEnterpriseMessagesAliases(c *gin.Context, key *service.APIKey, raw []byte) ([]byte, []string, error) {
	size := EnterpriseMessagesBodySize(c, raw)
	if size > enterpriseMessagesMaxBytes || !IsEnterpriseMessagesKey(key) {
		return nil, nil, nil
	}
	var normalized []byte
	var fields []string
	var err error
	if size > enterpriseAliasesMaxBytes {
		normalized, fields, err = apicompat.RectifyLargeAnthropicMessageAliases(raw)
	} else {
		normalized, fields, err = apicompat.RectifyAnthropicMessageAliases(raw, service.HasLegacyStructuredOutputBeta(c.Request.Header))
	}
	if err != nil {
		return nil, nil, err
	}
	if normalized == nil {
		normalized = raw
	}
	if converted, toolErr := apicompat.RectifyAnthropicFunctionTools(normalized); toolErr != nil {
		return nil, nil, toolErr
	} else if converted != nil {
		normalized = converted
		fields = append(fields, "tools")
	}
	// An explicit display mode cannot be silently removed: it may control
	// visibility. A null placeholder, however, requests no display policy.
	if gjson.GetBytes(normalized, "thinking.type").Str == "between_tools" &&
		gjson.GetBytes(normalized, "model").Str == "claude-sonnet-5-5" {
		if display := gjson.GetBytes(normalized, "thinking.display"); display.Exists() {
			if display.Type != gjson.Null {
				return nil, nil, fmt.Errorf("claude-sonnet-5-5 thinking.type=between_tools does not support thinking.display; omit thinking.display")
			}
			normalized, err = sjson.DeleteBytes(normalized, "thinking.display")
			if err != nil {
				return nil, nil, err
			}
			fields = append(fields, "thinking.display")
		}
	}
	// A token alias can prevent the first metadata pass from recognizing
	// a native request. Retry only the allowlisted cleanup after normalization.
	if gjson.GetBytes(normalized, "shared_space_id").Exists() {
		if uid := gjson.GetBytes(normalized, "uid"); uid.Exists() {
			switch {
			case uid.Type == gjson.Null:
				normalized, err = sjson.DeleteBytes(normalized, "uid")
				if err != nil {
					return nil, nil, err
				}
			case uid.Type != gjson.String || uid.Str != "":
				return nil, nil, fmt.Errorf("shared_space_id: cannot discard a nonempty client uid")
			}
		}
		stripped := compatibleMessagesBody(normalized)
		if stripped == nil {
			return nil, nil, fmt.Errorf("shared_space_id: remove client metadata and check model, token limit and top-level fields")
		}
		normalized = stripped
		fields = append(fields, "shared_space_id")
	}
	if len(fields) == 0 {
		return nil, nil, nil
	}
	if err := service.ValidateAnthropicMessagesTopLevelFields(normalized); err != nil {
		return nil, nil, err
	}
	return normalized, fields, nil
}

func compatibleMessagesBody(raw []byte) []byte {
	if len(raw) > enterpriseMessagesMaxBytes {
		return nil
	}
	return service.StripEnterpriseMessagesMetadata(raw)
}

// Run on the unmodified, duplicate-checked body before model routing or any
// compatibility rewrite. JSON keys are decoded, values and nested keys ignored.
func rejectEnterpriseMessages(c *gin.Context, raw []byte, policy service.EnterpriseMessagesPolicy) bool {
	if policy.LimitBody && len(raw) > policy.MaxMiB<<20 {
		MarkIngressRejected(c, "enterprise_body_limit")
		c.AbortWithStatusJSON(http.StatusRequestEntityTooLarge, gin.H{"type": "error", "error": gin.H{"type": "request_too_large", "message": fmt.Sprintf("Request body exceeds the enterprise limit of %d MiB", policy.MaxMiB)}})
		return true
	}
	if !policy.BlockFields {
		return false
	}
	blocked := policy.BlockedField(raw)
	if blocked == "" {
		return false
	}
	MarkIngressRejected(c, "enterprise_field_blocked")
	writeGatewayInvalidRequest(c, http.StatusBadRequest, "Top-level field "+blocked+" is disabled by enterprise policy")
	c.Abort()
	return true
}
