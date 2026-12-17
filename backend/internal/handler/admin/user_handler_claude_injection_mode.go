package admin

import (
	"strconv"

	"github.com/Wei-Shaw/sub2api/internal/pkg/response"
	"github.com/gin-gonic/gin"
)

type claudeInjectionModeResponse struct {
	Mode string `json:"mode"`
}
type updateClaudeInjectionModeRequest struct {
	Mode string `json:"mode" binding:"required,oneof=MICRO FULL ZERO"`
}

func (h *UserHandler) claudeInjectionModeUserID(c *gin.Context) (int64, bool) {
	userID, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || userID <= 0 {
		response.BadRequest(c, "invalid user id")
		return 0, false
	}
	if h.settingService == nil || h.adminService == nil {
		response.InternalError(c, "settings service unavailable")
		return 0, false
	}
	if _, err := h.adminService.GetUser(c.Request.Context(), userID); err != nil {
		response.ErrorFrom(c, err)
		return 0, false
	}
	return userID, true
}

// GetClaudeInjectionMode handles GET /api/v1/admin/users/:id/claude-injection-mode.
func (h *UserHandler) GetClaudeInjectionMode(c *gin.Context) {
	userID, ok := h.claudeInjectionModeUserID(c)
	if !ok {
		return
	}
	mode, err := h.settingService.GetClaudeOAuthInjectionModeForUser(c.Request.Context(), userID)
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	response.Success(c, claudeInjectionModeResponse{Mode: mode})
}

// UpdateClaudeInjectionMode handles PUT /api/v1/admin/users/:id/claude-injection-mode.
func (h *UserHandler) UpdateClaudeInjectionMode(c *gin.Context) {
	userID, ok := h.claudeInjectionModeUserID(c)
	if !ok {
		return
	}
	var req updateClaudeInjectionModeRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		response.BadRequest(c, "mode must be MICRO, FULL or ZERO")
		return
	}
	if err := h.settingService.SetClaudeOAuthInjectionModeForUser(c.Request.Context(), userID, req.Mode); err != nil {
		response.ErrorFrom(c, err)
		return
	}
	response.Success(c, claudeInjectionModeResponse{Mode: req.Mode})
}
