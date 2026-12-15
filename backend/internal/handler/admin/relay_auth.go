package admin

import (
	"context"
	"strconv"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/response"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
)

// POST /api/v1/admin/accounts/:id/relay-auth-check
func (h *AccountHandler) RelayAuthCheck(c *gin.Context) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	var check service.RelayAuthCheck
	if err != nil || id <= 0 || c.ShouldBindJSON(&check) != nil {
		response.BadRequest(c, "Invalid relay check")
		return
	}
	if h.accountTestService == nil {
		response.InternalError(c, "Probe service unavailable")
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()
	result, err := h.accountTestService.CheckRelayAuth(ctx, id, check)
	if err != nil {
		response.Error(c, 503, "Relay check unavailable")
		return
	}
	response.Success(c, result)
}
