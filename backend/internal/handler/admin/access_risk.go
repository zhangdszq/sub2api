package admin

import (
	"net/http"
	"net/netip"
	"strconv"

	"github.com/Wei-Shaw/sub2api/internal/pkg/response"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
)

func (h *OpsHandler) AccessRisk(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	risk := h.opsService.AccessRisk()
	if risk == nil {
		response.Error(c, http.StatusServiceUnavailable, "Access risk unavailable")
		return
	}
	ctx := c.Request.Context()
	if c.Request.Method == http.MethodPut {
		var in struct {
			IP      string `json:"ip"`
			Blocked *bool  `json:"blocked"`
		}
		if c.ShouldBindJSON(&in) != nil || in.Blocked == nil || !service.BlockableIP(in.IP) {
			response.BadRequest(c, "Expected a public IP and an explicit blocked state")
			return
		}
		if err := risk.SetBlocked(ctx, in.IP, *in.Blocked); err != nil {
			response.Error(c, 500, "Failed to confirm IP policy")
			return
		}
		response.Success(c, in)
		return
	}
	f := service.AccessFilter{IP: c.Query("ip"), Platform: c.Query("platform"), Category: c.Query("category")}
	page, err := strconv.Atoi(c.DefaultQuery("page", "1"))
	if err != nil || page < 1 || page > 500 || len(f.Platform) > 64 || len(f.Category) > 64 {
		response.BadRequest(c, "Invalid filter")
		return
	}
	f.Page = page
	if f.IP != "" {
		addr, err := netip.ParseAddr(f.IP)
		if err != nil || addr.Zone() != "" {
			response.BadRequest(c, "Invalid IP")
			return
		}
		f.IP = addr.Unmap().String()
	}
	if status := c.Query("status"); status != "" {
		f.Status, err = strconv.Atoi(status)
		if err != nil || f.Status < 100 || f.Status > 599 {
			response.BadRequest(c, "Invalid status")
			return
		}
	}
	result, err := risk.Report(ctx, f)
	if err != nil {
		response.Error(c, 500, "Failed to query access events")
		return
	}
	response.Success(c, result)
}

func (h *OpsHandler) AccessRiskDetail(c *gin.Context) {
	c.Header("Cache-Control", "private, no-store")
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id < 1 {
		response.BadRequest(c, "Invalid event ID")
		return
	}
	risk := h.opsService.AccessRisk()
	if risk == nil {
		response.Error(c, http.StatusServiceUnavailable, "Access risk unavailable")
		return
	}
	detail, err := risk.Detail(c.Request.Context(), id)
	if err != nil {
		response.Error(c, 500, "Failed to query access event")
		return
	}
	if detail == nil {
		response.Error(c, 404, "Access event expired or not found")
		return
	}
	response.Success(c, detail)
}
