package admin

import (
	"net/http"

	"github.com/Wei-Shaw/sub2api/internal/pkg/response"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
)

func (h *SettingHandler) EnterpriseMessagesPolicy(c *gin.Context) {
	ctx := c.Request.Context()
	if c.Request.Method == http.MethodPut {
		var in struct {
			BlockFields *bool    `json:"blockFields"`
			Fields      []string `json:"fields"`
			LimitBody   *bool    `json:"limitBody"`
			MaxMiB      int      `json:"maxMiB"`
		}
		if c.ShouldBindJSON(&in) != nil || in.BlockFields == nil || in.LimitBody == nil {
			response.BadRequest(c, "Incomplete messages policy")
			return
		}
		p := service.EnterpriseMessagesPolicy{BlockFields: *in.BlockFields, Fields: in.Fields, LimitBody: *in.LimitBody, MaxMiB: in.MaxMiB}
		if !p.Valid() {
			response.BadRequest(c, "Invalid messages policy")
			return
		}
		if err := h.settingService.SaveEnterprisePolicy(ctx, p); err != nil {
			response.ErrorFrom(c, err)
			return
		}
	}
	p, err := h.settingService.EnterprisePolicy(ctx, true)
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	c.Header("Cache-Control", "no-store")
	response.Success(c, p)
}
