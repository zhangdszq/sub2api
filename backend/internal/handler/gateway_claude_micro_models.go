package handler

import (
	"github.com/Wei-Shaw/sub2api/internal/pkg/claude"
	"github.com/gin-gonic/gin"
)

func (h *GatewayHandler) filterModelsForInjectionMode(c *gin.Context, modelIDs []string) []string {
	// The requested change applies to collection discovery. Keep exact model
	// retrieval, like explicit inference requests, on its existing path.
	if c.Param("model") != "" {
		return modelIDs
	}
	return h.gatewayService.FilterClaudeModelsForInjectionMode(c.Request.Context(), modelIDs)
}

func (h *GatewayHandler) writeInjectionAwareModelsList(c *gin.Context, platform string, modelIDs []string) {
	writeModelsList(c, platform, h.filterModelsForInjectionMode(c, modelIDs))
}

func (h *GatewayHandler) writeInjectionAwareClaudeDefaults(c *gin.Context) {
	modelIDs := make([]string, 0, len(claude.DefaultModels))
	for _, model := range claude.DefaultModels {
		modelIDs = append(modelIDs, model.ID)
	}
	filtered := h.filterModelsForInjectionMode(c, modelIDs)
	if len(filtered) == len(modelIDs) {
		writeModelsListResponse(c, claude.DefaultModels)
		return
	}
	allowed := make(map[string]bool, len(filtered))
	for _, modelID := range filtered {
		allowed[modelID] = true
	}
	models := make([]claude.Model, 0, len(filtered))
	for _, model := range claude.DefaultModels {
		if allowed[model.ID] {
			models = append(models, model)
		}
	}
	writeModelsListResponse(c, models)
}
