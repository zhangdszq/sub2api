package handler

import (
	"context"
	"slices"
	"strings"

	"github.com/Wei-Shaw/sub2api/internal/pkg/claude"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
)

func (h *GatewayHandler) filterModelsForInjectionMode(c *gin.Context, modelIDs []string) []string {
	// Other platform groups retain their existing single-model lookup behavior.
	if c.Param("model") != "" {
		return modelIDs
	}
	return h.gatewayService.FilterClaudeModelsForInjectionMode(c.Request.Context(), modelIDs)
}

func (h *GatewayHandler) writeInjectionAwareModelsList(c *gin.Context, platform string, modelIDs []string) {
	writeModelsList(c, platform, h.filterModelsForInjectionMode(c, modelIDs))
}

// claudeCatalog resolves the public IDs for both discovery and inference. A regular
// inference ID does not need the account scan that only appends [1m] variants.
func (h *GatewayHandler) claudeCatalog(ctx context.Context, groupID *int64, group *service.Group, platform string, expandLongContext bool) ([]string, bool) {
	var ids []string
	defaultMetadata := false
	if platform == service.PlatformComposite {
		ids = h.compositeAvailableModels(ctx, groupID, "", true)
		if len(ids) == 0 {
			ids = defaultModelIDsForPlatform(platform)
		}
	} else {
		ids = h.gatewayService.GetAvailableModels(ctx, groupID, platform)
		if group.ModelAllowlistEnabled() {
			ids = modelListingSource(platform, ids, claude.DefaultModelIDs())
		} else if len(ids) == 0 {
			ids = claude.DefaultModelIDs()
			defaultMetadata = true
		}
		if expandLongContext {
			expanded := h.gatewayService.ExpandAnthropicLongContextModels(ctx, group, ids)
			defaultMetadata = defaultMetadata && len(expanded) == len(ids)
			ids = expanded
		}
	}
	if group.ModelAllowlistEnabled() {
		ids = group.ModelAllowlist.FilterForListing(ids)
	}
	return h.gatewayService.FilterClaudeModelsForInjectionMode(ctx, ids), defaultMetadata
}

func (h *GatewayHandler) IsListedClaudeModel(ctx context.Context, group *service.Group, model string) bool {
	ids, _ := h.claudeCatalog(ctx, &group.ID, group, group.Platform, strings.HasSuffix(model, "[1m]"))
	return slices.Contains(ids, model)
}

func writeClaudeDefaults(c *gin.Context, filtered []string) {
	if len(filtered) == len(claude.DefaultModels) {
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
