package service

import (
	"context"
	"log/slog"
	"slices"
	"strings"
)

// Persist only model IDs from a successful fetchAvailableModels response. Quota
// percentages are not a catalog: Google can omit quotaInfo for an available model.
const AntigravityCatalogKey = "antigravity_available_models"

func (s *AccountUsageService) saveAntigravityCatalog(ctx context.Context, account *Account, result *QuotaResult) {
	if result == nil || s.accountRepo == nil || result.UsageInfo == nil || result.UsageInfo.IsForbidden {
		return
	}
	// 配额汇总失败只缺分组窗口，fetchAvailableModels 本身成功，模型目录仍然可信。
	if code := result.UsageInfo.ErrorCode; code != "" && code != errorCodeQuotaSummaryFailed {
		return
	}
	models, ok := result.Raw["models"].(map[string]any)
	if !ok {
		return
	}
	ids := make(map[string]any, len(models))
	for id := range models {
		id = strings.TrimPrefix(id, "models/")
		if isAntigravityGeminiModel(id) && IsSafeGeminiModelPathSegment(id) {
			ids[id] = true
		}
	}
	old, known := account.Extra[AntigravityCatalogKey].(map[string]any)
	if known && len(ids) == len(old) {
		changed := false
		for id := range ids {
			if old[id] != true {
				changed = true
				break
			}
		}
		if !changed {
			return
		}
	}
	if err := s.accountRepo.UpdateExtra(ctx, account.ID, map[string]any{AntigravityCatalogKey: ids}); err != nil {
		slog.Warn("failed to save Antigravity catalog", "account_id", account.ID, "error", err)
	}
}

// Do not broaden a custom mapping. Resolve aliases and thinking variants the same
// way as ForwardGemini, then intersect with Google's account-specific catalog.
func (a *Account) advertisesGeminiModel(model string, group *Group) bool {
	if !isAntigravityGeminiModel(model) || !IsSafeGeminiModelPathSegment(model) || strings.Contains(model, "*") {
		return false
	}
	mapped := resolveAntigravityTarget(a, model, "")
	if mapped == "" || !group.AllowsAntigravityGeminiListing(model) || !group.allowsAntigravityScope(mapped) {
		return false
	}
	// Regional relay keys have no Google quota endpoint.
	if a.Type != AccountTypeOAuth {
		return true
	}
	ids, _ := a.Extra[AntigravityCatalogKey].(map[string]any)
	return ids[mapped] == true
}

func (g *Group) AllowsAntigravityGeminiListing(model string) bool {
	if g == nil {
		return true
	}
	if g.ModelAllowlistEnabled() && !g.ModelAllowlist.Allows(model) {
		return false
	}
	return g.allowsAntigravityScope(model)
}

func (g *Group) allowsAntigravityScope(model string) bool {
	if g == nil || g.Platform != PlatformAntigravity {
		return true
	}
	if !isAntigravityGeminiModel(model) {
		return len(g.SupportedModelScopes) == 0 || slices.Contains(g.SupportedModelScopes, "claude")
	}
	scope := "gemini_text"
	if isAntigravityGeminiImageModel(model) || isImageGenerationModel(model) || strings.Contains(model, "nano-banana") {
		if !g.AllowImageGeneration {
			return false
		}
		scope = "gemini_image"
	}
	return len(g.SupportedModelScopes) == 0 || slices.Contains(g.SupportedModelScopes, scope)
}
