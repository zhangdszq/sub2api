package service

import (
	"context"

	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
)

// FilterClaudeModelsForInjectionMode changes discovery only. It must not be used
// for scheduling or model admission: explicitly requested models stay untouched.
// Filter after shared catalogue lookup so one enterprise cannot alter another's list.
func (s *GatewayService) FilterClaudeModelsForInjectionMode(ctx context.Context, modelIDs []string) []string {
	if ctx == nil || len(modelIDs) == 0 {
		return modelIDs
	}
	if _, trusted := TrustedClaudeInjectionModeFromContext(ctx); !trusted {
		userID, ok := ctx.Value(ctxkey.UserID).(int64)
		if !ok || userID <= 0 {
			return modelIDs
		}
	}
	if !s.claudeOAuthMinimalSystemEnabled(ctx) {
		return modelIDs
	}
	filtered := make([]string, 0, len(modelIDs))
	for _, modelID := range modelIDs {
		switch modelID {
		case "claude-opus-4-5-20251101", "claude-sonnet-4-5-20250929":
			// These exact models repeatedly failed the MICRO live audit.
			// Do not match aliases, versions or other model families by prefix.
			continue
		}
		filtered = append(filtered, modelID)
	}
	return filtered
}
