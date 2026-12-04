package service

import (
	"context"
	"strings"

	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	"github.com/gin-gonic/gin"
)

const extraKeyAnyTokenPromptPassthrough = "anytoken_prompt_passthrough"

// isPromptPassthrough reports whether the current request should skip Claude Code OAuth
// mimicry & system prompt block injection (pure prompt passthrough mode).
//
// Precedence:
//  1. Account-level pool override (`account.Extra["anytoken_prompt_passthrough"]`) — authoritative
//     so composite department groups can isolate passthrough per underlying cluster/pool.
//  2. Request group flag (`group.PromptPassthrough`) from ctx or gin request context — covers
//     single-pool keys and regional worker relay groups.
//  3. Default false (follow global gateway settings).
func (s *GatewayService) isPromptPassthrough(ctx context.Context, c *gin.Context, account *Account) bool {
	if account != nil && account.Extra != nil {
		if raw, exists := account.Extra[extraKeyAnyTokenPromptPassthrough]; exists && raw != nil {
			switch v := raw.(type) {
			case bool:
				return v
			case string:
				switch strings.ToLower(strings.TrimSpace(v)) {
				case "true", "1":
					return true
				case "false", "0":
					return false
				}
			}
		}
	}
	if ctx != nil {
		if group, ok := ctx.Value(ctxkey.Group).(*Group); ok && IsGroupContextValid(group) && group.PromptPassthrough {
			return true
		}
	}
	if c != nil && c.Request != nil {
		if group, ok := c.Request.Context().Value(ctxkey.Group).(*Group); ok && IsGroupContextValid(group) && group.PromptPassthrough {
			return true
		}
	}
	return false
}
