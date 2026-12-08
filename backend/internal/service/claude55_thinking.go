package service

import (
	"strings"

	"github.com/Wei-Shaw/sub2api/internal/pkg/claude"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// adaptThinkingToClaude55 replaces a thinking mode that a Claude 5.5 model
// rejects with the nearest mode it accepts: enabled becomes adaptive without
// budget_tokens, and on Sonnet 5.5 disabled becomes between_tools. Other modes
// are left for validateClaude55Request to judge.
func adaptThinkingToClaude55(body []byte, model string) []byte {
	if !isClaude55SignedThinkingModel(model) {
		return body
	}
	switch gjson.GetBytes(body, "thinking.type").String() {
	case "enabled":
		body, _ = sjson.SetBytes(body, "thinking.type", "adaptive")
		body, _ = sjson.DeleteBytes(body, "thinking.budget_tokens")
	case "disabled":
		if claude.IsSonnet55(model) {
			body, _ = sjson.SetBytes(body, "thinking.type", "between_tools")
		}
	}
	return body
}

// shouldApplyClaude55DefaultLowEffort checks whether the request's group is configured
// to default claude-sonnet-5-5 requests without explicit effort/thinking to effort="low".
func (s *GatewayService) shouldApplyClaude55DefaultLowEffort(groupID *int64) bool {
	if s == nil || s.cfg == nil {
		return false
	}
	return s.cfg.IsClaude55DefaultLowEffortGroup(groupID)
}

// applyClaude55DefaultLowEffort sets output_config.effort="low" for Claude 5 / 5.5 / Fable 5
// family requests that omitted both output_config.effort and thinking.type, avoiding implicit
// adaptive thinking latency spikes while preserving explicit caller controls.
func applyClaude55DefaultLowEffort(body []byte, model string) ([]byte, bool) {
	if !claude.SupportsClaude5LowEffort(model) {
		return body, false
	}
	if strings.TrimSpace(gjson.GetBytes(body, "output_config.effort").String()) != "" {
		return body, false
	}
	if strings.TrimSpace(gjson.GetBytes(body, "thinking.type").String()) != "" {
		return body, false
	}
	updated, err := sjson.SetBytes(body, "output_config.effort", "low")
	if err != nil {
		return body, false
	}
	return updated, true
}
