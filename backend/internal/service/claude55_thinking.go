package service

import (
	"fmt"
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

// Normalize only after model mapping. Messages and count_tokens must see
// the same settings, even for clients that preserve the native protocol.
func (policy anthropicRequestPolicy) prepareClaudeMessages(parsed *ParsedRequest, model string) (*ParsedRequest, error) {
	body := parsed.Body.Bytes()
	// Only migrate a positive request for thinking. A client that explicitly
	// disabled it must not be opted in. Adaptive has no exact budget equivalent.
	if (claude.IsHaiku55(model) || claude.IsOpus55(model)) && gjson.GetBytes(body, "thinking.type").String() == "enabled" {
		if b := gjson.GetBytes(body, "thinking.budget_tokens"); b.Exists() && (b.Type != gjson.Number || b.Int() <= 0 || float64(b.Int()) != b.Num) {
			return nil, fmt.Errorf("thinking.budget_tokens must be a positive integer")
		}
		body = adaptThinkingToClaude55(body, model)
		if gjson.GetBytes(body, "thinking.budget_tokens").Exists() {
			return nil, fmt.Errorf("thinking.budget_tokens is not supported with adaptive thinking")
		}
		// Keep the original request intact if a later attempt maps to another model.
		out, err := parsed.CloneForBody(body)
		if err != nil {
			return nil, fmt.Errorf("invalid adaptive thinking request: %w", err)
		}
		out.Model, out.OnUpstreamAccepted = parsed.Model, parsed.OnUpstreamAccepted
		parsed = out
	}
	if err := policy.validateClaudeRequestSettings(body, model); err != nil {
		return nil, err
	}
	return parsed, nil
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
