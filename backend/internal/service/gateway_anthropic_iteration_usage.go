package service

import (
	"encoding/json"
	"math"

	"github.com/tidwall/gjson"
)

// anthropicIterationUsage reads a complete compaction snapshot. Top-level usage
// already includes regular message iterations. Advisor and fallback iterations
// require their own model pricing and cannot be charged as a single model.
func anthropicIterationUsage(usageNode gjson.Result) (total, compaction ClaudeUsage, ok bool) {
	iterations := usageNode.Get("iterations")
	if !iterations.IsArray() || !iterations.Get(`#(type=="compaction")`).Exists() {
		return ClaudeUsage{}, ClaudeUsage{}, false
	}
	var rows []struct {
		Type          string `json:"type"`
		Model         string `json:"model"`
		Input         *int   `json:"input_tokens"`
		Output        *int   `json:"output_tokens"`
		CacheRead     int    `json:"cache_read_input_tokens"`
		CacheCreation int    `json:"cache_creation_input_tokens"`
		TTL           struct {
			Short int `json:"ephemeral_5m_input_tokens"`
			Long  int `json:"ephemeral_1h_input_tokens"`
		} `json:"cache_creation"`
	}
	if err := json.Unmarshal([]byte(iterations.Raw), &rows); err != nil {
		return ClaudeUsage{}, ClaudeUsage{}, false
	}
	var model string
	hasCompaction := false
	for _, row := range rows {
		if (row.Type != "compaction" && row.Type != "message") || row.Input == nil || row.Output == nil {
			return ClaudeUsage{}, ClaudeUsage{}, false
		}
		if row.Model != "" {
			if model != "" && model != row.Model {
				return ClaudeUsage{}, ClaudeUsage{}, false
			}
			model = row.Model
		}
		if min(*row.Input, *row.Output, row.CacheRead, row.CacheCreation, row.TTL.Short, row.TTL.Long) < 0 ||
			row.TTL.Short > math.MaxInt-row.TTL.Long {
			return ClaudeUsage{}, ClaudeUsage{}, false
		}
		if row.CacheCreation == 0 {
			row.CacheCreation = row.TTL.Short + row.TTL.Long
		}
		usage := ClaudeUsage{
			InputTokens:              *row.Input,
			OutputTokens:             *row.Output,
			CacheReadInputTokens:     row.CacheRead,
			CacheCreationInputTokens: row.CacheCreation,
			CacheCreation5mTokens:    row.TTL.Short,
			CacheCreation1hTokens:    row.TTL.Long,
		}
		if !addAnthropicIterationTokens(&total, usage) {
			return ClaudeUsage{}, ClaudeUsage{}, false
		}
		if row.Type == "compaction" {
			hasCompaction = true
			// The subset cannot overflow after adding the row to the full total.
			addAnthropicIterationTokens(&compaction, usage)
		}
	}
	if !hasCompaction {
		return ClaudeUsage{}, ClaudeUsage{}, false
	}
	// Some snapshots report the TTL breakdown only at the top level.
	// Carry that evidence separately, without adding the same tokens to billing twice.
	if long := usageNode.Get("cache_creation.ephemeral_1h_input_tokens").Int(); long > int64(total.CacheCreation1hTokens) && long <= math.MaxInt {
		total.UpstreamCacheTTLObserved = true
		total.UpstreamCacheCreation1hTokens = int(long)
	}
	return total, compaction, true
}

func addAnthropicIterationTokens(total *ClaudeUsage, part ClaudeUsage) bool {
	if part.InputTokens > math.MaxInt-total.InputTokens || part.OutputTokens > math.MaxInt-total.OutputTokens ||
		part.CacheReadInputTokens > math.MaxInt-total.CacheReadInputTokens || part.CacheCreationInputTokens > math.MaxInt-total.CacheCreationInputTokens ||
		part.CacheCreation5mTokens > math.MaxInt-total.CacheCreation5mTokens || part.CacheCreation1hTokens > math.MaxInt-total.CacheCreation1hTokens {
		return false
	}
	total.InputTokens += part.InputTokens
	total.OutputTokens += part.OutputTokens
	total.CacheReadInputTokens += part.CacheReadInputTokens
	total.CacheCreationInputTokens += part.CacheCreationInputTokens
	total.CacheCreation5mTokens += part.CacheCreation5mTokens
	total.CacheCreation1hTokens += part.CacheCreation1hTokens
	total.cacheCreationInputTokensPresent = true
	return true
}
