package service

import "github.com/tidwall/gjson"

type anthropicStreamIterationSnapshot struct {
	total      ClaudeUsage
	compaction ClaudeUsage
}

func readAnthropicStreamIterationSnapshot(usage gjson.Result) *anthropicStreamIterationSnapshot {
	total, compaction, ok := anthropicIterationUsage(usage)
	if !ok {
		return nil
	}
	return &anthropicStreamIterationSnapshot{total: total, compaction: compaction}
}

// Anthropic's message_delta may omit iterations. Its top-level counters then
// update only the non-compaction portion of the last complete snapshot.
type anthropicStreamIterationState struct {
	topLevel   ClaudeUsage
	compaction ClaudeUsage
}

func (u *ClaudeUsage) applyAnthropicIterationSnapshot(total, compaction ClaudeUsage) {
	top := total
	top.InputTokens -= compaction.InputTokens
	top.OutputTokens -= compaction.OutputTokens
	top.CacheCreationInputTokens -= compaction.CacheCreationInputTokens
	top.CacheReadInputTokens -= compaction.CacheReadInputTokens
	top.CacheCreation5mTokens -= compaction.CacheCreation5mTokens
	top.CacheCreation1hTokens -= compaction.CacheCreation1hTokens
	state := anthropicStreamIterationState{topLevel: top, compaction: compaction}
	state.publish(u)
	u.streamIterations = nil
	if compaction.hasObservedTokens() {
		u.streamIterations = &state
	}
}

func (u *ClaudeUsage) streamTopLevelUsage() *ClaudeUsage {
	if state := u.streamIterations; state != nil {
		return &state.topLevel
	}
	return u
}

func (u *ClaudeUsage) refreshStreamIterationTotals() {
	if state := u.streamIterations; state != nil {
		state.publish(u)
	}
}

func (state *anthropicStreamIterationState) publish(u *ClaudeUsage) {
	sum := state.topLevel
	if !addAnthropicIterationTokens(&sum, state.compaction) {
		return
	}
	u.InputTokens, u.OutputTokens = sum.InputTokens, sum.OutputTokens
	u.CacheCreationInputTokens, u.CacheReadInputTokens = sum.CacheCreationInputTokens, sum.CacheReadInputTokens
	u.CacheCreation5mTokens, u.CacheCreation1hTokens = sum.CacheCreation5mTokens, sum.CacheCreation1hTokens
	if sum.UpstreamCacheTTLObserved {
		if !u.UpstreamCacheTTLObserved || sum.UpstreamCacheCreation1hTokens > u.UpstreamCacheCreation1hTokens {
			u.UpstreamCacheCreation1hTokens = sum.UpstreamCacheCreation1hTokens
		}
		u.UpstreamCacheTTLObserved = true
	}
	u.cacheCreationInputTokensPresent = true
	u.cacheCreationInputTokensFromDetails = false
}
