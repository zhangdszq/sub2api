package service

import (
	"context"
	"fmt"
	"strings"

	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
)

// selectAccountWithScheduler 是 OpenAI 兼容入口（Responses / Chat Completions / Messages 调度 /
// Images / Embeddings 等）的统一选号函数：先在 Key 自身分组选号，选不到可用账号时按
// gateway_cross_pool_overflow.go 的规则到溢出分组再选一次。
//
// 溢出选号不携带 previous_response_id 与会话哈希：上一轮响应只存在于主池账号上，
// 溢出账号也不读写粘性会话。带不可迁移 previous_response_id 的续链请求不溢出。
func (s *OpenAIGatewayService) selectAccountWithScheduler(
	ctx context.Context,
	groupID *int64,
	previousResponseID string,
	sessionHash string,
	requestedModel string,
	excludedIDs map[int64]struct{},
	requiredTransport OpenAIUpstreamTransport,
	requiredCapability OpenAIEndpointCapability,
	requiredImageCapability OpenAIImagesCapability,
	requireCompact bool,
	platform string,
	previousResponseCanMove bool,
	useUpstreamTokenCost bool,
) (*AccountSelectionResult, OpenAIAccountScheduleDecision, error) {
	var aliasErr error
	ctx, aliasErr = s.withChannelAlias(ctx, groupID, requestedModel)
	if aliasErr != nil {
		return nil, OpenAIAccountScheduleDecision{}, aliasErr
	}
	selection, decision, err := s.selectAccountWithSchedulerInGroup(ctx, groupID, previousResponseID, sessionHash,
		requestedModel, excludedIDs, requiredTransport, requiredCapability, requiredImageCapability,
		requireCompact, platform, previousResponseCanMove, useUpstreamTokenCost)
	scope := apiKeyOverflowScopeFromContext(ctx)
	if scope == nil {
		return selection, decision, err
	}
	var overflow *Group
	continuationPinned := strings.TrimSpace(previousResponseID) != "" && !previousResponseCanMove
	if !continuationPinned && crossPoolOverflowWanted(selection, err) {
		overflow = resolveCrossPoolOverflowGroup(ctx, groupID, requestedModel, s.lookupCrossPoolOverflowGroup)
	}
	if overflow == nil {
		noteCrossPoolOverflowOutcome(scope, selection, false, 0, requestedModel)
		return selection, decision, err
	}
	overflowCtx, lookupErr := s.withChannelAlias(withCrossPoolOverflowPass(ctx), &overflow.ID, requestedModel)
	// An overflow group without its own mapping cannot interpret the primary group's private alias.
	if lookupErr != nil || (hasChannelAlias(ctx) && !hasChannelAlias(overflowCtx)) {
		noteCrossPoolOverflowOutcome(scope, selection, false, 0, requestedModel)
		return selection, decision, err
	}
	overflowSelection, overflowDecision, overflowErr := s.selectAccountWithSchedulerInGroup(
		overflowCtx, &overflow.ID, "", "", requestedModel, excludedIDs, requiredTransport,
		requiredCapability, requiredImageCapability, requireCompact, platform, previousResponseCanMove, useUpstreamTokenCost)
	chosen, chosenErr, used := pickCrossPoolOverflow(selection, err, overflowSelection, overflowErr)
	if used {
		decision = overflowDecision
	}
	noteCrossPoolOverflowOutcome(scope, chosen, used, overflow.ID, requestedModel)
	return chosen, decision, chosenErr
}

// lookupCrossPoolOverflowGroup 读取分组：认证分组直接复用 ctx，其它分组走调度快照。
func (s *OpenAIGatewayService) lookupCrossPoolOverflowGroup(ctx context.Context, groupID int64) (*Group, error) {
	if group, ok := ctx.Value(ctxkey.Group).(*Group); ok && IsGroupContextValid(group) && group.ID == groupID {
		return group, nil
	}
	if s == nil || s.schedulerSnapshot == nil {
		return nil, fmt.Errorf("group %d: scheduler snapshot unavailable", groupID)
	}
	group, err := s.schedulerSnapshot.GetGroupByIDLite(ctx, groupID)
	if err != nil {
		return nil, err
	}
	if group == nil {
		return nil, ErrGroupNotFound
	}
	return group, nil
}
