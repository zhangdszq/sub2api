package service

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync/atomic"

	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
)

// 跨号池满载溢出（AnyToken 桥接 3.1 契约）。
//
// Key 配置了 overflow_group_id 时，若在 Key 自身分组里选不到可用账号（全部不可调度/满载/限流，
// 含分组内 failover 耗尽后的排除），就在溢出分组里再选一次：
//   - 只溢出一跳：溢出选号直接调用分组内选号函数，不会再次触发溢出；
//   - 溢出分组必须 active、与 Key 分组同平台；Claude Code 专属分组对非 CC 客户端不溢出（否则会链式降级）；
//   - 请求模型必须通过溢出分组自己的模型白名单，模型路由在溢出选号里按严格模式执行；
//   - 计费倍率仍按 Key 自身分组（计费只读 APIKey.Group，选号不改它）；
//   - 溢出选中的账号不建立粘性会话绑定，主池恢复后流量自然回来。

type apiKeyOverflowScopeKey struct{}
type crossPoolOverflowPassKey struct{}

// apiKeyOverflowScope 是一次请求内的溢出配置与最近一次选号结论。
// 鉴权中间件安装，选号钩子写入，粘性绑定读取（同一请求内顺序执行，字段用原子量保证并发读安全）。
type apiKeyOverflowScope struct {
	keyGroupID      int64
	overflowGroupID int64
	// overflowAccountID 是最近一次选号来自溢出分组时选中的账号；主池选中或未选中时为 0。
	overflowAccountID atomic.Int64
}

// WithAPIKeyOverflowScope 为配置了溢出分组的 Key 安装请求级溢出作用域；未配置时原样返回。
func WithAPIKeyOverflowScope(ctx context.Context, apiKey *APIKey) context.Context {
	if ctx == nil || apiKey == nil {
		return ctx
	}
	ctx = withAuthenticatedTierRestrictions(ctx, apiKey.Group)
	if apiKey.GroupID == nil || apiKey.OverflowGroupID == nil {
		return ctx
	}
	keyGroupID, overflowGroupID := *apiKey.GroupID, *apiKey.OverflowGroupID
	if keyGroupID <= 0 || overflowGroupID <= 0 || keyGroupID == overflowGroupID {
		return ctx
	}
	return context.WithValue(ctx, apiKeyOverflowScopeKey{}, &apiKeyOverflowScope{
		keyGroupID:      keyGroupID,
		overflowGroupID: overflowGroupID,
	})
}

func apiKeyOverflowScopeFromContext(ctx context.Context) *apiKeyOverflowScope {
	if ctx == nil {
		return nil
	}
	scope, _ := ctx.Value(apiKeyOverflowScopeKey{}).(*apiKeyOverflowScope)
	return scope
}

func withCrossPoolOverflowPass(ctx context.Context) context.Context {
	return context.WithValue(ctx, crossPoolOverflowPassKey{}, true)
}

// isCrossPoolOverflowPass 报告当前是否处于溢出分组的选号过程：此时不读写粘性会话，模型路由按严格模式执行。
func isCrossPoolOverflowPass(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	pass, _ := ctx.Value(crossPoolOverflowPassKey{}).(bool)
	return pass
}

// stickyBindingSuppressed 报告是否应跳过为 accountID 写粘性会话：溢出选号过程中，
// 或本请求最近一次选号来自溢出分组且选中的正是该账号。
func stickyBindingSuppressed(ctx context.Context, accountID int64) bool {
	if isCrossPoolOverflowPass(ctx) {
		return true
	}
	scope := apiKeyOverflowScopeFromContext(ctx)
	return scope != nil && accountID > 0 && scope.overflowAccountID.Load() == accountID
}

// crossPoolOverflowGroupLookup 按 ID 取分组（优先复用 ctx 中的认证分组）。
type crossPoolOverflowGroupLookup func(ctx context.Context, groupID int64) (*Group, error)

// resolveCrossPoolOverflowGroup 返回本次选号可用的溢出分组；不满足任一条件时返回 nil。
// 只有对 Key 自身分组的选号才会溢出（Claude Code 降级、无效请求降级等其它分组不溢出）。
func resolveCrossPoolOverflowGroup(ctx context.Context, groupID *int64, requestedModel string, lookup crossPoolOverflowGroupLookup) *Group {
	scope := apiKeyOverflowScopeFromContext(ctx)
	if scope == nil || groupID == nil || *groupID != scope.keyGroupID || lookup == nil {
		return nil
	}
	keyGroup, err := lookup(ctx, scope.keyGroupID)
	if err != nil {
		slog.Warn("cross_pool_overflow.key_group_lookup_failed", "group_id", scope.keyGroupID, "error", err)
		return nil
	}
	overflow, err := lookup(ctx, scope.overflowGroupID)
	if err != nil {
		slog.Warn("cross_pool_overflow.group_lookup_failed", "overflow_group_id", scope.overflowGroupID, "error", err)
		return nil
	}
	if reason := crossPoolOverflowRejection(ctx, keyGroup, overflow, requestedModel); reason != "" {
		slog.Info("cross_pool_overflow.skipped", "group_id", scope.keyGroupID,
			"overflow_group_id", scope.overflowGroupID, "model", requestedModel, "reason", reason)
		return nil
	}
	return overflow
}

func crossPoolOverflowRejection(ctx context.Context, keyGroup, overflow *Group, requestedModel string) string {
	switch {
	case overflow == nil:
		return "overflow_group_missing"
	case overflow.Status != StatusActive:
		return "overflow_group_inactive"
	case keyGroup == nil || overflow.Platform != keyGroup.Platform:
		return "platform_mismatch"
	case overflow.ClaudeCodeOnly && !IsClaudeCodeClient(ctx):
		return "claude_code_only"
	}
	for _, model := range crossPoolOverflowModels(ctx, requestedModel) {
		if !overflow.ModelAllowlist.Allows(model) {
			return "model_not_allowed"
		}
	}
	return ""
}

// crossPoolOverflowModels 返回需要通过溢出分组白名单的模型名：调度模型与客户端书写的公开模型名。
func crossPoolOverflowModels(ctx context.Context, requestedModel string) []string {
	models := []string{requestedModel}
	if public, _ := ctx.Value(ctxkey.RequestedPublicModel).(string); strings.TrimSpace(public) != "" && public != requestedModel {
		models = append(models, public)
	}
	return models
}

// crossPoolOverflowWanted 报告主池选号结果是否需要尝试溢出：选不到账号、等待队列已满，
// 或只能排队等待（满载）。粘性会话等待与 stand-in 回切保持原样，避免打断缓存亲和。
func crossPoolOverflowWanted(selection *AccountSelectionResult, err error) bool {
	if err != nil {
		return errors.Is(err, ErrNoAvailableAccounts) || errors.Is(err, ErrNoAvailableCompactAccounts) ||
			errors.Is(err, ErrAccountWaitQueueFull)
	}
	return selection != nil && selection.Account != nil && !selection.Acquired &&
		!selection.StickyHonored && !selection.StandInBackSwitched
}

// pickCrossPoolOverflow 在主池结果与溢出结果之间取舍，并释放未采用一方持有的槽位/排队名额/会话预留。
// 主池只能排队时，溢出池必须能立即拿到槽位才采用；主池失败时溢出池的排队计划也优于报错。
func pickCrossPoolOverflow(primary *AccountSelectionResult, primaryErr error, overflow *AccountSelectionResult, overflowErr error) (*AccountSelectionResult, error, bool) {
	if overflowErr != nil || overflow == nil || overflow.Account == nil {
		return primary, primaryErr, false
	}
	if primaryErr == nil && !overflow.Acquired {
		releaseUnusedSelection(overflow)
		return primary, nil, false
	}
	releaseUnusedSelection(primary)
	return overflow, nil, true
}

func releaseUnusedSelection(selection *AccountSelectionResult) {
	if selection == nil {
		return
	}
	if selection.Acquired && selection.ReleaseFunc != nil {
		selection.ReleaseFunc()
	}
	selection.WaitPlan.Release()
	selection.FinishSession(false)
}

// noteCrossPoolOverflowOutcome 标记选号结果并记录到请求作用域，供粘性绑定与日志使用。
func noteCrossPoolOverflowOutcome(scope *apiKeyOverflowScope, selection *AccountSelectionResult, used bool, overflowGroupID int64, requestedModel string) {
	if scope == nil {
		return
	}
	if !used || selection == nil || selection.Account == nil {
		scope.overflowAccountID.Store(0)
		return
	}
	selection.CrossPoolOverflow = true
	selection.OverflowGroupID = overflowGroupID
	scope.overflowAccountID.Store(selection.Account.ID)
	slog.Info("cross_pool_overflow.selected", "group_id", scope.keyGroupID, "overflow_group_id", overflowGroupID,
		"account_id", selection.Account.ID, "model", requestedModel, "acquired", selection.Acquired)
}

// SelectAccountWithLoadAwareness selects account with load-awareness and wait plan.
// metadataUserID: 用于客户端亲和调度，从中提取客户端 ID
// sub2apiUserID: 系统用户 ID，用于二维亲和调度
//
// Key 配置了 overflow_group_id 且自身分组选不到可用账号时，在溢出分组里再选一次（见文件头说明）。
func (s *GatewayService) SelectAccountWithLoadAwareness(ctx context.Context, groupID *int64, sessionHash string, requestedModel string, excludedIDs map[int64]struct{}, metadataUserID string, sub2apiUserID int64) (*AccountSelectionResult, error) {
	ctx, policyErr := resolveAuthenticatedTierPolicy(ctx)
	if policyErr != nil {
		return nil, policyErr
	}
	selection, err := s.selectAccountWithLoadAwarenessInGroup(ctx, groupID, sessionHash, requestedModel, excludedIDs, metadataUserID, sub2apiUserID)
	scope := apiKeyOverflowScopeFromContext(ctx)
	if scope == nil {
		return selection, err
	}
	var overflow *Group
	if crossPoolOverflowWanted(selection, err) {
		overflow = resolveCrossPoolOverflowGroup(ctx, groupID, requestedModel, s.resolveGroupByID)
	}
	if overflow == nil {
		noteCrossPoolOverflowOutcome(scope, selection, false, 0, requestedModel)
		return selection, err
	}
	overflowSelection, overflowErr := s.selectAccountWithLoadAwarenessInGroup(
		withCrossPoolOverflowPass(ctx), &overflow.ID, sessionHash, requestedModel, excludedIDs, metadataUserID, sub2apiUserID)
	chosen, chosenErr, used := pickCrossPoolOverflow(selection, err, overflowSelection, overflowErr)
	noteCrossPoolOverflowOutcome(scope, chosen, used, overflow.ID, requestedModel)
	return chosen, chosenErr
}
