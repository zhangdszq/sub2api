package service

// 本文件由 gateway_service.go 纯移动拆分而来：账号选择与负载感知调度、窗口费用
// 与 RPM 预取、候选排序/过滤、混合平台调度与选择失败诊断。仅做代码搬迁，
// 无任何行为变更。

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	mathrand "math/rand"
	"sort"
	"strings"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/pkg/claude"
	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	"github.com/Wei-Shaw/sub2api/internal/pkg/logger"
	"github.com/Wei-Shaw/sub2api/internal/pkg/usagestats"
	"github.com/google/uuid"
)

// SelectAccount 选择账号（粘性会话+优先级）
func (s *GatewayService) SelectAccount(ctx context.Context, groupID *int64, sessionHash string) (*Account, error) {
	return s.SelectAccountForModel(ctx, groupID, sessionHash, "")
}

// SelectAccountForModel 选择支持指定模型的账号（粘性会话+优先级+模型映射）
func (s *GatewayService) SelectAccountForModel(ctx context.Context, groupID *int64, sessionHash string, requestedModel string) (*Account, error) {
	return s.SelectAccountForModelWithExclusions(ctx, groupID, sessionHash, requestedModel, nil)
}

type legacyAccountChoice struct {
	*Account
	sticky           bool
	routedIDs        []int64
	capacityFallback bool
	model            string
	selection        *AccountSelectionResult
	tierGroupID      *int64
}

// SelectAccountForModelWithTierGroup retains the effective group after fallback.
func (s *GatewayService) SelectAccountForModelWithTierGroup(ctx context.Context, groupID *int64, sessionHash string, requestedModel string) (*Account, *int64, error) {
	choice, err := s.selectLegacyAccount(ctx, groupID, sessionHash, requestedModel, nil, nil)
	if err != nil {
		return nil, nil, err
	}
	return choice.Account, choice.tierGroupID, nil
}

// SelectAccountForModelWithExclusions selects an account supporting the requested model while excluding specified accounts.
func (s *GatewayService) SelectAccountForModelWithExclusions(ctx context.Context, groupID *int64, sessionHash string, requestedModel string, excludedIDs map[int64]struct{}) (*Account, error) {
	choice, err := s.selectLegacyAccount(ctx, groupID, sessionHash, requestedModel, excludedIDs, nil)
	if err != nil {
		return nil, err
	}
	return choice.Account, nil
}

func (s *GatewayService) selectLegacyAccount(ctx context.Context, groupID *int64, sessionHash, requestedModel string, excludedIDs map[int64]struct{}, admit legacyAccountAdmission) (*legacyAccountChoice, error) {
	var policyErr error
	ctx, policyErr = resolveAuthenticatedTierPolicy(ctx)
	if policyErr != nil {
		return nil, policyErr
	}
	// 优先检查 context 中的强制平台（/antigravity 路由）
	var platform string
	forcePlatform, hasForcePlatform := ctx.Value(ctxkey.ForcePlatform).(string)
	if hasForcePlatform && forcePlatform != "" {
		platform = forcePlatform
	} else if groupID != nil {
		group, resolvedGroupID, err := s.resolveGatewayGroup(ctx, groupID)
		if err != nil {
			return nil, err
		}
		if group == nil {
			return nil, ErrGroupNotFound
		}
		groupID = resolvedGroupID
		ctx = s.withGroupContext(ctx, group)
		platform = group.Platform
		if group.Platform == PlatformComposite {
			decision, ok, err := s.resolveCompositeRouteDecision(ctx, group, requestedModel, CompositeRouteEndpointAny)
			if err != nil {
				return nil, err
			}
			if !ok {
				return nil, fmt.Errorf("%w supporting model: %s (composite target platform unknown)", ErrNoAvailableAccounts, requestedModel)
			}
			platform = decision.TargetPlatform
			requestedModel = decision.UpstreamModel
			ctx = WithCompositeRouteDecision(ctx, decision)
		}
	} else {
		// 无分组时只使用原生 anthropic 平台
		platform = PlatformAnthropic
	}
	ctx = s.withGatewayProfitControlGate(ctx, groupID)

	// Claude Code 限制可能已将 groupID 解析为 fallback group，
	// 渠道限制预检查必须使用解析后的分组。
	if s.checkChannelPricingRestriction(ctx, groupID, requestedModel) {
		slog.Warn("channel pricing restriction blocked request",
			"group_id", derefGroupID(groupID),
			"model", requestedModel)
		return nil, fmt.Errorf("%w supporting model: %s (channel pricing restriction)", ErrNoAvailableAccounts, requestedModel)
	}

	// anthropic/gemini 分组支持混合调度（包含启用了 mixed_scheduling 的 antigravity 账户）
	// 注意：强制平台模式不走混合调度
	useMixed := (platform == PlatformAnthropic || platform == PlatformGemini) && !hasForcePlatform
	choice, err := s.selectLegacyFromPool(ctx, groupID, sessionHash, requestedModel, excludedIDs, platform, useMixed, admit)
	if err != nil {
		return nil, err
	}
	choice.model = requestedModel
	choice.tierGroupID = groupID
	if admit != nil && !choice.sticky && choice.IsDualPoolEnabled() && choice.GetPoolTier() == "MAX" && !choice.IsModelDedicatedLane(requestedModel) {
		restricted := func(a *Account) bool { return s.isStickyAccountUpstreamRestricted(ctx, groupID, a, requestedModel) }
		choice.capacityFallback = s.hasTemporarilyUnavailablePrimaryPool(ctx, groupID, platform, useMixed, requestedModel, choice.routedIDs, excludedIDs, restricted, choice.Account)
	}
	return choice, nil
}

// selectAccountWithLoadAwarenessInGroup selects an account inside one group (no cross-pool overflow).
// See SelectAccountWithLoadAwareness for the overflow wrapper.
func (s *GatewayService) selectAccountWithLoadAwarenessInGroup(ctx context.Context, groupID *int64, sessionHash string, requestedModel string, excludedIDs map[int64]struct{}, metadataUserID string, sub2apiUserID int64) (selection *AccountSelectionResult, selectionErr error) {
	// One selector can traverse several scheduling layers. Transfer ownership
	// only when a hydrated selection leaves this call.
	diag, _ := ctx.Value(selectionDiagnosticsKey{}).(*SelectionDiagnostics)
	if sessionHash != "" && s.sessionLimitCache != nil {
		state := &selectionSessionState{diagnostics: diag}
		ctx = context.WithValue(ctx, selectionSessionKey{}, state)
		defer func() {
			if state.pending == nil {
				return
			}
			if selectionErr == nil && selection != nil && selection.Account != nil && selection.Account.ID == state.pending.accountID {
				selection.sessionReservation = state.pending
			} else {
				state.pending.finish(false)
			}
		}()
	}

	var (
		waitQueues        accountWaitQueues
		stickyAccountID   int64
		stickyHit         bool
		refreshSticky     bool
		loadAwareBinding  bool
		legacyFallback    bool
		capacityFallback  dualPoolCapacityFallback
		selectedPlatform  string
		selectedUseMixed  bool
		selectedRouteIDs  []int64
		channelRestricted func(*Account) bool
	)
	defer func() {
		if selection == nil || selection.Account == nil {
			return
		}
		if stickyAccountID == 0 && stickyHit {
			stickyAccountID = selection.Account.ID
		}
		selection.StickyGroupID = groupID
		if selection.StandInBackSwitched && selection.standInMeta != nil {
			stickyAccountID = selection.standInMeta.AccountID
		}
		selection.StickyBoundAccountID = stickyAccountID
		selection.StickyHonored = stickyAccountID > 0 && selection.Account.ID == stickyAccountID
		if !stickyHit {
			if legacyFallback || capacityFallback.appliesTo(selection.Account, requestedModel) {
				selection.ProCapacityFallback = true
			} else if selectedPlatform != "" && selection.Account.IsDualPoolEnabled() &&
				selection.Account.GetPoolTier() == "MAX" &&
				!selection.Account.IsModelDedicatedLane(requestedModel) {
				selection.ProCapacityFallback = s.hasTemporarilyUnavailablePrimaryPool(
					ctx, groupID, selectedPlatform, selectedUseMixed,
					requestedModel, selectedRouteIDs, excludedIDs, channelRestricted, selection.Account,
				)
			}
		}
		// Bind only an admitted, fully hydrated load-aware account after ProCapacityFallback
		// is finalized so overflow stand-in metadata is written accurately.
		if !loadAwareBinding || selectionErr != nil || !selection.Acquired || sessionHash == "" || s.cache == nil {
			return
		}
		if refreshSticky {
			_ = s.prepareSticky(ctx, groupID, sessionHash, selection.Account, false, true, stickyAccountID)
		} else if !stickyHit && !selection.StandInBackSwitched && !gatewayProfitControlGateActive(ctx) {
			// Skip eager overwrite on stand-in back-switch so a retryable Pro failure
			// never clobbers the Max stand-in binding before upstream succeeds;
			// BindStickySessionAfterForward commits the Pro swap via CAS post-forward.
			_ = s.prepareSticky(ctx, groupID, sessionHash, selection.Account, selection.ProCapacityFallback, false, stickyAccountID)
		}
	}()

	// 调试日志：记录调度入口参数
	excludedIDsList := make([]int64, 0, len(excludedIDs))
	for id := range excludedIDs {
		excludedIDsList = append(excludedIDsList, id)
	}
	slog.Debug("account_scheduling_starting",
		"group_id", derefGroupID(groupID),
		"model", requestedModel,
		"session", shortSessionHash(sessionHash),
		"excluded_ids", excludedIDsList)

	cfg := s.schedulingConfig()

	// 检查 Claude Code 客户端限制（可能会替换 groupID 为降级分组）
	group, groupID, err := s.checkClaudeCodeRestriction(ctx, groupID)
	if err != nil {
		return nil, err
	}
	group, err = s.refreshTierRules(ctx, group)
	if err != nil {
		return nil, err
	}
	ctx = s.withGroupContext(ctx, group)
	ctx = s.withGatewayProfitControlGate(ctx, groupID)

	// Claude Code 限制可能已将 groupID 解析为 fallback group，
	// 渠道限制预检查必须使用解析后的分组。
	if s.checkChannelPricingRestriction(ctx, groupID, requestedModel) {
		slog.Warn("channel pricing restriction blocked request",
			"group_id", derefGroupID(groupID),
			"model", requestedModel)
		return nil, fmt.Errorf("%w supporting model: %s (channel pricing restriction)", ErrNoAvailableAccounts, requestedModel)
	}

	var stickySource string
	if prefetch := prefetchedStickyAccountIDFromContext(ctx, groupID); prefetch > 0 {
		stickyAccountID = prefetch
		stickySource = "prefetch"
	} else if sessionHash != "" && s.cache != nil && !isCrossPoolOverflowPass(ctx) {
		if accountID, err := s.cache.GetSessionAccountID(ctx, derefGroupID(groupID), sessionHash); err == nil {
			stickyAccountID = accountID
			stickySource = "cache"
		}
	}

	if sessionHash != "" && stickyAccountID > 0 {
		ctx = context.WithValue(ctx, relayStickyKey{}, stickyAccountID)
	}
	// [DEBUG-STICKY] 调度器入口日志
	slog.Info("sticky.scheduler_entry",
		"group_id", derefGroupID(groupID),
		"session_hash", shortSessionHash(sessionHash),
		"sticky_account_id", stickyAccountID,
		"sticky_source", stickySource,
		"model", requestedModel,
		"load_batch", cfg.LoadBatchEnabled,
		"has_concurrency_svc", s.concurrencyService != nil,
		"excluded_count", len(excludedIDs),
	)

	if s.debugModelRoutingEnabled() && requestedModel != "" {
		groupPlatform := ""
		if group != nil {
			groupPlatform = group.Platform
		}
		logger.LegacyPrintf("service.gateway", "[ModelRoutingDebug] select entry: group_id=%v group_platform=%s model=%s session=%s sticky_account=%d load_batch=%v concurrency=%v",
			derefGroupID(groupID), groupPlatform, requestedModel, shortSessionHash(sessionHash), stickyAccountID, cfg.LoadBatchEnabled, s.concurrencyService != nil)
	}

	if s.concurrencyService == nil || !cfg.LoadBatchEnabled {
		admit := func(ctx context.Context, account *Account, model string) (*AccountSelectionResult, error) {
			if !account.IsAllowedByDualPoolRiskGate(ctx) {
				return nil, nil
			}
			slot, err := s.tryAcquireAccountSlot(ctx, account.ID, account.GetEffectiveConcurrencyForModel(model))
			if err == nil && slot.Acquired {
				if s.checkAndRegisterSession(ctx, account, sessionHash) {
					return s.hydratedSelectionResult(ctx, account, true, slot.ReleaseFunc, nil), nil
				}
				slot.ReleaseFunc()
				capacityFallback.unavailable(account, model)
				return nil, nil
			}
			if stickyAccountID > 0 && stickyAccountID == account.ID && s.concurrencyService != nil {
				plan, err := waitQueues.reservePlan(ctx, s, account, model, sessionHash, cfg.StickySessionWaitTimeout, cfg.StickySessionMaxWaiting)
				if err != nil {
					return nil, err
				}
				if plan != nil {
					return s.hydratedSelectionResult(ctx, account, false, nil, plan), nil
				}
				// Sticky session_limit rejection must not re-probe FallbackMaxWaiting on the same account.
				if !waitQueues.full(account.ID, cfg.StickySessionMaxWaiting) {
					capacityFallback.unavailable(account, model)
					return nil, nil
				}
			}
			plan, err := waitQueues.reservePlan(ctx, s, account, model, sessionHash, cfg.FallbackWaitTimeout, cfg.FallbackMaxWaiting)
			if err != nil {
				return nil, err
			}
			if plan == nil {
				capacityFallback.unavailable(account, model)
				return nil, nil
			}
			return s.hydratedSelectionResult(ctx, account, false, nil, plan), nil
		}
		choice, err := s.selectLegacyAccount(ctx, groupID, sessionHash, requestedModel, excludedIDs, admit)
		if err != nil {
			if errors.Is(err, ErrNoAvailableAccounts) && errors.Is(waitQueues.exhausted(), ErrAccountWaitQueueFull) {
				return nil, ErrAccountWaitQueueFull
			}
			return nil, err
		}
		loadAwareBinding = true
		stickyHit, legacyFallback = choice.sticky, choice.capacityFallback
		refreshSticky = stickyHit
		if stickyHit {
			stickyAccountID = choice.Account.ID
		}
		if choice.model != "" {
			requestedModel = choice.model
		}
		return choice.selection, nil
	}

	platform, hasForcePlatform, err := s.resolvePlatform(ctx, groupID, group, requestedModel)
	if err != nil {
		return nil, err
	}
	preferOAuth := platform == PlatformGemini
	if s.debugModelRoutingEnabled() && requestedModel != "" && modelRoutingAppliesToTargetPlatform(platform) {
		logger.LegacyPrintf("service.gateway", "[ModelRoutingDebug] load-aware enabled: group_id=%v model=%s session=%s platform=%s", derefGroupID(groupID), requestedModel, shortSessionHash(sessionHash), platform)
	}

	if hasTierRules(ctx, group) {
		ctx = withStrictTierAdmission(ctx)
	}
	accounts, thresholdBlocked, useMixed, err := s.listSchedulableAccountsWithThresholdBlocked(ctx, groupID, platform, hasForcePlatform)
	if err != nil {
		return nil, err
	}
	selectedPlatform = platform
	selectedUseMixed = useMixed
	if diag != nil {
		diag.Listed += len(accounts)
		diag.ThresholdBlocked += len(thresholdBlocked)
	}
	if len(accounts) == 0 {
		return nil, ErrNoAvailableAccounts
	}
	s.observeProAccounts(accounts)
	ctx = s.withWindowCostPrefetch(ctx, accounts)
	ctx = s.withRPMPrefetch(ctx, accounts)

	// 提前构建 accountByID（供 Layer 1 和 Layer 1.5 使用）
	accountByID := make(map[int64]*Account, len(accounts))
	for i := range accounts {
		accountByID[accounts[i].ID] = &accounts[i]
	}
	isExcluded := func(accountID int64) bool {
		if excludedIDs == nil {
			return false
		}
		_, excluded := excludedIDs[accountID]
		return excluded
	}

	// upstream 计费基准的渠道模型限制以账号映射后的上游模型为准，只能逐账号判定；
	// 负载感知各层的候选过滤与粘性 gate 共用这一判定。
	needsUpstreamCheck := s.needsUpstreamChannelRestrictionCheck(ctx, groupID)
	isChannelRestricted := func(account *Account) bool {
		// Re-check tier after hydration: stale scheduler snapshots must not
		// turn a strict MAX_ONLY route into a non-MAX selection.
		if tierRejectsCandidate(ctx, group, requestedModel, account) {
			return true
		}
		return needsUpstreamCheck && s.isUpstreamModelRestrictedByChannel(ctx, *groupID, account, requestedModel)
	}
	var hydratedRestricted map[int64]struct{}
	markHydratedRestricted := func(accountID int64) {
		if hydratedRestricted == nil {
			hydratedRestricted = make(map[int64]struct{})
		}
		hydratedRestricted[accountID] = struct{}{}
		delete(waitQueues.fullLimits, accountID)
	}
	isHydratedRestricted := func(accountID int64) bool {
		_, restricted := hydratedRestricted[accountID]
		return restricted
	}
	channelRestricted = func(account *Account) bool {
		return isHydratedRestricted(account.ID) || isChannelRestricted(account)
	}

	// Enable eager sticky bind/refresh in the unified outer defer once load-aware path runs.
	loadAwareBinding = true

	// 获取模型路由配置（anthropic / openai 目标平台；composite 分组按目标平台判断）
	var routingAccountIDs []int64
	var strictRoute bool
	if group != nil && requestedModel != "" &&
		modelRoutingAppliesToPlatform(platform, group.Platform) {
		routingAccountIDs, strictRoute = group.schedulingModelRoute(requestedModel)
		strictRoute = strictRoute || (isCrossPoolOverflowPass(ctx) && len(routingAccountIDs) > 0)
		routingAccountIDs, strictRoute = requiredTierRoute(ctx, group, requestedModel, accounts, routingAccountIDs, strictRoute)
		if strictRoute && len(routingAccountIDs) == 0 {
			return nil, ErrNoAvailableAccounts
		}
		selectedRouteIDs = routingAccountIDs
		if s.debugModelRoutingEnabled() {
			logger.LegacyPrintf("service.gateway", "[ModelRoutingDebug] context group routing: group_id=%d model=%s enabled=%v rules=%d matched_ids=%v session=%s sticky_account=%d",
				group.ID, requestedModel, group.ModelRoutingEnabled, len(group.ModelRouting), routingAccountIDs, shortSessionHash(sessionHash), stickyAccountID)
			if len(routingAccountIDs) == 0 && group.ModelRoutingEnabled && len(group.ModelRouting) > 0 {
				keys := make([]string, 0, len(group.ModelRouting))
				for k := range group.ModelRouting {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				const maxKeys = 20
				if len(keys) > maxKeys {
					keys = keys[:maxKeys]
				}
				logger.LegacyPrintf("service.gateway", "[ModelRoutingDebug] context group routing miss: group_id=%d model=%s patterns(sample)=%v", group.ID, requestedModel, keys)
			}
		}
	} else if requiredTierForRequest(ctx, group, requestedModel) != "" || requiredTierFromAuthenticatedContext(ctx, requestedModel) {
		routingAccountIDs, strictRoute = requiredTierRoute(ctx, group, requestedModel, accounts, routingAccountIDs, strictRoute)
		if len(routingAccountIDs) == 0 {
			return nil, ErrNoAvailableAccounts
		}
		selectedRouteIDs = routingAccountIDs
	}
	// Record Pro accounts filtered in-memory by account_scheduling_threshold before Layer 1/2
	// so soft-sleep overflow is attributed immediately without a DB lookup.
	recordThresholdBlockedFallback := func(routeFilter map[int64]struct{}) {
		for i := range thresholdBlocked {
			acc := &thresholdBlocked[i]
			if isExcluded(acc.ID) {
				continue
			}
			if _, inRoute := routeFilter[acc.ID]; len(routeFilter) > 0 && !inRoute {
				continue
			}
			if s.isEligibleForDualPoolCapacityFallback(ctx, acc, platform, useMixed, requestedModel, isChannelRestricted) {
				capacityFallback.unavailable(acc, requestedModel)
			}
		}
	}
	routingSet := accountIDSet(routingAccountIDs)
	if len(routingSet) > 0 {
		recordThresholdBlockedFallback(routingSet)
	}

	// ============ Layer 1: 模型路由优先选择（优先级高于粘性会话） ============
	if len(routingAccountIDs) > 0 && s.concurrencyService != nil {
		// 1. 过滤出路由列表中可调度的账号
		var routingCandidates []*Account
		var filteredExcluded, filteredMissing, filteredUnsched, filteredPlatform, filteredModelScope, filteredModelMapping, filteredChannelRestricted, filteredWindowCost int
		var modelScopeSkippedIDs []int64 // 记录因模型限流被跳过的账号 ID
		seenRoutingIDs := make(map[int64]struct{}, len(routingAccountIDs))
		for _, routingAccountID := range routingAccountIDs {
			if _, dup := seenRoutingIDs[routingAccountID]; dup {
				continue
			}
			seenRoutingIDs[routingAccountID] = struct{}{}
			if isExcluded(routingAccountID) {
				filteredExcluded++
				continue
			}
			account, ok := accountByID[routingAccountID]
			if !ok || !s.isAccountSchedulableForSelection(account) {
				if !ok {
					filteredMissing++
				} else {
					filteredUnsched++
					if account.isTemporarilyUnavailableForCapacity() && s.isEligibleForDualPoolCapacityFallback(ctx, account, platform, useMixed, requestedModel, isChannelRestricted) {
						capacityFallback.unavailable(account, requestedModel)
					}
				}
				continue
			}
			if !s.isGatewayAccountProfitEligible(ctx, account) {
				continue
			}
			if !s.isAccountAllowedForPlatform(account, platform, useMixed) {
				filteredPlatform++
				continue
			}
			if requestedModel != "" && !s.isModelSupportedByAccountWithContext(ctx, account, requestedModel) {
				filteredModelMapping++
				continue
			}
			if isChannelRestricted(account) {
				filteredChannelRestricted++
				continue
			}
			if !s.isAccountSchedulableForModelSelection(ctx, account, requestedModel) {
				filteredModelScope++
				modelScopeSkippedIDs = append(modelScopeSkippedIDs, account.ID)
				if account.IsAllowedByDualPoolRiskGate(ctx) {
					capacityFallback.unavailable(account, requestedModel)
				}
				continue
			}
			// 配额检查
			if !s.isAccountSchedulableForQuota(account) {
				if account.IsAllowedByDualPoolRiskGate(ctx) {
					capacityFallback.unavailable(account, requestedModel)
				}
				continue
			}
			// 窗口费用检查（非粘性会话路径）
			if !s.isAccountSchedulableForWindowCost(ctx, account, false) {
				filteredWindowCost++
				if account.IsAllowedByDualPoolRiskGate(ctx) {
					capacityFallback.unavailable(account, requestedModel)
				}
				continue
			}
			// RPM 检查（非粘性会话路径）
			if !s.isAccountSchedulableForRPM(ctx, account, false) {
				if account.IsAllowedByDualPoolRiskGate(ctx) {
					capacityFallback.unavailable(account, requestedModel)
				}
				continue
			}
			routingCandidates = append(routingCandidates, account)
		}

		if s.debugModelRoutingEnabled() {
			logger.LegacyPrintf("service.gateway", "[ModelRoutingDebug] routed candidates: group_id=%v model=%s routed=%d candidates=%d filtered(excluded=%d missing=%d unsched=%d platform=%d model_scope=%d model_mapping=%d channel_restricted=%d window_cost=%d)",
				derefGroupID(groupID), requestedModel, len(routingAccountIDs), len(routingCandidates),
				filteredExcluded, filteredMissing, filteredUnsched, filteredPlatform, filteredModelScope, filteredModelMapping, filteredChannelRestricted, filteredWindowCost)
			if len(modelScopeSkippedIDs) > 0 {
				logger.LegacyPrintf("service.gateway", "[ModelRoutingDebug] model_rate_limited accounts skipped: group_id=%v model=%s account_ids=%v",
					derefGroupID(groupID), requestedModel, modelScopeSkippedIDs)
			}
		}

		if len(routingCandidates) > 0 {
			// 1.5. 在路由账号范围内检查粘性会话
			if sessionHash != "" && stickyAccountID > 0 {
				slog.Debug("sticky.layer1_5_checking",
					"sticky_account_id", stickyAccountID,
					"in_routing_list", containsInt64(routingAccountIDs, stickyAccountID),
					"is_excluded", isExcluded(stickyAccountID),
					"in_account_map", func() bool { _, ok := accountByID[stickyAccountID]; return ok }(),
					"session", shortSessionHash(sessionHash),
				)
				if containsInt64(routingAccountIDs, stickyAccountID) && !isExcluded(stickyAccountID) {
					// 粘性账号在路由列表中，优先使用
					if stickyAccount, ok := accountByID[stickyAccountID]; ok {
						// Pro->Max 溢流备池会话：若新用户轮次缓存已冷/低缓存价值且 Pro 池恢复有余量，主动回切 Pro
						if backSwitched, switched, bsErr := s.tryBackSwitchStandInToPrimary(
							ctx, groupID, sessionHash, requestedModel, stickyAccount, func() []*Account { return routingCandidates },
							isExcluded, isChannelRestricted, markHydratedRestricted, platform, useMixed,
							schedulingOrderOptions{preferOAuth: preferOAuth, soonestReset: cfg.PreferSoonestReset},
						); bsErr != nil {
							return nil, bsErr
						} else if switched {
							return backSwitched, nil
						}

						var stickyCacheMissReason string

						gatePass := stickyAccount.IsAllowedByDualPoolRiskGate(ctx) &&
							s.isAccountSchedulableForSelection(stickyAccount) &&
							s.isGatewayAccountProfitEligible(ctx, stickyAccount) &&
							s.isAccountAllowedForPlatform(stickyAccount, platform, useMixed) &&
							(requestedModel == "" || s.isModelSupportedByAccountWithContext(ctx, stickyAccount, requestedModel)) &&
							!isChannelRestricted(stickyAccount) &&
							s.isAccountSchedulableForModelSelection(ctx, stickyAccount, requestedModel) &&
							s.isAccountSchedulableForQuota(stickyAccount) &&
							s.isAccountSchedulableForWindowCost(ctx, stickyAccount, true)

						rpmPass := gatePass && s.isAccountSchedulableForRPM(ctx, stickyAccount, true)

						if rpmPass { // 粘性会话窗口费用+RPM 检查
							modelLimit := stickyAccount.GetEffectiveConcurrencyForModel(requestedModel)
							result, err := s.tryAcquireAccountSlot(ctx, stickyAccountID, modelLimit)
							if err == nil && result.Acquired {
								// 会话数量限制检查
								if !s.checkAndRegisterSession(ctx, stickyAccount, sessionHash) {
									result.ReleaseFunc() // 释放槽位
									stickyCacheMissReason = "session_limit"
									// 继续到负载感知选择
								} else {
									selected, selectErr := s.newSelectionResult(ctx, stickyAccount, true, result.ReleaseFunc, nil, isChannelRestricted)
									if errors.Is(selectErr, errHydratedChannelRestricted) {
										markHydratedRestricted(stickyAccountID)
										stickyCacheMissReason = "channel_restricted"
									} else {
										if selectErr == nil && selected != nil {
											slog.Debug("sticky.layer1_5_hit",
												"account_id", stickyAccountID,
												"session", shortSessionHash(sessionHash),
												"result", "slot_acquired",
											)
											if s.debugModelRoutingEnabled() {
												logger.LegacyPrintf("service.gateway", "[ModelRoutingDebug] routed sticky hit: group_id=%v model=%s session=%s account=%d", derefGroupID(groupID), requestedModel, shortSessionHash(sessionHash), stickyAccountID)
											}
											refreshSticky = true
											stickyHit = true
										}
										return selected, selectErr
									}
								}
							}

							if stickyCacheMissReason == "" {
								selected, err := waitQueues.try(ctx, s, stickyAccount, requestedModel, sessionHash, cfg.StickySessionWaitTimeout, cfg.StickySessionMaxWaiting, isChannelRestricted)
								if errors.Is(err, errHydratedChannelRestricted) {
									markHydratedRestricted(stickyAccountID)
									stickyCacheMissReason = "channel_restricted"
								} else if selected != nil || err != nil {
									stickyHit = selected != nil
									return selected, err
								} else {
									stickyCacheMissReason = "session_limit"
									if waitQueues.full(stickyAccountID, cfg.StickySessionMaxWaiting) {
										stickyCacheMissReason = "wait_queue_full"
									}
								}
							}
							// 粘性账号槽位满且等待队列已满，继续使用负载感知选择
						} else if !gatePass {
							stickyCacheMissReason = "gate_check"
						} else {
							stickyCacheMissReason = "rpm_red"
						}

						// 记录粘性缓存未命中的结构化日志
						if stickyCacheMissReason != "" {
							baseRPM := stickyAccount.GetBaseRPM()
							var currentRPM int
							if count, ok := rpmFromPrefetchContext(ctx, stickyAccount.ID); ok {
								currentRPM = count
							}
							logger.LegacyPrintf("service.gateway", "[StickyCacheMiss] reason=%s account_id=%d session=%s current_rpm=%d base_rpm=%d",
								stickyCacheMissReason, stickyAccountID, shortSessionHash(sessionHash), currentRPM, baseRPM)
						}
					} else {
						_, _ = s.deleteStickyIfBound(ctx, derefGroupID(groupID), sessionHash, stickyAccountID)
						logger.LegacyPrintf("service.gateway", "[StickyCacheMiss] reason=account_cleared account_id=%d session=%s current_rpm=0 base_rpm=0",
							stickyAccountID, shortSessionHash(sessionHash))
					}
				}
			}

			// 2. 批量获取负载信息（按风控闸门先过滤路由候选）
			filteredRoutingCandidates := make([]*Account, 0, len(routingCandidates))
			for _, acc := range routingCandidates {
				if isHydratedRestricted(acc.ID) {
					continue
				}
				if acc.IsAllowedByDualPoolRiskGate(ctx) {
					filteredRoutingCandidates = append(filteredRoutingCandidates, acc)
				}
			}
			routingCandidates = filteredRoutingCandidates

			routingLoads := make([]AccountWithConcurrency, 0, len(routingCandidates))
			for _, acc := range routingCandidates {
				maxConc := acc.loadFactorForModel(requestedModel)
				routingLoads = append(routingLoads, AccountWithConcurrency{
					ID:             acc.ID,
					MaxConcurrency: maxConc,
				})
			}
			routingLoadMap, _ := s.concurrencyService.GetAccountsLoadBatch(ctx, routingLoads)

			// 3. 按负载感知排序
			var routingAvailable []accountWithLoad
			for _, acc := range routingCandidates {
				loadInfo := routingLoadMap[acc.ID]
				if loadInfo == nil {
					loadInfo = &AccountLoadInfo{AccountID: acc.ID}
				}
				if loadInfo.LoadRate < 100 {
					routingAvailable = append(routingAvailable, accountWithLoad{account: acc, loadInfo: loadInfo})
				} else {
					capacityFallback.unavailable(acc, requestedModel)
				}
			}

			if len(routingAvailable) > 0 {
				// 4. 分层过滤并尝试获取槽位：有效优先级 → 负载率 → 容量加权/LRU+本地新鲜度
				slotOrder := s.newSchedulingOrder(routingAvailable, requestedModel, schedulingOrderOptions{})
				defer slotOrder.close()
				for selected := slotOrder.next(); selected != nil; selected = slotOrder.next() {
					if err := ctx.Err(); err != nil {
						return nil, err
					}
					effConc := selected.account.GetEffectiveConcurrencyForModel(requestedModel)
					result, err := s.tryAcquireAccountSlot(ctx, selected.account.ID, effConc)
					if err == nil && result.Acquired {
						// 会话数量限制检查
						if !s.checkAndRegisterSession(ctx, selected.account, sessionHash) {
							capacityFallback.unavailable(selected.account, requestedModel)
							result.ReleaseFunc() // 释放槽位，继续尝试下一个账号
						} else {
							selectedRes, selectErr := s.newSelectionResult(ctx, selected.account, true, result.ReleaseFunc, nil, isChannelRestricted)
							if errors.Is(selectErr, errHydratedChannelRestricted) {
								markHydratedRestricted(selected.account.ID)
								continue
							}
							if selectErr == nil && selectedRes != nil && s.debugModelRoutingEnabled() {
								logger.LegacyPrintf("service.gateway", "[ModelRoutingDebug] routed select: group_id=%v model=%s session=%s account=%d", derefGroupID(groupID), requestedModel, shortSessionHash(sessionHash), selected.account.ID)
							}
							return selectedRes, selectErr
						}
					} else if err == nil {
						capacityFallback.unavailable(selected.account, requestedModel)
					}
				}

				// 5. 所有路由账号槽位满，按相同的分层策略（有效优先级 → 负载率 → 容量加权/LRU+本地新鲜度）
				// 选择等待计划目标，避免等待队列全部扎堆打满单个直连小号的 MaxWaiting 限额。
				routingWaitCandidates := routingAvailable
				if len(hydratedRestricted) > 0 {
					routingWaitCandidates = make([]accountWithLoad, 0, len(routingAvailable))
					for _, item := range routingAvailable {
						if !isHydratedRestricted(item.account.ID) {
							routingWaitCandidates = append(routingWaitCandidates, item)
						}
					}
				}
				waitOrder := s.newSchedulingOrder(routingWaitCandidates, requestedModel, schedulingOrderOptions{mayQueue: true, queueLimit: cfg.StickySessionMaxWaiting})
				defer waitOrder.close()
				for candidate := waitOrder.next(); candidate != nil; candidate = waitOrder.next() {
					selected, err := waitQueues.try(ctx, s, candidate.account, requestedModel, sessionHash, cfg.StickySessionWaitTimeout, cfg.StickySessionMaxWaiting, isChannelRestricted)
					if errors.Is(err, errHydratedChannelRestricted) {
						markHydratedRestricted(candidate.account.ID)
						continue
					}
					if selected != nil || err != nil {
						return selected, err
					}
				}
				// 所有路由账号会话限制都已满，继续到 Layer 2 回退
			}
			// 路由列表中的账号都不可用（负载率 >= 100），继续到 Layer 2 回退
			if !strictRoute {
				logger.LegacyPrintf("service.gateway", "[ModelRouting] All routed accounts unavailable for model=%s, falling back to normal selection", requestedModel)
			}
		}
	}

	// ============ Layer 1.5: 粘性会话（仅在无模型路由配置时生效） ============
	if len(routingAccountIDs) == 0 && sessionHash != "" && stickyAccountID > 0 && !isExcluded(stickyAccountID) {
		accountID := stickyAccountID
		if accountID > 0 && !isExcluded(accountID) {
			account, ok := accountByID[accountID]
			if ok {
				// 检查账户是否需要清理粘性会话绑定
				clearSticky := shouldClearStickySession(account, requestedModel)
				if clearSticky {
					slog.Debug("sticky.layer1_5_no_routing_clear",
						"account_id", accountID,
						"reason", "should_clear_sticky_session",
						"session", shortSessionHash(sessionHash),
					)
					_, _ = s.deleteStickyIfBound(ctx, derefGroupID(groupID), sessionHash, stickyAccountID)
				} else if account.IsDualPoolEnabled() && account.GetPoolTier() == "MAX" && !account.IsModelDedicatedLane(requestedModel) {
					// Pro->Max 溢流备池会话：新用户轮次（非 tool_result）且缓存已冷/低缓存价值，
					// 当 Pro 主池已恢复健康且有负载余量时，主动切回 Pro 释放 Max 槽位。
					allCandidates := func() []*Account {
						pool := make([]*Account, len(accounts))
						for i := range accounts {
							pool[i] = &accounts[i]
						}
						return pool
					}
					if backSwitched, switched, bsErr := s.tryBackSwitchStandInToPrimary(
						ctx, groupID, sessionHash, requestedModel, account, allCandidates,
						isExcluded, isChannelRestricted, markHydratedRestricted, platform, useMixed,
						schedulingOrderOptions{preferOAuth: preferOAuth, soonestReset: cfg.PreferSoonestReset},
					); bsErr != nil {
						return nil, bsErr
					} else if switched {
						return backSwitched, nil
					}
				}

				// 注意：不再检查 isAccountInGroup，因为 accountByID 已经从按分组过滤的
				// accounts 列表构建，账号一定在分组内。而 scheduler snapshot 缓存
				// 反序列化后 AccountGroups 字段为空，导致 isAccountInGroup 永远返回 false。
				platformOK := s.isAccountAllowedForPlatform(account, platform, useMixed)
				profitOK := s.isGatewayAccountProfitEligible(ctx, account)
				modelSupported := requestedModel == "" || s.isModelSupportedByAccountWithContext(ctx, account, requestedModel)
				channelOK := !isChannelRestricted(account)
				modelSchedulable := s.isAccountSchedulableForModelSelection(ctx, account, requestedModel)
				quotaOK := s.isAccountSchedulableForQuota(account)
				windowCostOK := s.isAccountSchedulableForWindowCost(ctx, account, true)
				rpmOK := s.isAccountSchedulableForRPM(ctx, account, true)
				schedulable := s.isAccountSchedulableForSelection(account)

				slog.Debug("sticky.layer1_5_no_routing_checks",
					"account_id", accountID,
					"session", shortSessionHash(sessionHash),
					"clear_sticky", clearSticky,
					"schedulable", schedulable,
					"platform_ok", platformOK,
					"profit_ok", profitOK,
					"model_supported", modelSupported,
					"channel_ok", channelOK,
					"model_schedulable", modelSchedulable,
					"quota_ok", quotaOK,
					"window_cost_ok", windowCostOK,
					"rpm_ok", rpmOK,
				)

				riskGateAllowed := account.IsAllowedByDualPoolRiskGate(ctx)

				if !clearSticky && riskGateAllowed && platformOK && profitOK && modelSupported && channelOK && modelSchedulable && quotaOK && windowCostOK && rpmOK && schedulable {
					effConc := account.GetEffectiveConcurrencyForModel(requestedModel)
					skipStickyWait := false
					result, err := s.tryAcquireAccountSlot(ctx, accountID, effConc)
					if err == nil && result.Acquired {
						// 会话数量限制检查
						if !s.checkAndRegisterSession(ctx, account, sessionHash) {
							result.ReleaseFunc() // 释放槽位，继续到 Layer 2
							skipStickyWait = true
							slog.Debug("sticky.layer1_5_no_routing_miss",
								"account_id", accountID,
								"reason", "session_limit",
								"session", shortSessionHash(sessionHash),
							)
						} else {
							selected, selectErr := s.newSelectionResult(ctx, account, true, result.ReleaseFunc, nil, isChannelRestricted)
							if errors.Is(selectErr, errHydratedChannelRestricted) {
								markHydratedRestricted(accountID)
								skipStickyWait = true
								slog.Debug("sticky.layer1_5_no_routing_miss",
									"account_id", accountID,
									"reason", "channel_restricted",
									"session", shortSessionHash(sessionHash),
								)
							} else {
								if selectErr == nil && selected != nil {
									slog.Debug("sticky.layer1_5_no_routing_hit",
										"account_id", accountID,
										"session", shortSessionHash(sessionHash),
										"result", "slot_acquired",
									)
									refreshSticky = true
									stickyHit = true
								}
								return selected, selectErr
							}
						}
					} else {
						slog.Debug("sticky.layer1_5_no_routing_slot_busy",
							"account_id", accountID,
							"session", shortSessionHash(sessionHash),
						)
					}

					if !skipStickyWait {
						selected, err := waitQueues.try(ctx, s, account, requestedModel, sessionHash, cfg.StickySessionWaitTimeout, cfg.StickySessionMaxWaiting, isChannelRestricted)
						if errors.Is(err, errHydratedChannelRestricted) {
							markHydratedRestricted(accountID)
							slog.Debug("sticky.layer1_5_no_routing_miss",
								"account_id", accountID,
								"reason", "channel_restricted",
								"session", shortSessionHash(sessionHash),
							)
						} else if selected != nil || err != nil {
							stickyHit = selected != nil
							return selected, err
						}
					}
				} else if !clearSticky {
					slog.Debug("sticky.layer1_5_no_routing_miss",
						"account_id", accountID,
						"reason", "gate_check_failed",
						"session", shortSessionHash(sessionHash),
					)
				}
			} else {
				slog.Debug("sticky.layer1_5_no_routing_miss",
					"account_id", accountID,
					"reason", "account_not_in_map",
					"session", shortSessionHash(sessionHash),
				)
			}
		}
	} else if len(routingAccountIDs) == 0 && sessionHash != "" {
		slog.Debug("sticky.layer1_5_no_routing_skip",
			"sticky_account_id", stickyAccountID,
			"is_excluded", func() bool { return stickyAccountID > 0 && isExcluded(stickyAccountID) }(),
			"session", shortSessionHash(sessionHash),
			"reason", func() string {
				if stickyAccountID == 0 {
					return "no_sticky_binding"
				}
				return "sticky_account_excluded"
			}(),
		)
	}

	// ============ Layer 2: 负载感知选择 ============
	// Only preference routes may widen the pool. The same candidates feed
	// legacy ordering on a load-cache error and the final queue reservation.
	if !strictRoute {
		selectedRouteIDs = nil
		recordThresholdBlockedFallback(nil)
	}
	slog.Debug("sticky.layer2_fallback",
		"session", shortSessionHash(sessionHash),
		"sticky_account_id", stickyAccountID,
		"reason", "sticky_not_used_falling_back_to_load_balance",
		"total_accounts", len(accounts),
	)
	candidates := make([]*Account, 0, len(accounts))
	channelRestrictedCount := 0
	for i := range accounts {
		acc := &accounts[i]
		if _, allowed := routingSet[acc.ID]; strictRoute && !allowed {
			continue
		}
		if isExcluded(acc.ID) || isHydratedRestricted(acc.ID) {
			continue
		}
		// Scheduler snapshots can be temporarily stale (bucket rebuild is throttled);
		// re-check schedulability here so recently rate-limited/overloaded accounts
		// are not selected again before the bucket is rebuilt.
		if !s.isAccountSchedulableForSelection(acc) {
			if diag != nil {
				diag.Unavailable++
			}
			if acc.isTemporarilyUnavailableForCapacity() && s.isEligibleForDualPoolCapacityFallback(ctx, acc, platform, useMixed, requestedModel, isChannelRestricted) {
				capacityFallback.unavailable(acc, requestedModel)
			}
			continue
		}
		if !s.isGatewayAccountProfitEligible(ctx, acc) {
			continue
		}
		if !s.isAccountAllowedForPlatform(acc, platform, useMixed) {
			continue
		}
		if requestedModel != "" && !s.isModelSupportedByAccountWithContext(ctx, acc, requestedModel) {
			continue
		}
		if isChannelRestricted(acc) {
			channelRestrictedCount++
			continue
		}
		if !s.isAccountSchedulableForModelSelection(ctx, acc, requestedModel) {
			if diag != nil {
				diag.ModelBlocked++
			}
			if acc.IsAllowedByDualPoolRiskGate(ctx) {
				capacityFallback.unavailable(acc, requestedModel)
			}
			continue
		}
		// 配额检查
		if !s.isAccountSchedulableForQuota(acc) {
			if acc.IsAllowedByDualPoolRiskGate(ctx) {
				capacityFallback.unavailable(acc, requestedModel)
			}
			continue
		}
		// 窗口费用检查（非粘性会话路径）
		if !s.isAccountSchedulableForWindowCost(ctx, acc, false) {
			if acc.IsAllowedByDualPoolRiskGate(ctx) {
				capacityFallback.unavailable(acc, requestedModel)
			}
			continue
		}
		// 双层号池风控溢流闸门：按账号层级与基础优先级严格隔离受保护池（不受模型优先级覆写绕过）
		if !acc.IsAllowedByDualPoolRiskGate(ctx) {
			continue
		}
		// RPM 检查（非粘性会话路径）
		if !s.isAccountSchedulableForRPM(ctx, acc, false) {
			capacityFallback.unavailable(acc, requestedModel)
			continue
		}
		candidates = append(candidates, acc)
	}

	if diag != nil {
		diag.Candidates += len(candidates)
	}
	if len(candidates) == 0 {
		if len(waitQueues.fullLimits) != 0 {
			return nil, ErrAccountWaitQueueFull
		}
		if totalRestricted := channelRestrictedCount + len(hydratedRestricted); totalRestricted > 0 {
			slog.Warn("channel pricing restriction blocked request",
				"group_id", derefGroupID(groupID),
				"model", requestedModel,
				"restricted_accounts", totalRestricted,
				"total_accounts", len(accounts))
			return nil, fmt.Errorf("%w supporting model: %s (channel pricing restriction)", ErrNoAvailableAccounts, requestedModel)
		}
		return nil, ErrNoAvailableAccounts
	}

	accountLoads := make([]AccountWithConcurrency, 0, len(candidates))
	for _, acc := range candidates {
		maxConc := acc.loadFactorForModel(requestedModel)
		accountLoads = append(accountLoads, AccountWithConcurrency{
			ID:             acc.ID,
			MaxConcurrency: maxConc,
		})
	}

	loadMap, err := s.concurrencyService.GetAccountsLoadBatch(ctx, accountLoads)
	if err != nil {
		if result, ok, legacyErr := s.tryAcquireByLegacyOrder(ctx, candidates, sessionHash, preferOAuth, requestedModel, &capacityFallback, isChannelRestricted, markHydratedRestricted); legacyErr != nil {
			return nil, legacyErr
		} else if ok {
			return result, nil
		}
	} else {
		var available []accountWithLoad
		for _, acc := range candidates {
			loadInfo := loadMap[acc.ID]
			if loadInfo == nil {
				loadInfo = &AccountLoadInfo{AccountID: acc.ID}
			}
			if loadInfo.LoadRate < 100 {
				available = append(available, accountWithLoad{
					account:  acc,
					loadInfo: loadInfo,
				})
			} else {
				capacityFallback.unavailable(acc, requestedModel)
			}
		}

		// 分层过滤选择：有效优先级（含模型专线）→（可选）最早重置 → 负载率 → 容量加权/LRU+本地新鲜度
		order := s.newSchedulingOrder(available, requestedModel, schedulingOrderOptions{
			preferOAuth:  preferOAuth,
			soonestReset: cfg.PreferSoonestReset,
		})
		defer order.close()
		for selected := order.next(); selected != nil; selected = order.next() {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			effConc := selected.account.GetEffectiveConcurrencyForModel(requestedModel)
			result, err := s.tryAcquireAccountSlot(ctx, selected.account.ID, effConc)
			if err == nil && result.Acquired {
				// 会话数量限制检查
				if !s.checkAndRegisterSession(ctx, selected.account, sessionHash) {
					result.ReleaseFunc() // 释放槽位，继续尝试下一个账号
				} else {
					selectedRes, selectErr := s.newSelectionResult(ctx, selected.account, true, result.ReleaseFunc, nil, isChannelRestricted)
					if errors.Is(selectErr, errHydratedChannelRestricted) {
						markHydratedRestricted(selected.account.ID)
						continue
					}
					return selectedRes, selectErr
				}
			}

			if err == nil {
				capacityFallback.unavailable(selected.account, requestedModel)
			}
		}
	}

	// ============ Layer 3: 兜底排队 ============
	waitCandidates := make([]accountWithLoad, 0, len(candidates))
	for _, acc := range candidates {
		if isHydratedRestricted(acc.ID) {
			continue
		}
		waitCandidates = append(waitCandidates, accountWithLoad{account: acc, loadInfo: loadMap[acc.ID]})
	}
	order := s.newSchedulingOrder(waitCandidates, requestedModel, schedulingOrderOptions{
		preferOAuth: preferOAuth,
		random:      cfg.FallbackSelectionMode == "random",
		mayQueue:    true,
		queueLimit:  cfg.FallbackMaxWaiting,
		ignoreLoad:  true,
	})
	defer order.close()
	for candidate := order.next(); candidate != nil; candidate = order.next() {
		selected, err := waitQueues.try(ctx, s, candidate.account, requestedModel, sessionHash, cfg.FallbackWaitTimeout, cfg.FallbackMaxWaiting, isChannelRestricted)
		if errors.Is(err, errHydratedChannelRestricted) {
			markHydratedRestricted(candidate.account.ID)
			continue
		}
		if selected != nil || err != nil {
			return selected, err
		}
	}
	if err := waitQueues.exhausted(); errors.Is(err, ErrAccountWaitQueueFull) {
		return nil, err
	}
	allCandidatesRestricted := true
	for _, acc := range candidates {
		if !isHydratedRestricted(acc.ID) {
			allCandidatesRestricted = false
			break
		}
	}
	if allCandidatesRestricted && (channelRestrictedCount > 0 || len(hydratedRestricted) > 0) {
		totalRestricted := channelRestrictedCount + len(hydratedRestricted)
		slog.Warn("channel pricing restriction blocked request",
			"group_id", derefGroupID(groupID),
			"model", requestedModel,
			"restricted_accounts", totalRestricted,
			"total_accounts", len(accounts))
		return nil, fmt.Errorf("%w supporting model: %s (channel pricing restriction)", ErrNoAvailableAccounts, requestedModel)
	}
	return nil, ErrNoAvailableAccounts
}

// accountWaitQueues remembers authoritative rejections within one selection.
// A sticky or routed queue may have a different limit from the fallback queue.
type accountWaitQueues struct {
	fullLimits map[int64]int
}

func (q *accountWaitQueues) full(accountID int64, limit int) bool {
	previous, ok := q.fullLimits[accountID]
	return ok && previous >= limit
}

func (q *accountWaitQueues) exhausted() error {
	if len(q.fullLimits) != 0 {
		return ErrAccountWaitQueueFull
	}
	return ErrNoAvailableAccounts
}

// try returns nil, nil for a rejected candidate so the same traversal can continue.
func (q *accountWaitQueues) try(ctx context.Context, s *GatewayService, account *Account, model, session string, timeout time.Duration, limit int, isRestricted func(*Account) bool) (*AccountSelectionResult, error) {
	plan, err := q.reservePlan(ctx, s, account, model, session, timeout, limit)
	if err != nil || plan == nil {
		return nil, err
	}
	return s.newSelectionResult(ctx, account, false, nil, plan, isRestricted)
}

func (q *accountWaitQueues) reservePlan(ctx context.Context, s *GatewayService, account *Account, model, session string, timeout time.Duration, limit int) (*AccountWaitPlan, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if q.full(account.ID, limit) {
		return nil, nil
	}
	allowed, release := s.concurrencyService.reserveAccountWait(ctx, account.ID, limit)
	if err := ctx.Err(); err != nil {
		if release != nil {
			release()
		}
		return nil, err
	}
	if !allowed {
		if q.fullLimits == nil {
			q.fullLimits = make(map[int64]int)
		}
		q.fullLimits[account.ID] = limit
		return nil, nil
	}
	plan := &AccountWaitPlan{
		AccountID:      account.ID,
		MaxConcurrency: account.GetEffectiveConcurrencyForModel(model),
		Timeout:        timeout,
		MaxWaiting:     limit,
		release:        release,
	}
	if !s.checkAndRegisterSession(ctx, account, session) {
		plan.Release()
		return nil, nil
	}
	return plan, nil
}

func (s *GatewayService) tryAcquireByLegacyOrder(ctx context.Context, candidates []*Account, sessionHash string, preferOAuth bool, requestedModel string, capacityFallback *dualPoolCapacityFallback, isRestricted func(*Account) bool, onRestricted func(int64)) (*AccountSelectionResult, bool, error) {
	available := make([]accountWithLoad, 0, len(candidates))
	for _, acc := range candidates {
		available = append(available, accountWithLoad{account: acc})
	}
	order := s.newSchedulingOrder(available, requestedModel, schedulingOrderOptions{preferOAuth: preferOAuth})
	defer order.close()
	for selected := order.next(); selected != nil; selected = order.next() {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		acc := selected.account
		result, err := s.tryAcquireAccountSlot(ctx, acc.ID, acc.GetEffectiveConcurrencyForModel(requestedModel))
		if err == nil && result.Acquired {
			// 会话数量限制检查
			if !s.checkAndRegisterSession(ctx, acc, sessionHash) {
				capacityFallback.unavailable(acc, requestedModel)
				result.ReleaseFunc() // 释放槽位，继续尝试下一个账号
			} else {
				selection, err := s.newSelectionResult(ctx, acc, true, result.ReleaseFunc, nil, isRestricted)
				if errors.Is(err, errHydratedChannelRestricted) {
					if onRestricted != nil {
						onRestricted(acc.ID)
					}
					continue
				}
				if err != nil {
					return nil, false, err
				}
				return selection, true, nil
			}
		} else if err == nil {
			capacityFallback.unavailable(acc, requestedModel)
		}
	}

	return nil, false, nil
}

func (s *GatewayService) schedulingConfig() config.GatewaySchedulingConfig {
	if s.cfg != nil {
		return s.cfg.Gateway.Scheduling
	}
	return config.GatewaySchedulingConfig{
		StickySessionMaxWaiting:  3,
		StickySessionWaitTimeout: 45 * time.Second,
		FallbackWaitTimeout:      30 * time.Second,
		FallbackMaxWaiting:       100,
		LoadBatchEnabled:         true,
		SlotCleanupInterval:      30 * time.Second,
	}
}

func (s *GatewayService) withGroupContext(ctx context.Context, group *Group) context.Context {
	if !IsGroupContextValid(group) {
		return ctx
	}
	if existing, ok := ctx.Value(ctxkey.Group).(*Group); ok && existing != nil && existing.ID == group.ID && IsGroupContextValid(existing) {
		return ctx
	}
	return context.WithValue(ctx, ctxkey.Group, group)
}

func (s *GatewayService) groupFromContext(ctx context.Context, groupID int64) *Group {
	if group, ok := ctx.Value(ctxkey.Group).(*Group); ok && IsGroupContextValid(group) && group.ID == groupID {
		return group
	}
	return nil
}

func (s *GatewayService) resolveGroupByID(ctx context.Context, groupID int64) (*Group, error) {
	if group := s.groupFromContext(ctx, groupID); group != nil {
		return group, nil
	}
	group, err := s.groupRepo.GetByIDLite(ctx, groupID)
	if err != nil {
		return nil, fmt.Errorf("get group failed: %w", err)
	}
	return group, nil
}

func (s *GatewayService) ResolveGroupByID(ctx context.Context, groupID int64) (*Group, error) {
	return s.resolveGroupByID(ctx, groupID)
}

// ResolveMessagesFallbackPlatform resolves the ordinary ClaudeCodeOnly fallback
// before ingress rejects a provider-specific field. It does not select an account.
func (s *GatewayService) ResolveMessagesFallbackPlatform(ctx context.Context, fallbackID int64, model string, countOnly bool) (string, error) {
	group, id, err := s.resolveGatewayGroup(ctx, &fallbackID)
	if err != nil {
		return "", err
	}
	// Counting and legacy selection use a concrete fallback group's own
	// platform even when the primary composite group set a target in context.
	if group.Platform != PlatformComposite && (countOnly || s.concurrencyService == nil || !s.schedulingConfig().LoadBatchEnabled) {
		return group.Platform, nil
	}
	platform, _, err := s.resolvePlatform(s.withGroupContext(ctx, group), id, group, model)
	return platform, err
}

// modelRoutingAppliesToPlatform 判定模型路由规则是否适用于本次请求。
//
// 路由规则的存储与查表（Group.ModelRouting / GetRoutingAccountIDs）本身与平台无关，
// 早期只有 Anthropic 目标平台会读取它。OpenAI 分组同样存在“同一个公开别名由不同账号
// 映射到不同上游模型”的故障转移写法，需要显式路由来指定谁是主、谁是备，因此这里把
// Anthropic 与 OpenAI 一并放行。
//
// targetPlatform 是请求解析后的目标平台；groupPlatform 是分组自身的平台。composite
// 分组不限定自身平台，只要目标平台落在放行集合内即可复用其规则。
func modelRoutingAppliesToPlatform(targetPlatform, groupPlatform string) bool {
	if !modelRoutingAppliesToTargetPlatform(targetPlatform) {
		return false
	}
	return groupPlatform == targetPlatform || groupPlatform == PlatformComposite
}

// modelRoutingAppliesToTargetPlatform 是放行平台集合的唯一定义处：新增平台只改这里。
// 在只知道目标平台、还没取到分组的位置（调试日志、取分组前的短路）单独判定用。
func modelRoutingAppliesToTargetPlatform(targetPlatform string) bool {
	switch targetPlatform {
	case PlatformAnthropic, PlatformOpenAI:
		return true
	default:
		return false
	}
}

// AnyToken's syncDepartmentCompositeGroup emits routes only for models
// permitted by a subset of the department's pools. A matched empty list
// therefore denies selection. Native Sub2API routes remain preferences.
func (g *Group) schedulingModelRoute(model string) (ids []int64, strict bool) {
	if !g.ModelRoutingEnabled || len(g.ModelRouting) == 0 || model == "" {
		return nil, false
	}
	if g.Platform != PlatformAnthropic || !strings.HasPrefix(g.Name, "dept-mix-") {
		return g.GetRoutingAccountIDs(model), false
	}

	// Match the same spellings accepted at ingress. Prefer exact names over
	// the generated dated snapshot patterns, even when the list is empty.
	model = normalizeClaudeCodeLongContextModel(strings.ToLower(strings.TrimSpace(model)))
	candidates := groupModelAllowlistCandidates(strings.TrimPrefix(model, "models/"))
	for _, candidate := range candidates {
		if route, found := g.ModelRouting[candidate]; found {
			return route, true
		}
	}
	for _, candidate := range candidates {
		var best string
		for pattern := range g.ModelRouting {
			if len(pattern) > len(best) && matchModelPattern(pattern, candidate) {
				best = pattern
			}
		}
		if best != "" {
			return g.ModelRouting[best], true
		}
	}
	return nil, false
}

func (s *GatewayService) resolveGatewayGroup(ctx context.Context, groupID *int64) (*Group, *int64, error) {
	if groupID == nil {
		return nil, nil, nil
	}

	currentID := *groupID
	visited := map[int64]struct{}{}
	for {
		if _, seen := visited[currentID]; seen {
			return nil, nil, fmt.Errorf("fallback group cycle detected")
		}
		visited[currentID] = struct{}{}

		group, err := s.resolveGroupByID(ctx, currentID)
		if err != nil {
			return nil, nil, err
		}

		if !group.ClaudeCodeOnly || IsClaudeCodeClient(ctx) {
			return group, &currentID, nil
		}

		if group.FallbackGroupID == nil {
			return nil, nil, ErrClaudeCodeOnly
		}
		currentID = *group.FallbackGroupID
	}
}

// StickyLookupGroupID resolves the same namespace for ingress and thread lookups as selection.
func (s *GatewayService) StickyLookupGroupID(ctx context.Context, group *Group, id *int64) *int64 {
	if group != nil && group.ClaudeCodeOnly && !IsClaudeCodeClient(ctx) {
		if _, resolved, err := s.checkClaudeCodeRestriction(ctx, id); err == nil {
			return resolved
		}
	}
	return id
}

// checkClaudeCodeRestriction 检查分组的 Claude Code 客户端限制
// 如果分组启用了 claude_code_only 且请求不是来自 Claude Code 客户端：
//   - 有降级分组：返回降级分组的 ID
//   - 无降级分组：返回 ErrClaudeCodeOnly 错误
func (s *GatewayService) checkClaudeCodeRestriction(ctx context.Context, groupID *int64) (*Group, *int64, error) {
	if groupID == nil {
		return nil, groupID, nil
	}

	// 强制平台模式不检查 Claude Code 限制
	if forcePlatform, hasForcePlatform := ctx.Value(ctxkey.ForcePlatform).(string); hasForcePlatform && forcePlatform != "" {
		return nil, groupID, nil
	}

	group, resolvedID, err := s.resolveGatewayGroup(ctx, groupID)
	if err != nil {
		return nil, nil, err
	}

	return group, resolvedID, nil
}

func (s *GatewayService) resolvePlatform(ctx context.Context, groupID *int64, group *Group, requestedModel string) (string, bool, error) {
	forcePlatform, hasForcePlatform := ctx.Value(ctxkey.ForcePlatform).(string)
	if hasForcePlatform && forcePlatform != "" {
		return forcePlatform, true, nil
	}
	if platform, ok := ResolvedTargetPlatformFromContext(ctx); ok {
		return platform, false, nil
	}
	if group != nil {
		if group.Platform == PlatformComposite {
			decision, ok, err := s.resolveCompositeRouteDecision(ctx, group, requestedModel, CompositeRouteEndpointAny)
			if err != nil {
				return "", false, err
			}
			if !ok {
				return "", false, fmt.Errorf("%w supporting model: %s (composite target platform unknown)", ErrNoAvailableAccounts, requestedModel)
			}
			return decision.TargetPlatform, false, nil
		}
		return group.Platform, false, nil
	}
	if groupID != nil {
		group, err := s.resolveGroupByID(ctx, *groupID)
		if err != nil {
			return "", false, err
		}
		if group.Platform == PlatformComposite {
			decision, ok, err := s.resolveCompositeRouteDecision(ctx, group, requestedModel, CompositeRouteEndpointAny)
			if err != nil {
				return "", false, err
			}
			if !ok {
				return "", false, fmt.Errorf("%w supporting model: %s (composite target platform unknown)", ErrNoAvailableAccounts, requestedModel)
			}
			return decision.TargetPlatform, false, nil
		}
		return group.Platform, false, nil
	}
	return PlatformAnthropic, false, nil
}

func (s *GatewayService) listSchedulableAccounts(ctx context.Context, groupID *int64, platform string, hasForcePlatform bool) ([]Account, bool, error) {
	accounts, _, useMixed, err := s.listSchedulableAccountsWithThresholdBlocked(ctx, groupID, platform, hasForcePlatform)
	return accounts, useMixed, err
}

func (s *GatewayService) listSchedulableAccountsWithThresholdBlocked(ctx context.Context, groupID *int64, platform string, hasForcePlatform bool) ([]Account, []Account, bool, error) {
	if s.schedulerSnapshot != nil {
		accounts, useMixed, err := s.schedulerSnapshot.ListSchedulableAccounts(ctx, groupID, platform, hasForcePlatform)
		var blocked []Account
		if err == nil {
			accounts, blocked = s.filterAccountsBySchedulingThresholdWithBlocked(ctx, accounts)
			if platform == PlatformGrok || strings.EqualFold(platform, PlatformGrok) {
				accounts = s.filterGrokFreeQuotaAccountsForGateway(ctx, accounts)
			}
			slog.Debug("account_scheduling_list_snapshot",
				"group_id", derefGroupID(groupID),
				"platform", platform,
				"use_mixed", useMixed,
				"count", len(accounts))
			if slog.Default().Enabled(ctx, slog.LevelDebug) {
				for _, acc := range accounts {
					slog.Debug("account_scheduling_account_detail",
						"account_id", acc.ID,
						"name", acc.Name,
						"platform", acc.Platform,
						"type", acc.Type,
						"status", acc.Status,
						"tls_fingerprint", acc.IsTLSFingerprintEnabled())
				}
			}
		}
		return accounts, blocked, useMixed, err
	}
	useMixed := (platform == PlatformAnthropic || platform == PlatformGemini) && !hasForcePlatform
	if useMixed {
		platforms := []string{platform, PlatformAntigravity}
		var accounts []Account
		var err error
		if groupID != nil {
			accounts, err = s.accountRepo.ListSchedulableByGroupIDAndPlatforms(ctx, *groupID, platforms)
		} else if s.cfg != nil && s.cfg.RunMode == config.RunModeSimple {
			accounts, err = s.accountRepo.ListSchedulableByPlatforms(ctx, platforms)
		} else {
			accounts, err = s.accountRepo.ListSchedulableUngroupedByPlatforms(ctx, platforms)
		}
		if err != nil {
			slog.Debug("account_scheduling_list_failed",
				"group_id", derefGroupID(groupID),
				"platform", platform,
				"error", err)
			return nil, nil, useMixed, err
		}
		filtered := make([]Account, 0, len(accounts))
		for _, acc := range accounts {
			if acc.Platform == PlatformAntigravity && !acc.IsMixedSchedulingEnabled() {
				continue
			}
			filtered = append(filtered, acc)
		}
		slog.Debug("account_scheduling_list_mixed",
			"group_id", derefGroupID(groupID),
			"platform", platform,
			"raw_count", len(accounts),
			"filtered_count", len(filtered))
		if slog.Default().Enabled(ctx, slog.LevelDebug) {
			for _, acc := range filtered {
				slog.Debug("account_scheduling_account_detail",
					"account_id", acc.ID,
					"name", acc.Name,
					"platform", acc.Platform,
					"type", acc.Type,
					"status", acc.Status,
					"tls_fingerprint", acc.IsTLSFingerprintEnabled())
			}
		}
		kept, blocked := s.filterAccountsBySchedulingThresholdWithBlocked(ctx, filtered)
		return kept, blocked, useMixed, nil
	}

	var accounts []Account
	var err error
	if s.cfg != nil && s.cfg.RunMode == config.RunModeSimple {
		accounts, err = s.accountRepo.ListSchedulableByPlatform(ctx, platform)
	} else if groupID != nil {
		accounts, err = s.accountRepo.ListSchedulableByGroupIDAndPlatform(ctx, *groupID, platform)
		// 分组内无账号则返回空列表，由上层处理错误，不再回退到全平台查询
	} else {
		accounts, err = s.accountRepo.ListSchedulableUngroupedByPlatform(ctx, platform)
	}
	if err != nil {
		slog.Debug("account_scheduling_list_failed",
			"group_id", derefGroupID(groupID),
			"platform", platform,
			"error", err)
		return nil, nil, useMixed, err
	}
	slog.Debug("account_scheduling_list_single",
		"group_id", derefGroupID(groupID),
		"platform", platform,
		"count", len(accounts))
	if slog.Default().Enabled(ctx, slog.LevelDebug) {
		for _, acc := range accounts {
			slog.Debug("account_scheduling_account_detail",
				"account_id", acc.ID,
				"name", acc.Name,
				"platform", acc.Platform,
				"type", acc.Type,
				"status", acc.Status,
				"tls_fingerprint", acc.IsTLSFingerprintEnabled())
		}
	}
	kept, blocked := s.filterAccountsBySchedulingThresholdWithBlocked(ctx, accounts)
	if platform == PlatformGrok || strings.EqualFold(platform, PlatformGrok) {
		kept = s.filterGrokFreeQuotaAccountsForGateway(ctx, kept)
	}
	return kept, blocked, useMixed, nil
}

// WithSingleAntigravityAccountGroupProbe 为请求挂载「分组是否只有一个 antigravity 可调度账号」的延迟判定。
// 只有 antigravity 账号遇到 503 或模型限流预检查时才会查询；其他平台的请求不读取该判定。
func (s *GatewayService) WithSingleAntigravityAccountGroupProbe(ctx context.Context, groupID *int64) context.Context {
	var probeGroupID *int64
	if groupID != nil {
		id := *groupID
		probeGroupID = &id
	}
	return WithSingleAccountRetryProbe(ctx, func(probeCtx context.Context) bool {
		return s.isSingleAntigravityAccountGroup(probeCtx, probeGroupID)
	})
}

// isSingleAntigravityAccountGroup 检查指定分组是否只有一个 antigravity 平台的可调度账号。
// 单账号分组收到 503 时原地重试而不设置模型限流，避免后续请求连续快速失败。
func (s *GatewayService) isSingleAntigravityAccountGroup(ctx context.Context, groupID *int64) bool {
	accounts, _, err := s.listSchedulableAccounts(ctx, groupID, PlatformAntigravity, true)
	if err != nil {
		return false
	}
	return len(accounts) == 1
}

func (s *GatewayService) tryBackSwitchStandInToPrimary(
	ctx context.Context,
	groupID *int64,
	sessionHash string,
	requestedModel string,
	stickyAccount *Account,
	candidatePool func() []*Account,
	isExcluded func(int64) bool,
	isChannelRestricted func(*Account) bool,
	markHydratedRestricted func(int64),
	platform string,
	useMixed bool,
	orderOpts schedulingOrderOptions,
) (*AccountSelectionResult, bool, error) {
	if s == nil || s.concurrencyService == nil || stickyAccount == nil || sessionHash == "" {
		return nil, false, nil
	}
	if !stickyAccount.IsDualPoolEnabled() || stickyAccount.GetPoolTier() != "MAX" || stickyAccount.IsModelDedicatedLane(requestedModel) {
		return nil, false, nil
	}
	reqCtx, ok := StickyRequestContextFromContext(ctx)
	if !ok || !reqCtx.AllowStandInBackSwitch {
		return nil, false, nil
	}
	meta := s.GetStickySessionMeta(ctx, groupID, sessionHash)
	eligible, reason := ShouldBackSwitchStandIn(meta, stickyAccount.ID, time.Now())
	if !eligible {
		return nil, false, nil
	}

	stickyPriority := stickyAccount.GetEffectivePriorityForModel(requestedModel)
	var proCandidates []*Account
	for _, acc := range candidatePool() {
		if acc == nil || acc.ID == stickyAccount.ID || isExcluded(acc.ID) {
			continue
		}
		if !acc.IsDualPoolEnabled() || acc.GetPoolTier() != "PRO" {
			continue
		}
		if acc.GetEffectivePriorityForModel(requestedModel) >= stickyPriority {
			continue
		}
		if !acc.IsAllowedByDualPoolRiskGate(ctx) ||
			!s.isAccountSchedulableForSelection(acc) ||
			!s.isGatewayAccountProfitEligible(ctx, acc) ||
			!s.isAccountAllowedForPlatform(acc, platform, useMixed) ||
			(requestedModel != "" && !s.isModelSupportedByAccountWithContext(ctx, acc, requestedModel)) ||
			isChannelRestricted(acc) ||
			!s.isAccountSchedulableForModelSelection(ctx, acc, requestedModel) ||
			!s.isAccountSchedulableForQuota(acc) ||
			!s.isAccountSchedulableForWindowCost(ctx, acc, false) ||
			!s.isAccountSchedulableForRPM(ctx, acc, false) {
			continue
		}
		proCandidates = append(proCandidates, acc)
	}
	if len(proCandidates) == 0 {
		return nil, false, nil
	}

	proLoads := make([]AccountWithConcurrency, 0, len(proCandidates))
	for _, acc := range proCandidates {
		proLoads = append(proLoads, AccountWithConcurrency{
			ID:             acc.ID,
			MaxConcurrency: acc.loadFactorForModel(requestedModel),
		})
	}
	loadMap, err := s.concurrencyService.GetAccountsLoadBatchFresh(ctx, proLoads)
	if err != nil {
		return nil, false, nil
	}
	var healthyPro []accountWithLoad
	for _, acc := range proCandidates {
		loadInfo := loadMap[acc.ID]
		if loadInfo == nil {
			continue
		}
		limit := acc.GetEffectiveConcurrencyForModel(requestedModel)
		if limit > 0 && (loadInfo.CurrentConcurrency+loadInfo.WaitingCount)*100 >= limit*StandInBackSwitchMaxLoad {
			continue
		}
		if loadInfo.LoadRate < StandInBackSwitchMaxLoad {
			healthyPro = append(healthyPro, accountWithLoad{account: acc, loadInfo: loadInfo})
		}
	}
	if len(healthyPro) == 0 {
		return nil, false, nil
	}

	order := s.newSchedulingOrder(healthyPro, requestedModel, orderOpts)
	defer order.close()
	for candidate := order.next(); candidate != nil; candidate = order.next() {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, false, ctxErr
		}
		effConc := candidate.account.GetEffectiveConcurrencyForModel(requestedModel)
		slot, slotErr := s.tryAcquireAccountSlot(ctx, candidate.account.ID, effConc)
		if slotErr != nil || !slot.Acquired {
			continue
		}
		if !s.checkAndRegisterSession(ctx, candidate.account, sessionHash) {
			slot.ReleaseFunc()
			continue
		}
		selected, selErr := s.newSelectionResult(ctx, candidate.account, true, slot.ReleaseFunc, nil, isChannelRestricted)
		if errors.Is(selErr, errHydratedChannelRestricted) {
			if markHydratedRestricted != nil {
				markHydratedRestricted(candidate.account.ID)
			}
			continue
		}
		if selErr != nil || selected == nil {
			continue
		}
		selected.standInMeta = meta
		selected.standInReleaseToken = s.prepareStandInRelease(ctx, stickyAccount, sessionHash)
		selected.StandInBackSwitched = true
		slog.Info("sticky.standin_back_switch",
			"group_id", derefGroupID(groupID),
			"session_hash", shortSessionHash(sessionHash),
			"reason", reason,
			"from_max_account_id", stickyAccount.ID,
			"to_pro_account_id", candidate.account.ID,
			"pro_load_rate", candidate.loadInfo.LoadRate,
		)
		return selected, true, nil
	}
	return nil, false, nil
}

func (s *GatewayService) isAccountAllowedForPlatform(account *Account, platform string, useMixed bool) bool {
	if account == nil {
		return false
	}
	if useMixed {
		if account.Platform == platform {
			return true
		}
		return account.Platform == PlatformAntigravity && account.IsMixedSchedulingEnabled()
	}
	return account.Platform == platform
}

func (s *GatewayService) isAccountSchedulableForSelection(account *Account) bool {
	if account == nil {
		return false
	}
	return account.IsSchedulable()
}

func (s *GatewayService) isEligibleForDualPoolCapacityFallback(
	ctx context.Context,
	acc *Account,
	platform string,
	useMixed bool,
	requestedModel string,
	isChannelRestricted func(*Account) bool,
) bool {
	if !acc.IsDualPoolEnabled() || acc.GetPoolTier() != "PRO" {
		return false
	}
	if !acc.IsAllowedByDualPoolRiskGate(ctx) {
		return false
	}
	if !s.isGatewayAccountProfitEligible(ctx, acc) {
		return false
	}
	if !s.isAccountAllowedForPlatform(acc, platform, useMixed) {
		return false
	}
	if requestedModel != "" && !s.isModelSupportedByAccountWithContext(ctx, acc, requestedModel) {
		return false
	}
	if isChannelRestricted != nil && isChannelRestricted(acc) {
		return false
	}
	return true
}

// hasTemporarilyUnavailablePrimaryPool checks whether the persistent account
// pool contains at least one preferred Pro shield account that was excluded
// upstream by ListSchedulable* solely because of transient capacity/watermark
// cooldown (e.g., 85% 5h soft-sleep TempUnschedulableUntil, 429 RateLimitResetAt,
// or 529 OverloadUntil). Invoked only when a non-dedicated dual-pool Max backup
// account is chosen without an already-observed in-memory Pro capacity miss.
func (s *GatewayService) hasTemporarilyUnavailablePrimaryPool(
	ctx context.Context,
	groupID *int64,
	platform string,
	useMixed bool,
	requestedModel string,
	routingAccountIDs []int64,
	excludedIDs map[int64]struct{},
	isChannelRestricted func(*Account) bool,
	selectedMax *Account,
) bool {
	if s == nil || s.accountRepo == nil || selectedMax == nil || platform == "" {
		return false
	}
	platforms := []string{platform}
	if useMixed && platform != PlatformAntigravity {
		platforms = append(platforms, PlatformAntigravity)
	}
	includeGrouped := s.cfg != nil && s.cfg.RunMode == config.RunModeSimple
	configured, err := s.listPrimaryPoolAvailabilityCandidates(ctx, groupID, platforms, includeGrouped)
	if err != nil || len(configured) == 0 {
		return false
	}
	var fallback dualPoolCapacityFallback
	routingSet := accountIDSet(routingAccountIDs)
	for i := range configured {
		// Copy by value before passing &acc so concurrent readers never mutate
		// cached snapshot structs in primaryPoolCandidatesCache.
		acc := configured[i]
		if _, excluded := excludedIDs[acc.ID]; excluded {
			continue
		}
		if _, inRoute := routingSet[acc.ID]; len(routingSet) > 0 && !inRoute {
			continue
		}
		if !acc.isTemporarilyUnavailableForCapacity() && !acc.isModelRateLimitedWithContext(ctx, requestedModel) {
			continue
		}
		if s.isEligibleForDualPoolCapacityFallback(ctx, &acc, platform, useMixed, requestedModel, isChannelRestricted) {
			fallback.unavailable(&acc, requestedModel)
		}
	}
	return fallback.appliesTo(selectedMax, requestedModel)
}

const defaultPrimaryPoolCandidatesCacheTTL = 5 * time.Second

func (s *GatewayService) effectivePrimaryPoolCandidatesTTL() time.Duration {
	if s.primaryPoolCandidatesTTL > 0 {
		return s.primaryPoolCandidatesTTL
	}
	if s.schedulerSnapshot != nil {
		return defaultPrimaryPoolCandidatesCacheTTL
	}
	return 0
}

func (s *GatewayService) listPrimaryPoolAvailabilityCandidates(
	ctx context.Context,
	groupID *int64,
	platforms []string,
	includeGrouped bool,
) ([]Account, error) {
	ttl := s.effectivePrimaryPoolCandidatesTTL()
	if ttl <= 0 {
		return s.accountRepo.ListModelAvailabilityCandidates(ctx, groupID, platforms, includeGrouped)
	}
	key := fmt.Sprintf("g=%d|p=%s|inc=%t", derefGroupID(groupID), strings.Join(platforms, ","), includeGrouped)
	now := time.Now()
	s.primaryPoolCandidatesMu.RLock()
	if entry, ok := s.primaryPoolCandidatesCache[key]; ok && now.Before(entry.expiresAt) {
		s.primaryPoolCandidatesMu.RUnlock()
		return entry.accounts, nil
	}
	s.primaryPoolCandidatesMu.RUnlock()

	v, err, _ := s.primaryPoolCandidatesSF.Do(key, func() (any, error) {
		now := time.Now()
		s.primaryPoolCandidatesMu.RLock()
		if entry, ok := s.primaryPoolCandidatesCache[key]; ok && now.Before(entry.expiresAt) {
			s.primaryPoolCandidatesMu.RUnlock()
			return entry.accounts, nil
		}
		s.primaryPoolCandidatesMu.RUnlock()

		loaded, loadErr := s.accountRepo.ListModelAvailabilityCandidates(ctx, groupID, platforms, includeGrouped)
		if loadErr != nil {
			return nil, loadErr
		}
		for i := range loaded {
			loaded[i].PrepareSharedSnapshot()
		}
		s.primaryPoolCandidatesMu.Lock()
		if s.primaryPoolCandidatesCache == nil {
			s.primaryPoolCandidatesCache = make(map[string]primaryPoolCandidatesEntry, 16)
		} else if len(s.primaryPoolCandidatesCache) >= 512 {
			for k, e := range s.primaryPoolCandidatesCache {
				if !now.Before(e.expiresAt) {
					delete(s.primaryPoolCandidatesCache, k)
				}
			}
		}
		s.primaryPoolCandidatesCache[key] = primaryPoolCandidatesEntry{
			accounts:  loaded,
			expiresAt: now.Add(ttl),
		}
		s.primaryPoolCandidatesMu.Unlock()
		return loaded, nil
	})
	if err != nil {
		return nil, err
	}
	accounts, _ := v.([]Account)
	return accounts, nil
}

func (s *GatewayService) isAccountSchedulableForModelSelection(ctx context.Context, account *Account, requestedModel string) bool {
	if account == nil {
		return false
	}
	return account.IsSchedulableForModelWithContext(ctx, requestedModel)
}

// isAccountInGroup checks if the account belongs to the specified group.
// When groupID is nil, returns true only for ungrouped accounts (no group assignments).
func (s *GatewayService) isAccountInGroup(account *Account, groupID *int64) bool {
	if account == nil {
		return false
	}
	if groupID == nil {
		// 无分组的 API Key 只能使用未分组的账号
		return len(account.AccountGroups) == 0
	}
	for _, ag := range account.AccountGroups {
		if ag.GroupID == *groupID {
			return true
		}
	}
	return false
}

func (s *GatewayService) tryAcquireAccountSlot(ctx context.Context, accountID int64, maxConcurrency int) (*AcquireResult, error) {
	if s.concurrencyService == nil {
		return &AcquireResult{Acquired: true, ReleaseFunc: func() {}}, nil
	}
	return s.concurrencyService.AcquireAccountSlot(ctx, accountID, maxConcurrency)
}

type usageLogWindowStatsBatchProvider interface {
	GetAccountWindowStatsBatch(ctx context.Context, accountIDs []int64, startTime time.Time) (map[int64]*usagestats.AccountStats, error)
}

type windowCostPrefetchContextKeyType struct{}

var windowCostPrefetchContextKey = windowCostPrefetchContextKeyType{}

func windowCostFromPrefetchContext(ctx context.Context, accountID int64) (float64, bool) {
	if ctx == nil || accountID <= 0 {
		return 0, false
	}
	m, ok := ctx.Value(windowCostPrefetchContextKey).(map[int64]float64)
	if !ok || len(m) == 0 {
		return 0, false
	}
	v, exists := m[accountID]
	return v, exists
}

func (s *GatewayService) withWindowCostPrefetch(ctx context.Context, accounts []Account) context.Context {
	if ctx == nil || len(accounts) == 0 || s.sessionLimitCache == nil || s.usageLogRepo == nil {
		return ctx
	}

	accountByID := make(map[int64]*Account)
	accountIDs := make([]int64, 0, len(accounts))
	for i := range accounts {
		account := &accounts[i]
		if account == nil || !account.IsAnthropicOAuthOrSetupToken() {
			continue
		}
		if account.GetWindowCostLimit() <= 0 {
			continue
		}
		accountByID[account.ID] = account
		accountIDs = append(accountIDs, account.ID)
	}
	if len(accountIDs) == 0 {
		return ctx
	}

	costs := make(map[int64]float64, len(accountIDs))
	cacheValues, err := s.sessionLimitCache.GetWindowCostBatch(ctx, accountIDs)
	if err == nil {
		for accountID, cost := range cacheValues {
			costs[accountID] = cost
		}
		windowCostPrefetchCacheHitTotal.Add(int64(len(cacheValues)))
	} else {
		windowCostPrefetchErrorTotal.Add(1)
		logger.LegacyPrintf("service.gateway", "window_cost batch cache read failed: %v", err)
	}
	cacheMissCount := len(accountIDs) - len(costs)
	if cacheMissCount < 0 {
		cacheMissCount = 0
	}
	windowCostPrefetchCacheMissTotal.Add(int64(cacheMissCount))

	missingByStart := make(map[int64][]int64)
	startTimes := make(map[int64]time.Time)
	for _, accountID := range accountIDs {
		if _, ok := costs[accountID]; ok {
			continue
		}
		account := accountByID[accountID]
		if account == nil {
			continue
		}
		startTime := account.GetCurrentWindowStartTime()
		startKey := startTime.Unix()
		missingByStart[startKey] = append(missingByStart[startKey], accountID)
		startTimes[startKey] = startTime
	}
	if len(missingByStart) == 0 {
		return context.WithValue(ctx, windowCostPrefetchContextKey, costs)
	}

	batchReader, hasBatch := s.usageLogRepo.(usageLogWindowStatsBatchProvider)
	for startKey, ids := range missingByStart {
		startTime := startTimes[startKey]

		if hasBatch {
			windowCostPrefetchBatchSQLTotal.Add(1)
			queryStart := time.Now()
			statsByAccount, err := batchReader.GetAccountWindowStatsBatch(ctx, ids, startTime)
			if err == nil {
				slog.Debug("window_cost_batch_query_ok",
					"accounts", len(ids),
					"window_start", startTime.Format(time.RFC3339),
					"duration_ms", time.Since(queryStart).Milliseconds())
				for _, accountID := range ids {
					stats := statsByAccount[accountID]
					cost := 0.0
					if stats != nil {
						cost = stats.StandardCost
					}
					costs[accountID] = cost
					_ = s.sessionLimitCache.SetWindowCost(ctx, accountID, cost)
				}
				continue
			}
			windowCostPrefetchErrorTotal.Add(1)
			logger.LegacyPrintf("service.gateway", "window_cost batch db query failed: start=%s err=%v", startTime.Format(time.RFC3339), err)
		}

		// 回退路径：缺少批量仓储能力或批量查询失败时，按账号单查（失败开放）。
		windowCostPrefetchFallbackTotal.Add(int64(len(ids)))
		for _, accountID := range ids {
			stats, err := s.usageLogRepo.GetAccountWindowStats(ctx, accountID, startTime)
			if err != nil {
				windowCostPrefetchErrorTotal.Add(1)
				continue
			}
			cost := stats.StandardCost
			costs[accountID] = cost
			_ = s.sessionLimitCache.SetWindowCost(ctx, accountID, cost)
		}
	}

	return context.WithValue(ctx, windowCostPrefetchContextKey, costs)
}

// isAccountSchedulableForQuota 检查账号是否在配额限制内
// 适用于配置了 quota_limit 的 apikey、bedrock 和 service_account 类型账号
func (s *GatewayService) isAccountSchedulableForQuota(account *Account) bool {
	if !account.SupportsAccountQuota() {
		return true
	}
	return !account.IsQuotaExceeded()
}

// isAccountSchedulableForWindowCost 检查账号是否可根据窗口费用进行调度
// 仅适用于 Anthropic OAuth/SetupToken 账号
// 返回 true 表示可调度，false 表示不可调度
func (s *GatewayService) isAccountSchedulableForWindowCost(ctx context.Context, account *Account, isSticky bool) bool {
	// 只检查 Anthropic OAuth/SetupToken 账号
	if !account.IsAnthropicOAuthOrSetupToken() {
		return true
	}

	limit := account.GetWindowCostLimit()
	if limit <= 0 {
		return true // 未启用窗口费用限制
	}

	// 尝试从缓存获取窗口费用
	var currentCost float64
	if cost, ok := windowCostFromPrefetchContext(ctx, account.ID); ok {
		currentCost = cost
		goto checkSchedulability
	}
	if s.sessionLimitCache != nil {
		if cost, hit, err := s.sessionLimitCache.GetWindowCost(ctx, account.ID); err == nil && hit {
			currentCost = cost
			goto checkSchedulability
		}
	}

	// 缓存未命中，从数据库查询
	{
		// 使用统一的窗口开始时间计算逻辑（考虑窗口过期情况）
		startTime := account.GetCurrentWindowStartTime()

		stats, err := s.usageLogRepo.GetAccountWindowStats(ctx, account.ID, startTime)
		if err != nil {
			// 失败开放：查询失败时允许调度
			return true
		}

		// 使用标准费用（不含账号倍率）
		currentCost = stats.StandardCost

		// 设置缓存（忽略错误）
		if s.sessionLimitCache != nil {
			_ = s.sessionLimitCache.SetWindowCost(ctx, account.ID, currentCost)
		}
	}

checkSchedulability:
	schedulability := account.CheckWindowCostSchedulability(currentCost)

	switch schedulability {
	case WindowCostSchedulable:
		return true
	case WindowCostStickyOnly:
		return isSticky
	case WindowCostNotSchedulable:
		return false
	}
	return true
}

// rpmPrefetchContextKey is the context key for prefetched RPM counts.
type rpmPrefetchContextKeyType struct{}

var rpmPrefetchContextKey = rpmPrefetchContextKeyType{}

func rpmFromPrefetchContext(ctx context.Context, accountID int64) (int, bool) {
	if v, ok := ctx.Value(rpmPrefetchContextKey).(map[int64]int); ok {
		count, found := v[accountID]
		return count, found
	}
	return 0, false
}

// withRPMPrefetch 批量预取所有候选账号的 RPM 计数
func (s *GatewayService) withRPMPrefetch(ctx context.Context, accounts []Account) context.Context {
	if s.rpmCache == nil {
		return ctx
	}

	var ids []int64
	for i := range accounts {
		if accounts[i].IsAnthropicOAuthOrSetupToken() && accounts[i].GetBaseRPM() > 0 {
			ids = append(ids, accounts[i].ID)
		}
	}
	if len(ids) == 0 {
		return ctx
	}

	counts, err := s.rpmCache.GetRPMBatch(ctx, ids)
	if err != nil {
		return ctx // 失败开放
	}
	return context.WithValue(ctx, rpmPrefetchContextKey, counts)
}

// isAccountSchedulableForRPM 检查账号是否可根据 RPM 进行调度
// 仅适用于 Anthropic OAuth/SetupToken 账号
func (s *GatewayService) isAccountSchedulableForRPM(ctx context.Context, account *Account, isSticky bool) bool {
	if !account.IsAnthropicOAuthOrSetupToken() {
		return true
	}
	baseRPM := account.GetBaseRPM()
	if baseRPM <= 0 {
		return true
	}

	// 尝试从预取缓存获取
	var currentRPM int
	if count, ok := rpmFromPrefetchContext(ctx, account.ID); ok {
		currentRPM = count
	} else if s.rpmCache != nil {
		if count, err := s.rpmCache.GetRPM(ctx, account.ID); err == nil {
			currentRPM = count
		}
		// 失败开放：GetRPM 错误时允许调度
	}

	schedulability := account.CheckRPMSchedulability(currentRPM)
	switch schedulability {
	case WindowCostSchedulable:
		return true
	case WindowCostStickyOnly:
		return isSticky
	case WindowCostNotSchedulable:
		return false
	}
	return true
}

// IncrementAccountRPM increments the RPM counter for the given account.
// 已知 TOCTOU 竞态：调度时读取 RPM 计数与此处递增之间存在时间窗口，
// 高并发下可能短暂超出 RPM 限制。这是与 WindowCost 一致的 soft-limit
// 设计权衡——可接受的少量超额优于加锁带来的延迟和复杂度。
func (s *GatewayService) IncrementAccountRPM(ctx context.Context, accountID int64) error {
	if s.rpmCache == nil {
		return nil
	}
	_, err := s.rpmCache.IncrementRPM(ctx, accountID)
	return err
}

// Each state belongs to one synchronous selector invocation.
type selectionSessionKey struct{}

// SelectionDiagnostics is owned by one synchronous Messages selection.
// Counts are attempts across layers/groups, not unique account or session IDs.
// Reuse the existing traversal; do not load another snapshot on failure.
type SelectionDiagnostics struct {
	Listed, ThresholdBlocked, Candidates, Unavailable, ModelBlocked int
	SessionDenied, RelayDenied, SessionCacheErrors                  int
}
type selectionDiagnosticsKey struct{}

func WithSelectionDiagnostics(ctx context.Context, d *SelectionDiagnostics) context.Context {
	return context.WithValue(ctx, selectionDiagnosticsKey{}, d)
}

type selectionSessionState struct {
	pending     *sessionReservation
	diagnostics *SelectionDiagnostics
}

// A timed reservation tracks all owners, including requests on an established
// session. The returned callback stops renewal and settles just this owner.
type timedSessionCache interface {
	ReserveTimedSession(context.Context, int64, string, int, time.Duration, string) (bool, func(context.Context, bool) error, error)
}

type sessionReservation struct {
	finishTimed    func(context.Context, bool) error
	cache          SessionLimitCache
	accountID      int64
	session, owner string
}

func (r *sessionReservation) finish(served bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var err error
	if r.finishTimed != nil {
		err = r.finishTimed(ctx, served)
	} else {
		err = r.cache.FinishSession(ctx, r.accountID, r.session, r.owner, served)
	}
	if err != nil {
		slog.Warn("session_limit.finish_failed", "account_id", r.accountID, "error", err)
	}
}

// FinishSession settles this selection once. A partial upstream result with
// metered usage counts as served. Max tracks established sessions too so a back-switch cannot evict a live owner.
func (r *AccountSelectionResult) FinishSession(served bool) {
	if r != nil && r.sessionReservation != nil {
		r.sessionReservation.finish(served)
		r.sessionReservation = nil
	}
}

type standInSessionCache interface {
	ReserveStandInSession(context.Context, int64, string, int, time.Duration, string) (bool, bool, error)
	PrepareStandInRelease(context.Context, int64, string, string, time.Duration) (string, error)
	ReleaseStandIn(context.Context, int64, string, string) error
}

func (s *GatewayService) prepareStandInRelease(ctx context.Context, a *Account, key string) string {
	cache, ok := s.sessionLimitCache.(standInSessionCache)
	if !ok || !a.IsAnthropicOAuthOrSetupToken() || a.GetMaxSessions() <= 0 {
		return ""
	}
	idle, _ := a.SessionIdleTimeout()
	token, err := cache.PrepareStandInRelease(ctx, a.ID, key, uuid.NewString(), idle)
	if err != nil {
		slog.Warn("session_limit.prepare_standin_release_failed", "account_id", a.ID, "error", err)
		return ""
	}
	return token
}

func (s *GatewayService) releaseStandIn(ctx context.Context, sel *AccountSelectionResult, key string) error {
	if cache, ok := s.sessionLimitCache.(standInSessionCache); ok {
		return cache.ReleaseStandIn(ctx, sel.StickyBoundAccountID, key, sel.standInReleaseToken)
	}
	return nil
}

// checkAndRegisterSession 检查并注册会话，用于会话数量限制
// Applies to Anthropic regional relays and OAuth/SetupToken accounts.
// sessionID: 会话标识符（使用粘性会话的 hash）
// 返回 true 表示允许（在限制内或会话已存在），false 表示拒绝（超出限制且是新会话）
func (s *GatewayService) checkAndRegisterSession(ctx context.Context, account *Account, sessionID string) bool {
	state, _ := ctx.Value(selectionSessionKey{}).(*selectionSessionState)
	if state != nil && state.pending != nil {
		state.pending.finish(false)
		state.pending = nil
	}

	// A regional relay is an API key at ingress. Keep the regional
	// OAuth account's own reservation and limits unchanged.
	if !account.IsAnthropicOAuthOrSetupToken() {
		allowed := s.admitRelaySession(ctx, account, sessionID, true)
		if !allowed && state != nil && state.diagnostics != nil {
			state.diagnostics.RelayDenied++
		}
		return allowed
	}

	maxSessions := account.GetMaxSessions()
	if maxSessions <= 0 || sessionID == "" {
		return true // 未启用会话限制或无会话ID
	}

	if s.sessionLimitCache == nil {
		return true // 缓存不可用时允许通过
	}

	idleTimeout, timed := account.SessionIdleTimeout()

	if state == nil {
		allowed, err := s.sessionLimitCache.RegisterSession(ctx, account.ID, sessionID, maxSessions, idleTimeout)
		return allowed || err != nil
	}
	lease := &sessionReservation{cache: s.sessionLimitCache, accountID: account.ID, session: sessionID, owner: uuid.NewString()}
	var allowed, pending bool
	var err error
	if cache, ok := s.sessionLimitCache.(timedSessionCache); timed && ok {
		allowed, lease.finishTimed, err = cache.ReserveTimedSession(ctx, account.ID, sessionID, maxSessions, idleTimeout, lease.owner)
		pending = lease.finishTimed != nil
	} else {
		reserve := s.sessionLimitCache.ReserveSession
		if cache, ok := s.sessionLimitCache.(standInSessionCache); ok && account.IsDualPoolEnabled() && account.GetPoolTier() == "MAX" {
			reserve = cache.ReserveStandInSession
		}
		allowed, pending, err = reserve(ctx, account.ID, sessionID, maxSessions, idleTimeout, lease.owner)
	}
	if state.diagnostics != nil {
		if err != nil {
			state.diagnostics.SessionCacheErrors++
		} else if !allowed {
			state.diagnostics.SessionDenied++
		}
	}
	if err != nil {
		// An interrupted Redis response may already have acquired the slot.
		// Release asynchronously so fail-open requests never stall inline during Redis outages.
		go lease.finish(false)
		return true
	}
	if pending {
		state.pending = lease
	}
	return allowed
}

// ReleaseAccountSession forcibly removes the whole session. Request completion
// must use AccountSelectionResult.FinishSession to settle its own reservation.
func (s *GatewayService) ReleaseAccountSession(ctx context.Context, account *Account, sessionID string) {
	if s == nil || s.sessionLimitCache == nil || account == nil || sessionID == "" {
		return
	}
	if !account.IsAnthropicOAuthOrSetupToken() {
		return
	}
	if account.GetMaxSessions() <= 0 {
		return
	}
	if err := s.sessionLimitCache.UnregisterSession(ctx, account.ID, sessionID); err != nil {
		slog.Debug("session_limit.release_failed",
			"account_id", account.ID,
			"error", err)
	}
}

func (s *GatewayService) getSchedulableAccount(ctx context.Context, accountID int64) (*Account, error) {
	var (
		account *Account
		err     error
	)
	if s.schedulerSnapshot != nil {
		account, err = s.schedulerSnapshot.GetAccount(ctx, accountID)
	} else {
		account, err = s.accountRepo.GetByID(ctx, accountID)
	}
	if err != nil || account == nil {
		return account, err
	}
	if s.isAccountBlockedBySchedulingThreshold(ctx, account) {
		return nil, nil
	}
	// Sticky / non-list selection must honor free soft-gate (same as listSchedulableAccounts).
	if account.IsGrok() {
		if gated := s.filterGrokFreeQuotaAccountsForGateway(ctx, []Account{*account}); len(gated) == 0 {
			return nil, nil
		}
	}
	return account, nil
}

// filterAccountsBySchedulingThreshold 在 accounts 上原地剔除被调度阈值暂停的账号并返回剔除后的切片；
// accounts 必须由调用方独占，调用后只能使用返回值。
func (s *GatewayService) filterAccountsBySchedulingThreshold(ctx context.Context, accounts []Account) []Account {
	kept, _ := s.filterAccountsBySchedulingThresholdWithBlocked(ctx, accounts)
	return kept
}

func (s *GatewayService) filterAccountsBySchedulingThresholdWithBlocked(ctx context.Context, accounts []Account) ([]Account, []Account) {
	if len(accounts) == 0 {
		return accounts, nil
	}

	var blocked []Account
	filtered := accounts[:0]
	for i := range accounts {
		if s.isAccountBlockedBySchedulingThreshold(ctx, &accounts[i]) {
			blocked = append(blocked, accounts[i])
			continue
		}
		filtered = append(filtered, accounts[i])
	}
	clear(accounts[len(filtered):])
	return filtered, blocked
}

func (s *GatewayService) isAccountBlockedBySchedulingThreshold(ctx context.Context, account *Account) bool {
	if s == nil || s.rateLimitService == nil || account == nil {
		return false
	}
	return s.rateLimitService.ApplyAccountSchedulingThreshold(ctx, account)
}

func (s *GatewayService) hydrateSelectedAccount(ctx context.Context, account *Account) (*Account, error) {
	if account != nil && strictTierAdmission(ctx) {
		if s.accountRepo == nil {
			return nil, fmt.Errorf("strict tier account source unavailable")
		}
		fresh, err := s.accountRepo.GetByID(ctx, account.ID)
		if err != nil {
			return nil, err
		}
		if fresh == nil {
			return nil, fmt.Errorf("strict tier account missing")
		}
		return fresh, nil
	}
	if account == nil || s.schedulerSnapshot == nil {
		return account, nil
	}
	hydrated, err := s.schedulerSnapshot.GetAccount(ctx, account.ID)
	if err != nil {
		return nil, err
	}
	if hydrated == nil {
		return nil, fmt.Errorf("selected gateway account %d not found during hydration", account.ID)
	}
	return hydrated, nil
}

var errHydratedChannelRestricted = errors.New("channel pricing restriction after account hydration")

func (s *GatewayService) releasePendingSession(ctx context.Context, accountID int64) {
	state, _ := ctx.Value(selectionSessionKey{}).(*selectionSessionState)
	if state == nil || state.pending == nil {
		return
	}
	if accountID > 0 && state.pending.accountID != accountID {
		return
	}
	state.pending.finish(false)
	state.pending = nil
}

func (s *GatewayService) newSelectionResult(ctx context.Context, account *Account, acquired bool, release func(), waitPlan *AccountWaitPlan, isRestricted func(*Account) bool) (*AccountSelectionResult, error) {
	hydrated, err := s.hydrateSelectedAccount(ctx, account)
	// The full account can map to a different upstream model from the snapshot.
	if err == nil && hydrated != nil && isRestricted != nil && isRestricted(hydrated) {
		err = errHydratedChannelRestricted
	}
	if err != nil {
		waitPlan.Release()
		// release 只在成功结果里返回给调用方；hydrate 失败时这里不释放的话，
		// 已从 Redis 占用的槽位会一直泄漏到 TTL 到期。
		if release != nil {
			release()
		}
		if account != nil {
			s.releasePendingSession(ctx, account.ID)
		}
		return nil, err
	}
	activity := selectionUse
	if acquired {
		activity = selectionAdmission
	} else if waitPlan != nil {
		activity = selectionQueued
	}
	s.recordGatewaySelection(ctx, hydrated, activity)
	return s.hydratedSelectionResult(ctx, hydrated, acquired, release, waitPlan), nil
}

func (s *GatewayService) hydratedSelectionResult(ctx context.Context, hydrated *Account, acquired bool, release func(), waitPlan *AccountWaitPlan) *AccountSelectionResult {
	return attachSelectionProfitGate(ctx, &AccountSelectionResult{
		Account:     hydrated,
		Acquired:    acquired,
		ReleaseFunc: release,
		WaitPlan:    waitPlan,
	})
}

// filterByMinPriority 过滤出优先级最小的账号集合
func filterByMinPriority(accounts []accountWithLoad) []accountWithLoad {
	return filterByMinPriorityForModel(accounts, "")
}

// filterByMinPriorityForModel 过滤出指定模型下有效优先级最小的账号集合
func filterByMinPriorityForModel(accounts []accountWithLoad, requestedModel string) []accountWithLoad {
	if len(accounts) == 0 {
		return accounts
	}
	minPriority := accounts[0].account.GetEffectivePriorityForModel(requestedModel)
	for _, acc := range accounts[1:] {
		if p := acc.account.GetEffectivePriorityForModel(requestedModel); p < minPriority {
			minPriority = p
		}
	}
	result := make([]accountWithLoad, 0, len(accounts))
	for _, acc := range accounts {
		if acc.account.GetEffectivePriorityForModel(requestedModel) == minPriority {
			result = append(result, acc)
		}
	}
	return result
}

// filterByMinLoadRate 过滤出负载率最低的账号集合
func filterByMinLoadRate(accounts []accountWithLoad) []accountWithLoad {
	if len(accounts) == 0 {
		return accounts
	}
	minLoadRate := accounts[0].loadInfo.LoadRate
	for _, acc := range accounts[1:] {
		if acc.loadInfo.LoadRate < minLoadRate {
			minLoadRate = acc.loadInfo.LoadRate
		}
	}
	result := make([]accountWithLoad, 0, len(accounts))
	for _, acc := range accounts {
		if acc.loadInfo.LoadRate == minLoadRate {
			result = append(result, acc)
		}
	}
	return result
}

// filterBySoonestReset 过滤出「会话窗口最早重置」的账号集合（use-it-or-lose-it）。
// 仅保留拥有未来重置时间（SessionWindowEnd 在当前时间之后）且最早的账号；
// 窗口为空或已过期的账号视为无活跃窗口、优先级最低。
// 当所有账号都没有活跃窗口时，返回原集合（不改变后续 LRU 选择）。
func filterBySoonestReset(accounts []accountWithLoad) []accountWithLoad {
	if len(accounts) <= 1 {
		return accounts
	}
	now := time.Now()
	var minEnd *time.Time
	for _, acc := range accounts {
		end := acc.account.SessionWindowEnd
		if end == nil || !now.Before(*end) {
			continue
		}
		if minEnd == nil || end.Before(*minEnd) {
			minEnd = end
		}
	}
	if minEnd == nil {
		// 没有任何账号拥有活跃窗口，保持原集合
		return accounts
	}
	result := make([]accountWithLoad, 0, len(accounts))
	for _, acc := range accounts {
		end := acc.account.SessionWindowEnd
		if end != nil && now.Before(*end) && end.Equal(*minEnd) {
			result = append(result, acc)
		}
	}
	return result
}

// selectByLRU 从集合中选择最久未用的账号
// 如果有多个账号具有相同的最小 LastUsedAt，则随机选择一个
func selectByLRU(accounts []accountWithLoad, preferOAuth bool) *accountWithLoad {
	return selectByLRUWithTimes(accounts, preferOAuth, "", nil)
}

func sortAccountsByPriorityAndLastUsed(accounts []*Account, preferOAuth bool) {
	sortAccountsByPriorityAndLastUsedForModel(accounts, preferOAuth, "")
}

func sortAccountsByPriorityAndLastUsedForModel(accounts []*Account, preferOAuth bool, requestedModel string) {
	sort.SliceStable(accounts, func(i, j int) bool {
		a, b := accounts[i], accounts[j]
		pa, pb := a.GetEffectivePriorityForModel(requestedModel), b.GetEffectivePriorityForModel(requestedModel)
		if pa != pb {
			return pa < pb
		}
		switch {
		case a.LastUsedAt == nil && b.LastUsedAt != nil:
			return true
		case a.LastUsedAt != nil && b.LastUsedAt == nil:
			return false
		case a.LastUsedAt == nil && b.LastUsedAt == nil:
			if preferOAuth && a.Type != b.Type {
				return a.Type == AccountTypeOAuth
			}
			return false
		default:
			return a.LastUsedAt.Before(*b.LastUsedAt)
		}
	})
	shuffleWithinPriorityAndLastUsedForModel(accounts, preferOAuth, requestedModel)
}

// shuffleWithinSortGroups 对排序后的 accountWithLoad 切片，按 (Priority, LoadRate, LastUsedAt) 分组后组内随机打乱。
// 防止并发请求读取同一快照时，确定性排序导致所有请求命中相同账号。
func shuffleWithinSortGroups(accounts []accountWithLoad) {
	shuffleWithinSortGroupsForModel(accounts, "")
}

func shuffleWithinSortGroupsForModel(accounts []accountWithLoad, requestedModel string) {
	if len(accounts) <= 1 {
		return
	}
	i := 0
	for i < len(accounts) {
		j := i + 1
		for j < len(accounts) && sameAccountWithLoadGroupForModel(accounts[i], accounts[j], requestedModel) {
			j++
		}
		if j-i > 1 {
			mathrand.Shuffle(j-i, func(a, b int) {
				accounts[i+a], accounts[i+b] = accounts[i+b], accounts[i+a]
			})
		}
		i = j
	}
}

// sameAccountWithLoadGroup 判断两个 accountWithLoad 是否属于同一排序组
func sameAccountWithLoadGroup(a, b accountWithLoad) bool {
	return sameAccountWithLoadGroupForModel(a, b, "")
}

func sameAccountWithLoadGroupForModel(a, b accountWithLoad, requestedModel string) bool {
	if a.account.GetEffectivePriorityForModel(requestedModel) != b.account.GetEffectivePriorityForModel(requestedModel) {
		return false
	}
	if a.loadInfo.LoadRate != b.loadInfo.LoadRate {
		return false
	}
	return sameLastUsedAt(a.account.LastUsedAt, b.account.LastUsedAt)
}

// shuffleWithinPriorityAndLastUsed 对排序后的 []*Account 切片，按 (Priority, LastUsedAt) 分组后组内随机打乱。
//
// 注意：当 preferOAuth=true 时，需要保证 OAuth 账号在同组内仍然优先，否则会把排序时的偏好打散掉。
// 因此这里采用"组内分区 + 分区内 shuffle"的方式：
// - 先把同组账号按 (OAuth / 非 OAuth) 拆成两段，保持 OAuth 段在前；
// - 再分别在各段内随机打散，避免热点。
func shuffleWithinPriorityAndLastUsed(accounts []*Account, preferOAuth bool) {
	shuffleWithinPriorityAndLastUsedForModel(accounts, preferOAuth, "")
}

func shuffleWithinPriorityAndLastUsedForModel(accounts []*Account, preferOAuth bool, requestedModel string) {
	if len(accounts) <= 1 {
		return
	}
	i := 0
	for i < len(accounts) {
		j := i + 1
		for j < len(accounts) && sameAccountGroupForModel(accounts[i], accounts[j], requestedModel) {
			j++
		}
		if j-i > 1 {
			if preferOAuth {
				oauth := make([]*Account, 0, j-i)
				others := make([]*Account, 0, j-i)
				for _, acc := range accounts[i:j] {
					if acc.Type == AccountTypeOAuth {
						oauth = append(oauth, acc)
					} else {
						others = append(others, acc)
					}
				}
				if len(oauth) > 1 {
					mathrand.Shuffle(len(oauth), func(a, b int) { oauth[a], oauth[b] = oauth[b], oauth[a] })
				}
				if len(others) > 1 {
					mathrand.Shuffle(len(others), func(a, b int) { others[a], others[b] = others[b], others[a] })
				}
				copy(accounts[i:], oauth)
				copy(accounts[i+len(oauth):], others)
			} else {
				mathrand.Shuffle(j-i, func(a, b int) {
					accounts[i+a], accounts[i+b] = accounts[i+b], accounts[i+a]
				})
			}
		}
		i = j
	}
}

// sameAccountGroup 判断两个 Account 是否属于同一排序组（有效 Priority + LastUsedAt）
func sameAccountGroup(a, b *Account) bool {
	return sameAccountGroupForModel(a, b, "")
}

func sameAccountGroupForModel(a, b *Account, requestedModel string) bool {
	if a.GetEffectivePriorityForModel(requestedModel) != b.GetEffectivePriorityForModel(requestedModel) {
		return false
	}
	return sameLastUsedAt(a.LastUsedAt, b.LastUsedAt)
}

// sameLastUsedAt 判断两个 LastUsedAt 是否相同（精度到秒）
func sameLastUsedAt(a, b *time.Time) bool {
	switch {
	case a == nil && b == nil:
		return true
	case a == nil || b == nil:
		return false
	default:
		return a.Unix() == b.Unix()
	}
}

// sortCandidatesForFallback 根据配置选择排序策略
// mode: "last_used"(按最后使用时间) 或 "random"(随机)
func (s *GatewayService) sortCandidatesForFallback(accounts []*Account, preferOAuth bool, mode string, requestedModel string) {
	if mode == "random" {
		// 先按模型有效优先级排序，然后在同有效优先级内随机打乱（保留 preferOAuth 分段）
		sortAccountsByPriorityOnly(accounts, preferOAuth, requestedModel)
		shuffleWithinPriority(accounts, preferOAuth, requestedModel)
	} else {
		// 默认按有效优先级与最后使用时间排序
		sortAccountsByPriorityAndLastUsedForModel(accounts, preferOAuth, requestedModel)
	}
}

// sortAccountsByPriorityOnly 仅按模型有效优先级排序
func sortAccountsByPriorityOnly(accounts []*Account, preferOAuth bool, requestedModel string) {
	sort.SliceStable(accounts, func(i, j int) bool {
		a, b := accounts[i], accounts[j]
		pa, pb := a.GetEffectivePriorityForModel(requestedModel), b.GetEffectivePriorityForModel(requestedModel)
		if pa != pb {
			return pa < pb
		}
		if preferOAuth && a.Type != b.Type {
			return a.Type == AccountTypeOAuth
		}
		return false
	})
}

// shuffleWithinPriority 在同有效优先级内随机打乱顺序（preferOAuth 时保持 OAuth 段在前）
func shuffleWithinPriority(accounts []*Account, preferOAuth bool, requestedModel string) {
	if len(accounts) <= 1 {
		return
	}
	start := 0
	for start < len(accounts) {
		priority := accounts[start].GetEffectivePriorityForModel(requestedModel)
		end := start + 1
		for end < len(accounts) && accounts[end].GetEffectivePriorityForModel(requestedModel) == priority {
			end++
		}
		// 对 [start, end) 范围内的账户随机打乱
		if end-start > 1 {
			if preferOAuth {
				oauth := make([]*Account, 0, end-start)
				others := make([]*Account, 0, end-start)
				for _, acc := range accounts[start:end] {
					if acc.Type == AccountTypeOAuth {
						oauth = append(oauth, acc)
					} else {
						others = append(others, acc)
					}
				}
				if len(oauth) > 1 {
					mathrand.Shuffle(len(oauth), func(i, j int) { oauth[i], oauth[j] = oauth[j], oauth[i] })
				}
				if len(others) > 1 {
					mathrand.Shuffle(len(others), func(i, j int) { others[i], others[j] = others[j], others[i] })
				}
				copy(accounts[start:], oauth)
				copy(accounts[start+len(oauth):], others)
			} else {
				mathrand.Shuffle(end-start, func(i, j int) {
					accounts[start+i], accounts[start+j] = accounts[start+j], accounts[start+i]
				})
			}
		}
		start = end
	}
}

type selectionFailureStats struct {
	Total              int
	Eligible           int
	Excluded           int
	Unschedulable      int
	PlatformFiltered   int
	ModelUnsupported   int
	ModelRateLimited   int
	ProfitThreshold    int
	ProfitInvalidRate  int
	SamplePlatformIDs  []int64
	SampleMappingIDs   []int64
	SampleRateLimitIDs []string
}

type selectionFailureDiagnosis struct {
	Category string
	Detail   string
}

func (s *GatewayService) logDetailedSelectionFailure(
	ctx context.Context,
	groupID *int64,
	sessionHash string,
	requestedModel string,
	platform string,
	accounts []Account,
	excludedIDs map[int64]struct{},
	allowMixedScheduling bool,
) selectionFailureStats {
	stats := s.collectSelectionFailureStats(ctx, accounts, requestedModel, platform, excludedIDs, allowMixedScheduling)
	logger.LegacyPrintf(
		"service.gateway",
		"[SelectAccountDetailed] group_id=%v model=%s platform=%s session=%s total=%d eligible=%d excluded=%d unschedulable=%d platform_filtered=%d model_unsupported=%d model_rate_limited=%d profit_threshold=%d profit_invalid_account_rate=%d sample_platform_filtered=%v sample_model_unsupported=%v sample_model_rate_limited=%v",
		derefGroupID(groupID),
		requestedModel,
		platform,
		shortSessionHash(sessionHash),
		stats.Total,
		stats.Eligible,
		stats.Excluded,
		stats.Unschedulable,
		stats.PlatformFiltered,
		stats.ModelUnsupported,
		stats.ModelRateLimited,
		stats.ProfitThreshold,
		stats.ProfitInvalidRate,
		stats.SamplePlatformIDs,
		stats.SampleMappingIDs,
		stats.SampleRateLimitIDs,
	)
	return stats
}

func (s *GatewayService) collectSelectionFailureStats(
	ctx context.Context,
	accounts []Account,
	requestedModel string,
	platform string,
	excludedIDs map[int64]struct{},
	allowMixedScheduling bool,
) selectionFailureStats {
	stats := selectionFailureStats{
		Total: len(accounts),
	}

	for i := range accounts {
		acc := &accounts[i]
		diagnosis := s.diagnoseSelectionFailure(ctx, acc, requestedModel, platform, excludedIDs, allowMixedScheduling)
		switch diagnosis.Category {
		case "excluded":
			stats.Excluded++
		case "unschedulable":
			stats.Unschedulable++
		case "platform_filtered":
			stats.PlatformFiltered++
			stats.SamplePlatformIDs = appendSelectionFailureSampleID(stats.SamplePlatformIDs, acc.ID)
		case "model_unsupported":
			stats.ModelUnsupported++
			stats.SampleMappingIDs = appendSelectionFailureSampleID(stats.SampleMappingIDs, acc.ID)
		case "model_rate_limited":
			stats.ModelRateLimited++
			remaining := acc.GetRateLimitRemainingTimeWithContext(ctx, requestedModel).Truncate(time.Second)
			stats.SampleRateLimitIDs = appendSelectionFailureRateSample(stats.SampleRateLimitIDs, acc.ID, remaining)
		case openAIProfitFilterReasonThreshold:
			stats.ProfitThreshold++
		case openAIProfitFilterReasonInvalidAccountRate:
			stats.ProfitInvalidRate++
		default:
			stats.Eligible++
		}
	}

	return stats
}

func (s *GatewayService) diagnoseSelectionFailure(
	ctx context.Context,
	acc *Account,
	requestedModel string,
	platform string,
	excludedIDs map[int64]struct{},
	allowMixedScheduling bool,
) selectionFailureDiagnosis {
	if acc == nil {
		return selectionFailureDiagnosis{Category: "unschedulable", Detail: "account_nil"}
	}
	if _, excluded := excludedIDs[acc.ID]; excluded {
		return selectionFailureDiagnosis{Category: "excluded"}
	}
	if !s.isAccountSchedulableForSelection(acc) {
		return selectionFailureDiagnosis{Category: "unschedulable", Detail: "generic_unschedulable"}
	}
	if isPlatformFilteredForSelection(acc, platform, allowMixedScheduling) {
		return selectionFailureDiagnosis{
			Category: "platform_filtered",
			Detail:   fmt.Sprintf("account_platform=%s requested_platform=%s", acc.Platform, strings.TrimSpace(platform)),
		}
	}
	if requestedModel != "" && !s.isModelSupportedByAccountWithContext(ctx, acc, requestedModel) {
		return selectionFailureDiagnosis{
			Category: "model_unsupported",
			Detail:   fmt.Sprintf("model=%s", requestedModel),
		}
	}
	if !s.isAccountSchedulableForModelSelection(ctx, acc, requestedModel) {
		remaining := acc.GetRateLimitRemainingTimeWithContext(ctx, requestedModel).Truncate(time.Second)
		return selectionFailureDiagnosis{
			Category: "model_rate_limited",
			Detail:   fmt.Sprintf("remaining=%s", remaining),
		}
	}
	if vetoed, reason := openAIProfitControlVetoReason(ctx, acc); vetoed {
		return selectionFailureDiagnosis{Category: reason}
	}
	return selectionFailureDiagnosis{Category: "eligible"}
}

func isPlatformFilteredForSelection(acc *Account, platform string, allowMixedScheduling bool) bool {
	if acc == nil {
		return true
	}
	if allowMixedScheduling {
		if acc.Platform == PlatformAntigravity {
			return !acc.IsMixedSchedulingEnabled()
		}
		return acc.Platform != platform
	}
	if strings.TrimSpace(platform) == "" {
		return false
	}
	return acc.Platform != platform
}

func appendSelectionFailureSampleID(samples []int64, id int64) []int64 {
	const limit = 5
	if len(samples) >= limit {
		return samples
	}
	return append(samples, id)
}

func appendSelectionFailureRateSample(samples []string, accountID int64, remaining time.Duration) []string {
	const limit = 5
	if len(samples) >= limit {
		return samples
	}
	return append(samples, fmt.Sprintf("%d(%s)", accountID, remaining))
}

func summarizeSelectionFailureStats(stats selectionFailureStats) string {
	return fmt.Sprintf(
		"total=%d eligible=%d excluded=%d unschedulable=%d platform_filtered=%d model_unsupported=%d model_rate_limited=%d profit_threshold=%d profit_invalid_account_rate=%d",
		stats.Total,
		stats.Eligible,
		stats.Excluded,
		stats.Unschedulable,
		stats.PlatformFiltered,
		stats.ModelUnsupported,
		stats.ModelRateLimited,
		stats.ProfitThreshold,
		stats.ProfitInvalidRate,
	)
}

// isModelSupportedByAccountWithContext 根据账户平台检查模型支持（带 context）
// 对于 Antigravity 平台，会先获取映射后的最终模型名（包括 thinking 后缀）再检查支持
func (s *GatewayService) isModelSupportedByAccountWithContext(ctx context.Context, account *Account, requestedModel string) bool {
	if source, ok := CompositeRouteSourceFromContext(ctx); ok && source == CompositeRouteSourceAccount {
		if publicModel, modelOK := RequestedPublicModelFromContext(ctx); modelOK && !explicitModelMappingClaims(*account, publicModel) {
			return false
		}
	}
	if account.Platform == PlatformAntigravity {
		if strings.TrimSpace(requestedModel) == "" {
			return true
		}
		// 使用与转发阶段一致的映射逻辑：自定义映射优先 → 默认映射兜底
		mapped := mapAntigravityModel(account, requestedModel)
		if mapped == "" {
			return false
		}
		// 应用 thinking 后缀后检查最终模型是否在账号映射中
		if enabled, ok := ThinkingEnabledFromContext(ctx); ok {
			finalModel := applyThinkingModelSuffix(mapped, enabled)
			if finalModel == mapped {
				return true // thinking 后缀未改变模型名，映射已通过
			}
			return account.IsModelSupported(finalModel)
		}
		return true
	}
	return s.isModelSupportedByAccount(account, requestedModel)
}

// isModelSupportedByAccount 根据账户平台检查模型支持（无 context，用于非 Antigravity 平台）
func (s *GatewayService) isModelSupportedByAccount(account *Account, requestedModel string) bool {
	if account.Platform == PlatformAntigravity {
		if strings.TrimSpace(requestedModel) == "" {
			return true
		}
		return mapAntigravityModel(account, requestedModel) != ""
	}
	if account.IsBedrock() {
		_, ok := ResolveBedrockModelID(account, requestedModel)
		return ok
	}
	// Passthrough ignores leftover mappings unless model filtering is enabled.
	if account.IsOpenAIPassthroughEnabled() && !account.IsOpenAIPassthroughModelFilterEnabled() {
		return true
	}
	// OAuth/SetupToken 账号使用 Anthropic 标准映射（短ID → 长ID）
	if account.Platform == PlatformAnthropic && account.Type != AccountTypeAPIKey {
		if account.Type == AccountTypeServiceAccount {
			requestedModel = normalizeVertexAnthropicModelID(claude.NormalizeModelID(requestedModel))
		} else {
			requestedModel = claude.NormalizeModelID(requestedModel)
		}
	}
	// 其他平台使用账户的模型支持检查
	return account.IsModelSupported(requestedModel)
}
