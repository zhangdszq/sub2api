package handler

import (
	"context"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/Wei-Shaw/sub2api/internal/pkg/logger"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"go.uber.org/zap"
)

// TempUnscheduler 用于 HandleFailoverError 中同账号重试耗尽后的临时封禁。
// GatewayService 隐式实现此接口。
type TempUnscheduler interface {
	TempUnscheduleRetryableError(ctx context.Context, accountID int64, failoverErr *service.UpstreamFailoverError)
}

// Poison403Recoverer 用于在检测到跨账号同签名 403 毒请求后，撤销此前被误杀的健康账号惩罚。
// GatewayService 隐式实现此接口。
type Poison403Recoverer interface {
	RecoverPoison403Accounts(ctx context.Context, accountIDs ...int64)
}

// FailoverAction 表示 failover 错误处理后的下一步动作
type FailoverAction int

const (
	// FailoverContinue 继续循环（同账号重试或切换账号，调用方统一 continue）
	FailoverContinue FailoverAction = iota
	// FailoverExhausted 切换次数耗尽（调用方应返回错误响应）
	FailoverExhausted
	// FailoverCanceled context 已取消（调用方应直接 return）
	FailoverCanceled
)

const (
	// maxSameAccountRetries 同账号重试次数默认上限（针对 RetryableOnSameAccount 错误）。
	// 生产调用方通常传入账号级配置 account.GetPoolModeRetryCount()，该常量仅作兜底/测试默认值。
	maxSameAccountRetries = 3
	// sameAccountRetryDelay 同账号重试间隔
	sameAccountRetryDelay = 500 * time.Millisecond
	// maxRequestScopedRetryDelay 限制请求级瞬时错误的指数退避上限，避免高重试配置
	// 将单次请求拖入分钟级等待。
	maxRequestScopedRetryDelay = 8 * time.Second
	// singleAccountBackoffDelay 单账号分组 503 退避重试固定延时。
	// Service 层在 SingleAccountRetry 模式下已做充分原地重试（最多 3 次、总等待 30s），
	// Handler 层只需短暂间隔后重新进入 Service 层即可。
	singleAccountBackoffDelay = 2 * time.Second
	// maxProfitVetoAttempts 单次请求内允许的分组利润门终检否决次数上限。
	// 利润否决不产生上游请求，因此不会推进 SwitchCount；没有独立上限的话，
	// 「选号 → 终检否决 → 重选」在候选池与账号快照短暂不一致时可以空转很久。
	// 取值与 maxAccountSwitches 默认值一致：混合定价的大分组仍有充分重选机会，
	// 同时把整池越线时的无谓选号开销限制在常数级。
	maxProfitVetoAttempts = 10
	// maxGenericForbiddenAccountAttempts 单次请求内允许跨账号试探非账号封禁类 403 的上限。
	// 最多试探 2 个不同账号：若两个账号报出同一 403 指纹则立即判为毒请求并 unforbid 恢复两号；
	// 即使签名略有差异也在第 2 个账号处熔断，彻底杜绝单条毒请求在 Pro 池连杀多号。
	maxGenericForbiddenAccountAttempts = 2
)

// profitVetoExhaustedMessage 是利润否决次数耗尽时返回给客户端的文案。
// 语义上等同于「无可用账号」：候选账号都不满足分组的利润约束。
const profitVetoExhaustedMessage = "No available accounts: all candidates rejected by group profit control"

func sameAccountRetryDelayFor(failoverErr *service.UpstreamFailoverError, retryCount int) time.Duration {
	if failoverErr == nil {
		return sameAccountRetryDelay
	}
	if failoverErr.SameAccountRetryDelay > 0 {
		return failoverErr.SameAccountRetryDelay
	}
	if !failoverErr.RequestScopedTransient || retryCount <= 1 {
		return sameAccountRetryDelay
	}

	delay := sameAccountRetryDelay
	for i := 1; i < retryCount; i++ {
		if delay >= maxRequestScopedRetryDelay/2 {
			return maxRequestScopedRetryDelay
		}
		delay *= 2
	}
	return delay
}

func sameAccountRetryAllowed(failoverErr *service.UpstreamFailoverError, retryCount, retryLimit int) bool {
	if failoverErr == nil || !failoverErr.RetryableOnSameAccount {
		return false
	}
	if !sameAccountRetryDeadlineAllows(failoverErr) {
		return false
	}
	// Error-specific caps (Grok capacity/stream-idle) remain hard limits even
	// when the error also carries a freshly reconstructed deadline.
	if failoverErr.SameAccountRetryMax > 0 {
		if retryLimit <= 0 {
			return false
		}
		if failoverErr.SameAccountRetryMax < retryLimit {
			retryLimit = failoverErr.SameAccountRetryMax
		}
		return retryCount < retryLimit
	}
	// OAuth 429 explicitly opts into a deadline window. It is intentionally not
	// bounded by the ordinary/default pool retry count.
	if !failoverErr.SameAccountRetryDeadline.IsZero() {
		return true
	}
	return retryLimit > 0 && retryCount < retryLimit
}

// sameAccountRetryDeadlineAllows prevents a retry from starting after the
// service-provided same-account retry window has elapsed.
func sameAccountRetryDeadlineAllows(failoverErr *service.UpstreamFailoverError) bool {
	return failoverErr == nil || failoverErr.SameAccountRetryDeadline.IsZero() || time.Now().Before(failoverErr.SameAccountRetryDeadline)
}

// effectiveSameAccountRetryLimit applies an error-specific cap without
// overriding an explicit account setting of zero (which disables retries).
func effectiveSameAccountRetryLimit(failoverErr *service.UpstreamFailoverError, account *service.Account) int {
	if account == nil {
		return 0
	}
	limit := account.GetPoolModeRetryCount()
	if limit > 0 && failoverErr != nil && failoverErr.SameAccountRetryMax > 0 && failoverErr.SameAccountRetryMax < limit {
		return failoverErr.SameAccountRetryMax
	}
	return limit
}

// FailoverState 跨循环迭代共享的 failover 状态
type FailoverState struct {
	SwitchCount           int
	MaxSwitches           int
	FailedAccountIDs      map[int64]struct{}
	SameAccountRetryCount map[int64]int
	LastFailoverErr       *service.UpstreamFailoverError
	ForceCacheBilling     bool
	hasBoundSession       bool

	// profitVetoedAccountIDs 记录被分组利润门终检否决的账号，是 FailedAccountIDs
	// 的子集。之所以单独维护：HandleSelectionExhausted 的 503 退避分支会清空
	// FailedAccountIDs，而利润否决在同一请求内的判定不会改变（下游倍率 D 已在
	// 请求开始冻结），被清空的账号会被立即重选并再次否决，形成没有任何上游请求、
	// SwitchCount 也不前进的活锁。清空后必须把它们放回排除集。
	profitVetoedAccountIDs map[int64]struct{}
	// profitVetoCount 本次请求累计的利润否决次数，用于 maxProfitVetoAttempts 上限。
	profitVetoCount int

	// 双层号池抗封溢流闸门：将账号层级访问约束与模型优先级排序解耦。
	// RiskGateTriggered 仅表示中途触发过风控约束；只有请求最终被拦截终止时才记为 risk_gate_blocked。
	RiskGateConstraint   *service.DualPoolRiskGateConstraint
	RiskGateTriggered    bool
	failedPrimaryAttempt bool
	BlockReason          string

	// 毒请求 403 跨账号同签名检测（forbiddenAlike / unforbid）：
	// 跟踪本次请求在哪些不同账号上触发了非封禁类 403 及其归一化错误签名。
	forbiddenAccountIDs []int64
	firstForbiddenSig   string
	Poison403Detected   bool

	// 请求入口观测到的粘性绑定快照（仅首次记录生效，跨 failover 重试保持不变，
	// 避免首轮冷启动在第 1 次尝试写绑定后第 2 次 failover 被误判为粘性未命中）。
	stickyBoundObserved  bool
	stickyBoundAccountID int64
}

// NewFailoverState 创建 failover 状态
func NewFailoverState(maxSwitches int, hasBoundSession bool) *FailoverState {
	return &FailoverState{
		MaxSwitches:            maxSwitches,
		FailedAccountIDs:       make(map[int64]struct{}),
		SameAccountRetryCount:  make(map[int64]int),
		hasBoundSession:        hasBoundSession,
		profitVetoedAccountIDs: make(map[int64]struct{}),
	}
}

// RecordProfitVeto 记录一次分组利润门终检否决：把账号加入排除列表（同时登记到
// 利润否决集，使其不被 503 退避分支清掉）并递增否决计数。
//
// 返回 FailoverContinue 表示调用方可以继续重选下一个账号；返回 FailoverExhausted
// 表示本次请求的利润否决次数已达上限，调用方应按「无可用账号」终止，
// 不得继续 continue。
func (s *FailoverState) RecordProfitVeto(accountID int64) FailoverAction {
	s.FailedAccountIDs[accountID] = struct{}{}
	if s.profitVetoedAccountIDs == nil {
		s.profitVetoedAccountIDs = make(map[int64]struct{})
	}
	s.profitVetoedAccountIDs[accountID] = struct{}{}
	s.profitVetoCount++
	if s.profitVetoCount >= maxProfitVetoAttempts {
		return FailoverExhausted
	}
	return FailoverContinue
}

// ProfitVetoCount 返回本次请求累计的利润否决次数（供日志使用）。
func (s *FailoverState) ProfitVetoCount() int { return s.profitVetoCount }

// allExclusionsAreProfitVetoed 判断排除列表是否已全部由利润门否决贡献。
// 此时清空 FailedAccountIDs 会被原样恢复，退避重试不会带来任何新候选。
func (s *FailoverState) allExclusionsAreProfitVetoed() bool {
	if len(s.profitVetoedAccountIDs) == 0 || len(s.FailedAccountIDs) == 0 {
		return false
	}
	for id := range s.FailedAccountIDs {
		if _, ok := s.profitVetoedAccountIDs[id]; !ok {
			return false
		}
	}
	return true
}

// SelectionContext applies the active dual-pool risk-gate access constraint
// (if any) to the selection context.
func (s *FailoverState) SelectionContext(ctx context.Context) context.Context {
	if s == nil || s.RiskGateConstraint == nil {
		return ctx
	}
	return service.WithDualPoolRiskGateConstraint(ctx, *s.RiskGateConstraint)
}

// RecordInitialStickyBoundAccountID records the sticky-session bound account ID
// observed at request ingress (0 means cold start / no prior binding). Only the
// first call takes effect so failover retries cannot distort initial sticky state.
func (s *FailoverState) RecordInitialStickyBoundAccountID(boundAccountID int64) {
	if s == nil || s.stickyBoundObserved {
		return
	}
	s.stickyBoundObserved = true
	if boundAccountID > 0 {
		s.stickyBoundAccountID = boundAccountID
	}
}

// StickyTraceSnapshot returns the initial sticky bound account ID and whether
// finalAccount honored that binding (nil when no prior sticky binding existed or
// when no serving account was selected).
func (s *FailoverState) StickyTraceSnapshot(finalAccount *service.Account) (int64, *bool) {
	if s == nil || s.stickyBoundAccountID <= 0 {
		return 0, nil
	}
	boundID := s.stickyBoundAccountID
	if finalAccount == nil {
		return boundID, nil
	}
	honored := finalAccount.ID == boundID
	return boundID, &honored
}

// BuildDualPoolTraceMeta produces accurate trace telemetry for a completed
// (HTTP 200) forward. Mid-request risk-gate triggers that later succeeded on
// another same-tier account are NEVER reported as risk_gate_blocked.
func (s *FailoverState) BuildDualPoolTraceMeta(account *service.Account, reqModel string) service.DualPoolTraceMeta {
	return s.BuildSelectionTraceMeta(&service.AccountSelectionResult{Account: account}, reqModel)
}

// BuildSelectionTraceMeta includes fallback observed before any upstream attempt.
func (s *FailoverState) BuildSelectionTraceMeta(selection *service.AccountSelectionResult, reqModel string) service.DualPoolTraceMeta {
	var account *service.Account
	usedBackup := false
	if selection != nil {
		account = selection.Account
		usedBackup = selection.ProCapacityFallback
	}
	dualEnabled := account.IsDualPoolEnabled()
	isMax := account != nil && account.GetPoolTier() == "MAX"
	isDedicated := dualEnabled && isMax && account.IsModelDedicatedLane(reqModel)
	restricted := false
	switches := 0
	triggered := false
	var stickyBoundID int64
	var stickyHonored *bool
	if s != nil {
		switches = s.SwitchCount
		triggered = s.RiskGateTriggered
		usedBackup = usedBackup || s.failedPrimaryAttempt
		restricted = s.RiskGateConstraint != nil && s.RiskGateConstraint.BlockBackupTier
		if s.stickyBoundObserved {
			stickyBoundID, stickyHonored = s.StickyTraceSnapshot(account)
		}
	}
	if (s == nil || !s.stickyBoundObserved) && selection != nil && selection.StickyBoundAccountID > 0 {
		stickyBoundID = selection.StickyBoundAccountID
		if account != nil {
			honored := account.ID == stickyBoundID
			stickyHonored = &honored
		}
	}
	return service.DualPoolTraceMeta{
		FailoverCount:        switches,
		IsOverflow:           dualEnabled && isMax && !isDedicated && usedBackup,
		BackupTierRestricted: restricted,
		IsOpusDedicated:      isDedicated,
		RiskGateTriggered:    triggered,
		RiskGateBlocked:      false,
		StickyBoundAccountID: stickyBoundID,
		StickyHonored:        stickyHonored,
	}
}

// ApplyDualPoolRiskGate evaluates whether an upstream failover error must
// immediately terminate retries (deterministic content/usage policy refusal)
// or tighten the tier access constraint so front-line Pro risk/auth errors
// cannot escalate into the protected Max backup pool.
func (s *FailoverState) ApplyDualPoolRiskGate(account *service.Account, failoverErr *service.UpstreamFailoverError) (stopImmediately bool) {
	if s == nil || failoverErr == nil {
		return false
	}
	if account.IsDualPoolEnabled() && account.GetPoolTier() == "PRO" && !failoverErr.IsCredentialFailure() {
		s.failedPrimaryAttempt = true
	}
	isRiskOrAuth, isDeterministic, reason := service.ClassifyFailoverRiskGate(failoverErr.StatusCode, failoverErr.ResponseBody)
	if !isRiskOrAuth {
		return false
	}
	// 确定性的内容安全/合规拒答：无论是否配置了双层号池或优先级上限，均立即终止重试。
	if isDeterministic {
		s.RiskGateTriggered = true
		if reason != "" {
			s.BlockReason = reason
		}
		return true
	}
	if account == nil {
		return false
	}
	maxP := account.GetRiskGateMaxPriority()
	isProShield := account.GetPoolTier() == "PRO" && account.IsDualPoolEnabled()
	if maxP <= 0 && !isProShield {
		return false
	}
	s.RiskGateTriggered = true
	if reason != "" {
		s.BlockReason = reason
	}
	next := service.DualPoolRiskGateConstraint{
		MaxBasePriority: maxP,
		BlockBackupTier: true,
	}
	if s.RiskGateConstraint != nil {
		merged := *s.RiskGateConstraint
		merged.BlockBackupTier = true
		if next.MaxBasePriority > 0 && (merged.MaxBasePriority == 0 || next.MaxBasePriority < merged.MaxBasePriority) {
			merged.MaxBasePriority = next.MaxBasePriority
		}
		s.RiskGateConstraint = &merged
	} else {
		s.RiskGateConstraint = &next
	}
	return false
}

// RecordForbiddenAttempt 检测跨账号同签名 403 毒请求并在确认时终止 failover + 恢复无辜账号：
//   - 明确属于“账号自身封禁/停用”的 403（NormalizeForbiddenSignature 返回 ""）不纳入毒请求恢复，
//     允许继续换号寻找到健康账号；
//   - 第 1 个账号报普通 403：记录账号 ID 与归一化签名，允许试探第 2 个健康账号；
//   - 第 2 个不同账号报出完全一致的 403 签名：立即判为毒请求（poison_request_403），
//     终止 failover 并回调 recoverer 恢复两个无辜账号；
//   - 若第 2 个不同账号也报普通 403（即使签名略有差异）：同样在第 2 个账号处熔断停止，
//     杜绝单条请求在 Pro 池连杀 3..11 个健康账号。
func (s *FailoverState) RecordForbiddenAttempt(
	ctx context.Context,
	recoverer Poison403Recoverer,
	account *service.Account,
	failoverErr *service.UpstreamFailoverError,
) (stopImmediately bool) {
	if s == nil || account == nil || failoverErr == nil || failoverErr.StatusCode != http.StatusForbidden {
		return false
	}
	sig := service.NormalizeForbiddenSignature(failoverErr.StatusCode, failoverErr.ResponseBody)
	if sig == "" {
		return false
	}
	for _, seenID := range s.forbiddenAccountIDs {
		if seenID == account.ID {
			return false
		}
	}
	s.forbiddenAccountIDs = append(s.forbiddenAccountIDs, account.ID)
	if len(s.forbiddenAccountIDs) == 1 {
		s.firstForbiddenSig = sig
		return false
	}
	if sig == s.firstForbiddenSig {
		s.Poison403Detected = true
		s.RiskGateTriggered = true
		s.BlockReason = "poison_request_403"
		if recoverer != nil {
			recoverer.RecoverPoison403Accounts(ctx, s.forbiddenAccountIDs...)
		}
		logger.FromContext(ctx).Warn("gateway.poison_403_detected",
			zap.Int64s("affected_account_ids", s.forbiddenAccountIDs),
			zap.String("forbidden_signature", sig),
		)
		return true
	}
	if len(s.forbiddenAccountIDs) >= maxGenericForbiddenAccountAttempts {
		s.RiskGateTriggered = true
		if s.BlockReason == "" {
			s.BlockReason = "upstream_403_risk"
		}
		logger.FromContext(ctx).Warn("gateway.generic_403_failover_capped",
			zap.Int64s("account_ids", s.forbiddenAccountIDs),
			zap.String("first_signature", s.firstForbiddenSig),
			zap.String("current_signature", sig),
		)
		return true
	}
	return false
}

// HandleFailoverError 处理 UpstreamFailoverError，返回下一步动作。
// 包含：缓存计费判断、同账号重试、临时封禁、切换计数、Antigravity 延时。
func (s *FailoverState) HandleFailoverError(
	ctx context.Context,
	gatewayService TempUnscheduler,
	accountID int64,
	platform string,
	retryLimit int,
	failoverErr *service.UpstreamFailoverError,
) FailoverAction {
	// 客户端已断开：failover 只会用已取消的 context 重新选号并必然失败，
	// 不应再被当成账号耗尽处理（误报 502）。
	if ctx != nil && ctx.Err() != nil {
		return FailoverCanceled
	}
	s.LastFailoverErr = failoverErr
	if failoverErr == nil || !failoverErr.ShouldRetryNextAccount() {
		return FailoverExhausted
	}

	// 同账号重试不算切换账号，粘性会话仅在实际切换时强制缓存计费。
	retryCount := s.SameAccountRetryCount[accountID]
	sameAccountRetry := sameAccountRetryAllowed(failoverErr, retryCount, retryLimit)
	if needForceCacheBilling(s.hasBoundSession, failoverErr, sameAccountRetry) {
		s.ForceCacheBilling = true
	}

	// 同账号重试：对 RetryableOnSameAccount 的临时性错误，先在同一账号上重试。
	// 重试次数上限 retryLimit 由调用方传入（账号级 pool_mode_retry_count 配置）。
	if sameAccountRetry {
		s.SameAccountRetryCount[accountID]++
		retryDelay := sameAccountRetryDelayFor(failoverErr, s.SameAccountRetryCount[accountID])
		logger.FromContext(ctx).Warn("gateway.failover_same_account_retry",
			zap.Int64("account_id", accountID),
			zap.Int("upstream_status", failoverErr.StatusCode),
			zap.Int("same_account_retry_count", s.SameAccountRetryCount[accountID]),
			zap.Int("same_account_retry_max", retryLimit),
			zap.Duration("retry_delay", retryDelay),
		)
		if !sleepWithContext(ctx, retryDelay) {
			return FailoverCanceled
		}
		return FailoverContinue
	}

	// 同账号重试用尽，执行临时封禁
	if failoverErr.RetryableOnSameAccount {
		gatewayService.TempUnscheduleRetryableError(ctx, accountID, failoverErr)
	}

	// 加入失败列表
	s.FailedAccountIDs[accountID] = struct{}{}

	// 检查是否耗尽
	if s.SwitchCount >= s.MaxSwitches {
		return FailoverExhausted
	}

	// 递增切换计数
	s.SwitchCount++
	logger.FromContext(ctx).Warn("gateway.failover_switch_account",
		zap.Int64("account_id", accountID),
		zap.Int("upstream_status", failoverErr.StatusCode),
		zap.Int("switch_count", s.SwitchCount),
		zap.Int("max_switches", s.MaxSwitches),
	)

	// Antigravity 平台换号线性递增延时
	if platform == service.PlatformAntigravity {
		delay := time.Duration(s.SwitchCount-1) * time.Second
		if !sleepWithContext(ctx, delay) {
			return FailoverCanceled
		}
	}

	return FailoverContinue
}

// HandleSelectionExhausted 处理选号失败（所有候选账号都在排除列表中）时的退避重试决策。
// 针对 Antigravity 单账号分组的 503 (MODEL_CAPACITY_EXHAUSTED) 场景：
// 清除排除列表、等待退避后重新选号。
//
// 返回 FailoverContinue 时，调用方应设置 SingleAccountRetry context 并 continue。
// 返回 FailoverExhausted 时，调用方应返回错误响应。
// 返回 FailoverCanceled 时，调用方应直接 return。
func (s *FailoverState) HandleSelectionExhausted(ctx context.Context) FailoverAction {
	// 客户端已断开时选号失败是 context canceled 的必然结果，
	// 不代表账号耗尽，直接按取消终止。
	if ctx.Err() != nil {
		return FailoverCanceled
	}

	if s.LastFailoverErr != nil &&
		s.LastFailoverErr.StatusCode == http.StatusServiceUnavailable &&
		!s.LastFailoverErr.IsCredentialFailure() &&
		!s.RiskGateTriggered &&
		s.SwitchCount <= s.MaxSwitches {

		// 排除列表全由利润门否决贡献时，清空后会被原样恢复：退避重试拿不到
		// 任何新候选，而利润否决不推进 SwitchCount，退避条件将永远成立。
		// 这里直接判定耗尽，避免每 2s 空转一轮的活锁。
		if s.allExclusionsAreProfitVetoed() {
			logger.FromContext(ctx).Warn("gateway.failover_selection_exhausted_by_profit_veto",
				zap.Int("profit_veto_count", s.profitVetoCount),
				zap.Int("excluded_accounts", len(s.FailedAccountIDs)),
			)
			return FailoverExhausted
		}

		logger.FromContext(ctx).Warn("gateway.failover_single_account_backoff",
			zap.Duration("backoff_delay", singleAccountBackoffDelay),
			zap.Int("switch_count", s.SwitchCount),
			zap.Int("max_switches", s.MaxSwitches),
		)
		if !sleepWithContext(ctx, singleAccountBackoffDelay) {
			return FailoverCanceled
		}
		logger.FromContext(ctx).Warn("gateway.failover_single_account_retry",
			zap.Int("switch_count", s.SwitchCount),
			zap.Int("max_switches", s.MaxSwitches),
		)
		s.FailedAccountIDs = make(map[int64]struct{})
		// 利润门否决的账号不参与退避重试的解除：判定依据（冻结的下游倍率）在
		// 同一请求内不变，放它们回池只会被再次否决。
		for id := range s.profitVetoedAccountIDs {
			s.FailedAccountIDs[id] = struct{}{}
		}
		return FailoverContinue
	}
	return FailoverExhausted
}

// needForceCacheBilling 判断 failover 时是否需要强制缓存计费。
// 粘性会话实际切换账号、或上游明确标记时，将 input_tokens 转为 cache_read 计费。
func needForceCacheBilling(hasBoundSession bool, failoverErr *service.UpstreamFailoverError, sameAccountRetry bool) bool {
	return (hasBoundSession && !sameAccountRetry) || (failoverErr != nil && failoverErr.ForceCacheBilling)
}

// failoverClientGone 判断下游客户端是否已断开（请求 context 已取消）。
// 客户端断开后 failover 必须静默终止：用已取消的 context 重新选号只会得到
// context.Canceled，并被误报成账号耗尽（通用 502）；上游 detach 的在途请求
// 照常完成计费，但不再为无人接收的响应启动新的上游尝试。
// 响应尚未提交时把状态码标记为 499（client closed request），供访问日志归类。
func failoverClientGone(c *gin.Context) bool {
	if c == nil || c.Request == nil || c.Request.Context().Err() == nil {
		return false
	}
	// 先停 compact 心跳（接管 ResponseWriter，建立 happens-before），与
	// handleStreamingAwareError/errorResponse 等终结路径对齐，避免心跳
	// goroutine 与下面的状态标记并发触碰同一 writer。心跳已提交 200 时
	// 状态码已固化，不再标 499。
	if service.StopOpenAICompactSSEKeepaliveCommitted(c) {
		return true
	}
	if !c.Writer.Written() {
		c.Status(statusClientClosedRequest)
	}
	return true
}

// sleepWithContext 等待指定时长，返回 false 表示 context 已取消。
func sleepWithContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return true
	}
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

// setNoRetryHeaderIfApplicable 在整池耗尽 / 529 过载耗尽 / 毒请求 403 终止等场景下
// 写入 X-Should-Retry: false，指示 Anthropic 官方 SDK / Claude Code 停止自动重试，
// 防止下游自动重试放大过载惊群冲击波。
func setNoRetryHeaderIfApplicable(c *gin.Context, statusCode int, streamStarted bool, force bool) {
	if streamStarted || c == nil || c.Writer == nil || c.Writer.Written() {
		return
	}
	if force || statusCode == 529 || statusCode == http.StatusServiceUnavailable || statusCode == http.StatusTooManyRequests {
		c.Header("X-Should-Retry", "false")
	}
}
