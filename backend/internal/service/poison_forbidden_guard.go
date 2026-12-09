package service

import (
	"context"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/tidwall/gjson"
)

var (
	forbiddenDynamicIDPattern = regexp.MustCompile(`\b(?:req|msg|trace|cf_ray)_[A-Za-z0-9_-]+\b`)
	forbiddenUUIDPattern      = regexp.MustCompile(`\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b`)
	forbiddenWhitespaceRe     = regexp.MustCompile(`\s+`)
)

// isAccountSpecificForbiddenBody 识别明确属于“该账号自身被封/停用/凭据撤销”的 403 文案。
// 这类错误哪怕连续两个账号都报出相同文案，也属于账号自身失效而非“毒请求”，
// 严禁触发 unforbid 恢复，避免把真实被封账号误救回池。
func isAccountSpecificForbiddenBody(body []byte) bool {
	if len(body) == 0 {
		return false
	}
	lower := strings.ToLower(strings.TrimSpace(extractUpstreamErrorMessage(body)))
	if lower == "" {
		lower = strings.ToLower(strings.TrimSpace(string(body)))
	}
	for _, marker := range []string{
		"organization has been disabled",
		"account has been disabled",
		"account is disabled",
		"account suspended",
		"has been suspended",
		"oauth token has been revoked",
		"token has been revoked",
		"account terminated",
		"account has been terminated",
		"account banned",
		"your account has been",
		"identity verification",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// NormalizeForbiddenSignature 把 403 上游响应体归一化为用于跨账号比对的错误指纹
// （对应 Magpie 的 forbiddenAlike）。
//
// 返回空串表示“不应参与毒请求判定/恢复”（非 403、明确账号封禁文案或 Cloudflare/HTML 边缘拦截）。
func NormalizeForbiddenSignature(statusCode int, body []byte) string {
	if statusCode != http.StatusForbidden {
		return ""
	}
	if isCloudflareBotBlockResponse(body) || isHTMLResponse(body) {
		return ""
	}
	if isAccountSpecificForbiddenBody(body) {
		return ""
	}

	raw := strings.TrimSpace(string(body))
	if raw == "" {
		return "403:empty"
	}

	var errType, errMsg string
	if gjson.ValidBytes(body) {
		errType = strings.TrimSpace(gjson.GetBytes(body, "error.type").String())
		if errType == "" {
			errType = strings.TrimSpace(gjson.GetBytes(body, "type").String())
		}
		errMsg = strings.TrimSpace(gjson.GetBytes(body, "error.message").String())
		if errMsg == "" {
			errMsg = strings.TrimSpace(gjson.GetBytes(body, "message").String())
		}
		if errMsg == "" {
			errMsg = strings.TrimSpace(gjson.GetBytes(body, "detail").String())
		}
	}
	if errMsg == "" {
		errMsg = raw
	}

	normalize := func(s string) string {
		s = strings.ToLower(strings.TrimSpace(s))
		s = forbiddenDynamicIDPattern.ReplaceAllString(s, "<id>")
		s = forbiddenUUIDPattern.ReplaceAllString(s, "<uuid>")
		s = forbiddenWhitespaceRe.ReplaceAllString(s, " ")
		if len(s) > 256 {
			s = s[:256]
		}
		return s
	}

	normType := normalize(errType)
	normMsg := normalize(errMsg)
	if normMsg == "" && normType == "" {
		return "403:empty"
	}
	return "403:" + normType + ":" + normMsg
}

func isDeterministicForbidden(status int, body []byte) bool {
	if status != http.StatusForbidden {
		return false
	}
	_, deterministic, _ := ClassifyFailoverRiskGate(status, body)
	return deterministic
}

// A receipt belongs to one upstream refusal in one client request. An ID or an
// error message alone cannot identify the state that this request changed.
type ForbiddenPenalty struct {
	AccountID      int64
	Reason         string
	Until          *time.Time
	Version        time.Time
	counterReceipt string
}

type forbiddenPenaltyStore interface {
	ApplyForbiddenPenalty(context.Context, ForbiddenPenalty) (time.Time, error)
	RevertForbiddenPenalty(context.Context, ForbiddenPenalty) (bool, error)
}

type forbiddenRequestKey struct{}
type forbiddenRequest struct {
	mu       sync.Mutex
	receipts map[int64]ForbiddenPenalty
}

func WithForbiddenPenaltyTracking(ctx context.Context) context.Context {
	return context.WithValue(ctx, forbiddenRequestKey{}, &forbiddenRequest{})
}

// Only generic 403 processing may create a reversible penalty.
type reversibleForbiddenKey struct{}

type forbiddenCounterReceiptKey struct{}
type trackedForbiddenCounter interface {
	IncrementTracked403(ctx context.Context, accountID int64, windowMinutes int, receipt string) (int64, error)
	UndoTracked403(ctx context.Context, accountID int64, receipt string) error
}

func (s *RateLimitService) incrementForbiddenCounter(ctx context.Context, accountID int64) (context.Context, int64, error) {
	eligible, _ := ctx.Value(reversibleForbiddenKey{}).(bool)
	if counter, ok := s.openAI403CounterCache.(trackedForbiddenCounter); eligible && ok {
		receipt := uuid.NewString()
		count, err := counter.IncrementTracked403(ctx, accountID, openAI403CounterWindowMinutes, receipt)
		return context.WithValue(ctx, forbiddenCounterReceiptKey{}, receipt), count, err
	}
	count, err := s.openAI403CounterCache.IncrementOpenAI403Count(ctx, accountID, openAI403CounterWindowMinutes)
	return ctx, count, err
}

func (s *RateLimitService) applyRequestForbiddenPenalty(ctx context.Context, account *Account, reason string, until *time.Time) bool {
	request, _ := ctx.Value(forbiddenRequestKey{}).(*forbiddenRequest)
	eligible, _ := ctx.Value(reversibleForbiddenKey{}).(bool)
	repo, ok := s.accountRepo.(forbiddenPenaltyStore)
	if request == nil || !eligible || !ok {
		return false
	}

	var normalizedUntil *time.Time
	var hold time.Time
	blockReason := "auth_error"
	if until != nil {
		u := until.UTC().Truncate(time.Microsecond)
		normalizedUntil = &u
		hold = u
		blockReason = "openai_403_temp"
	}

	penalty := ForbiddenPenalty{AccountID: account.ID, Reason: reason, Until: normalizedUntil}
	baseCtx := context.Background()
	if ctx != nil {
		baseCtx = context.WithoutCancel(ctx)
	}
	opCtx, cancel := context.WithTimeout(baseCtx, 5*time.Second)
	defer cancel()
	version, err := repo.ApplyForbiddenPenalty(opCtx, penalty)
	if err != nil {
		s.notifyAccountSchedulingBlocked(account, hold, "403_write_failed")
		slog.Error("request_403_penalty_write_failed", "account_id", account.ID, "error", err)
		return true
	}
	s.notifyAccountSchedulingBlocked(account, hold, blockReason)
	if normalizedUntil == nil {
		slog.Warn("account_disabled_auth_error", "account_id", account.ID, "error", reason)
	} else {
		slog.Warn("openai_403_temp_unschedulable", "account_id", account.ID, "until", hold, "reason", reason)
	}
	if !version.IsZero() {
		penalty.Version = version
		penalty.counterReceipt, _ = ctx.Value(forbiddenCounterReceiptKey{}).(string)
		request.mu.Lock()
		if request.receipts == nil {
			request.receipts = make(map[int64]ForbiddenPenalty)
		}
		request.receipts[account.ID] = penalty
		request.mu.Unlock()
	}
	return true
}

func (s *RateLimitService) RecoverPoison403Account(ctx context.Context, accountID int64) bool {
	if s == nil || ctx == nil {
		return false
	}
	request, _ := ctx.Value(forbiddenRequestKey{}).(*forbiddenRequest)
	if request == nil {
		return false
	}
	repo, ok := s.accountRepo.(forbiddenPenaltyStore)
	if !ok {
		return false
	}
	request.mu.Lock()
	penalty, found := request.receipts[accountID]
	delete(request.receipts, accountID)
	request.mu.Unlock()
	if !found {
		return false
	}
	opCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	recovered, err := repo.RevertForbiddenPenalty(opCtx, penalty)
	if err != nil {
		slog.Warn("request_403_recovery_failed", "account_id", accountID, "error", err)
	}
	if recovered {
		s.notifyAccountSchedulingBlockCleared(accountID)
		if penalty.Until != nil && s.tempUnschedCache != nil {
			_ = s.tempUnschedCache.DeleteTempUnsched(opCtx, accountID)
		}
		if penalty.counterReceipt != "" {
			if counter, ok := s.openAI403CounterCache.(trackedForbiddenCounter); ok {
				if err := counter.UndoTracked403(opCtx, accountID, penalty.counterReceipt); err != nil {
					slog.Warn("request_403_counter_recovery_failed", "account_id", accountID, "error", err)
				}
			}
		}
		slog.Warn("poison_403_account_recovered", "account_id", accountID)
	}
	return recovered
}

// RecoverPoison403Accounts 批量恢复被同一条毒请求 403 误杀的无辜账号（去重）。
func (s *GatewayService) RecoverPoison403Accounts(ctx context.Context, accountIDs ...int64) {
	if s == nil || s.rateLimitService == nil || len(accountIDs) == 0 {
		return
	}
	seen := make(map[int64]struct{}, len(accountIDs))
	for _, id := range accountIDs {
		if id <= 0 {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		s.rateLimitService.RecoverPoison403Account(ctx, id)
	}
}
