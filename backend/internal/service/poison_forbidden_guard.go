package service

import (
	"context"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"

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

// RecoverPoison403Account 在确认某条请求为“跨账号同签名 403 毒请求”后，撤销该账号刚被
// 本次 403 误伤的惩罚（unforbid）。
//
// 安全守卫：
//   - 仅当账号当前处于 StatusError 且 ErrorMessage 以 "Access forbidden (403):" 开头时才 ClearError，
//     绝不误清管理员禁用、401 刷新耗尽或其他无关错误；
//   - 若账号因 403 进入临时不可调度（如 OpenAI/CN 403 临时冷却），同步清除临时冷却与 403 计数。
func (s *RateLimitService) RecoverPoison403Account(ctx context.Context, accountID int64) bool {
	if s == nil || s.accountRepo == nil || accountID <= 0 {
		return false
	}
	opCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()

	acc, err := s.accountRepo.GetByID(opCtx, accountID)
	if err != nil || acc == nil {
		slog.Warn("poison_403_recover_load_account_failed", "account_id", accountID, "error", err)
		return false
	}

	recovered := false
	if acc.Status == StatusError && strings.HasPrefix(strings.TrimSpace(acc.ErrorMessage), "Access forbidden (403):") {
		if err := s.accountRepo.ClearError(opCtx, accountID); err != nil {
			slog.Warn("poison_403_clear_error_failed", "account_id", accountID, "error", err)
		} else {
			recovered = true
		}
	}
	if acc.TempUnschedulableUntil != nil && strings.Contains(acc.TempUnschedulableReason, "403") {
		if err := s.accountRepo.ClearTempUnschedulable(opCtx, accountID); err != nil {
			slog.Warn("poison_403_clear_temp_unsched_failed", "account_id", accountID, "error", err)
		} else {
			recovered = true
			if s.tempUnschedCache != nil {
				_ = s.tempUnschedCache.DeleteTempUnsched(opCtx, accountID)
			}
		}
	}
	s.ResetOpenAI403Counter(opCtx, accountID)

	if recovered {
		s.notifyAccountSchedulingBlockCleared(accountID)
		slog.Warn("poison_403_account_recovered", "account_id", accountID, "account_name", acc.Name, "platform", acc.Platform)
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
