package service

import (
	"context"
	"log/slog"

	infraerrors "github.com/Wei-Shaw/sub2api/internal/pkg/errors"
)

// API Key 每自然分钟限额（AnyToken 桥接 3.1 契约）：
//   - RPM：请求进入时自增计数，超过 rpm_limit 即拒绝。
//   - TPM：请求开始时当前分钟已用量 ≥ tpm_limit 即拒绝；用量入账时累加
//     input + output + cache_creation（不含 cache_read）。
//
// 计数只在 Redis 中按自然分钟固定窗口保存；Redis 不可用时放行并打 warn 日志。
var (
	ErrAPIKeyRPMExceeded = infraerrors.TooManyRequests("API_KEY_RPM_EXCEEDED", "api key requests-per-minute limit exceeded")
	ErrAPIKeyTPMExceeded = infraerrors.TooManyRequests("API_KEY_TPM_EXCEEDED", "api key tokens-per-minute limit exceeded")
)

// APIKeyMinuteLimitCache 是 API Key 自然分钟计数能力。Redis 版 APIKeyCache 实现它；
// 未实现的缓存（测试桩、无 Redis 部署）视为不可用，限额放行。
type APIKeyMinuteLimitCache interface {
	IncrementAPIKeyRPM(ctx context.Context, keyID int64) (int64, error)
	GetAPIKeyTPM(ctx context.Context, keyID int64) (int64, error)
	AddAPIKeyTPM(ctx context.Context, keyID, tokens int64) error
}

// HasMinuteLimits 报告 Key 是否配置了 RPM 或 TPM 上限。
func (k *APIKey) HasMinuteLimits() bool {
	return k != nil && (k.RPMLimit > 0 || k.TPMLimit > 0)
}

func (s *APIKeyService) minuteLimitCache() APIKeyMinuteLimitCache {
	if s == nil || s.cache == nil {
		return nil
	}
	cache, _ := s.cache.(APIKeyMinuteLimitCache)
	return cache
}

// CheckMinuteLimits 在请求入口执行 Key 级 TPM 检查与 RPM 自增判断。
// 先查 TPM（只读）再自增 RPM，避免被 TPM 拒绝的请求占用 RPM 名额。
func (s *APIKeyService) CheckMinuteLimits(ctx context.Context, apiKey *APIKey) error {
	if !apiKey.HasMinuteLimits() {
		return nil
	}
	cache := s.minuteLimitCache()
	if cache == nil {
		slog.Warn("api_key_minute_limit.cache_unavailable", "api_key_id", apiKey.ID)
		return nil
	}
	if apiKey.TPMLimit > 0 {
		used, err := cache.GetAPIKeyTPM(ctx, apiKey.ID)
		if err != nil {
			slog.Warn("api_key_minute_limit.tpm_read_failed", "api_key_id", apiKey.ID, "error", err)
		} else if used >= int64(apiKey.TPMLimit) {
			return ErrAPIKeyTPMExceeded
		}
	}
	if apiKey.RPMLimit > 0 {
		count, err := cache.IncrementAPIKeyRPM(ctx, apiKey.ID)
		if err != nil {
			slog.Warn("api_key_minute_limit.rpm_increment_failed", "api_key_id", apiKey.ID, "error", err)
			return nil
		}
		if count > int64(apiKey.RPMLimit) {
			return ErrAPIKeyRPMExceeded
		}
	}
	return nil
}

// RecordTPMUsage 把一次请求的 token 用量计入当前分钟（仅对配置了 tpm_limit 的 Key 写 Redis）。
func (s *APIKeyService) RecordTPMUsage(ctx context.Context, apiKey *APIKey, tokens int64) {
	if apiKey == nil || apiKey.TPMLimit <= 0 || tokens <= 0 {
		return
	}
	cache := s.minuteLimitCache()
	if cache == nil {
		slog.Warn("api_key_minute_limit.cache_unavailable", "api_key_id", apiKey.ID)
		return
	}
	if err := cache.AddAPIKeyTPM(ctx, apiKey.ID, tokens); err != nil {
		slog.Warn("api_key_minute_limit.tpm_add_failed", "api_key_id", apiKey.ID, "tokens", tokens, "error", err)
	}
}

// apiKeyTPMTokens 返回计入 TPM 的 token 数：input + output + cache_creation，不含 cache_read。
func apiKeyTPMTokens(usageLog *UsageLog) int64 {
	if usageLog == nil {
		return 0
	}
	return int64(usageLog.InputTokens) + int64(usageLog.OutputTokens) + int64(usageLog.CacheCreationTokens)
}

type apiKeyTPMRecorder interface {
	RecordTPMUsage(ctx context.Context, apiKey *APIKey, tokens int64)
}

// recordAPIKeyTPMUsage 在用量入账成功后累加 Key 的分钟 token 用量。
// 简易模式的仅窗口计费路径不执行 Key 级分钟限额，因此也不累加。
func recordAPIKeyTPMUsage(ctx context.Context, p *postUsageBillingParams, usageLog *UsageLog) {
	if p == nil || p.SimpleModeKeyRateLimitOnly || p.APIKey == nil || p.APIKey.TPMLimit <= 0 {
		return
	}
	recorder, ok := p.APIKeyService.(apiKeyTPMRecorder)
	if !ok {
		return
	}
	recordCtx, cancel := detachedBillingContext(ctx)
	defer cancel()
	recorder.RecordTPMUsage(recordCtx, p.APIKey, apiKeyTPMTokens(usageLog))
}
