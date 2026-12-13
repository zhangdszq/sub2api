package repository

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

// API Key 每自然分钟的 RPM / TPM 计数（固定窗口）。
//
//   - key 形式：rpm:k:{api_key_id}:{minute}、tpm:k:{api_key_id}:{minute}
//   - 分钟取 Redis 服务端时间（TIME），多实例无时钟漂移，与 rpm:ug / rpm:u 计数一致。
//   - INCR / INCRBY 与 EXPIRE 在同一 MULTI/EXEC 中执行，TTL 覆盖当前分钟加少量冗余。
const (
	apiKeyRPMKeyPrefix       = "rpm:k:"
	apiKeyTPMKeyPrefix       = "tpm:k:"
	apiKeyMinuteLimitKeyTTL  = 120 * time.Second
	apiKeyMinuteLimitSeconds = 60
)

func apiKeyRPMKey(keyID, minute int64) string {
	return fmt.Sprintf("%s%d:%d", apiKeyRPMKeyPrefix, keyID, minute)
}

func apiKeyTPMKey(keyID, minute int64) string {
	return fmt.Sprintf("%s%d:%d", apiKeyTPMKeyPrefix, keyID, minute)
}

func (c *apiKeyCache) currentMinute(ctx context.Context) (int64, error) {
	now, err := c.rdb.Time(ctx).Result()
	if err != nil {
		return 0, fmt.Errorf("redis TIME: %w", err)
	}
	return now.Unix() / apiKeyMinuteLimitSeconds, nil
}

// IncrementAPIKeyRPM 递增当前分钟的请求计数并返回最新值。
func (c *apiKeyCache) IncrementAPIKeyRPM(ctx context.Context, keyID int64) (int64, error) {
	minute, err := c.currentMinute(ctx)
	if err != nil {
		return 0, err
	}
	key := apiKeyRPMKey(keyID, minute)
	pipe := c.rdb.TxPipeline()
	incr := pipe.Incr(ctx, key)
	pipe.Expire(ctx, key, apiKeyMinuteLimitKeyTTL)
	if _, err := pipe.Exec(ctx); err != nil {
		return 0, fmt.Errorf("api key rpm increment: %w", err)
	}
	return incr.Val(), nil
}

// GetAPIKeyTPM 读取当前分钟已计入的 token 数（只读）。
func (c *apiKeyCache) GetAPIKeyTPM(ctx context.Context, keyID int64) (int64, error) {
	minute, err := c.currentMinute(ctx)
	if err != nil {
		return 0, err
	}
	val, err := c.rdb.Get(ctx, apiKeyTPMKey(keyID, minute)).Int64()
	if errors.Is(err, redis.Nil) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("api key tpm get: %w", err)
	}
	return val, nil
}

// AddAPIKeyTPM 把一次请求的 token 用量计入当前分钟。
func (c *apiKeyCache) AddAPIKeyTPM(ctx context.Context, keyID, tokens int64) error {
	if tokens <= 0 {
		return nil
	}
	minute, err := c.currentMinute(ctx)
	if err != nil {
		return err
	}
	key := apiKeyTPMKey(keyID, minute)
	pipe := c.rdb.TxPipeline()
	pipe.IncrBy(ctx, key, tokens)
	pipe.Expire(ctx, key, apiKeyMinuteLimitKeyTTL)
	if _, err := pipe.Exec(ctx); err != nil {
		return fmt.Errorf("api key tpm add: %w", err)
	}
	return nil
}
