package repository

import (
	"context"
	"fmt"

	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/redis/go-redis/v9"
)

const openAI403CounterPrefix = "openai_403_count:account:"

var openAI403CounterIncrScript = redis.NewScript(`
	local key = KEYS[1]
	local ttl = tonumber(ARGV[1])

	local count = redis.call('INCR', key)
	if count == 1 then
		redis.call('EXPIRE', key, ttl)
	end

	local pttl = redis.call('PTTL', key)
	if pttl <= 0 then
		redis.call('EXPIRE', key, ttl)
		pttl = ttl * 1000
	end
	if ARGV[2] ~= '' then
		redis.call('SET', KEYS[2], ARGV[2], 'PX', pttl)
	else
		redis.call('DEL', KEYS[2])
	end
	return count
`)

var undoTracked403 = redis.NewScript(`
	if redis.call('GET', KEYS[2]) ~= ARGV[1] then return 0 end
	redis.call('DEL', KEYS[2])
	local count = tonumber(redis.call('GET', KEYS[1]) or '0')
	if count == 1 then return redis.call('DEL', KEYS[1]) end
	if count > 1 then return redis.call('DECR', KEYS[1]) end
	return 0
`)

type openAI403CounterCache struct {
	rdb *redis.Client
}

func NewOpenAI403CounterCache(rdb *redis.Client) service.OpenAI403CounterCache {
	return &openAI403CounterCache{rdb: rdb}
}

func (c *openAI403CounterCache) IncrementOpenAI403Count(ctx context.Context, accountID int64, windowMinutes int) (int64, error) {
	return c.IncrementTracked403(ctx, accountID, windowMinutes, "")
}

func (c *openAI403CounterCache) IncrementTracked403(ctx context.Context, accountID int64, windowMinutes int, receipt string) (int64, error) {
	if c == nil || c.rdb == nil {
		return 0, fmt.Errorf("increment openai 403 count: redis client unavailable")
	}
	key := fmt.Sprintf("%s%d", openAI403CounterPrefix, accountID)

	ttlSeconds := windowMinutes * 60
	if ttlSeconds < 60 {
		ttlSeconds = 60
	}

	result, err := openAI403CounterIncrScript.Run(ctx, c.rdb, []string{key, "{" + key + "}:receipt"}, ttlSeconds, receipt).Int64()
	if err != nil {
		return 0, fmt.Errorf("increment openai 403 count: %w", err)
	}
	return result, nil
}

func (c *openAI403CounterCache) ResetOpenAI403Count(ctx context.Context, accountID int64) error {
	if c == nil || c.rdb == nil {
		return nil
	}
	key := fmt.Sprintf("%s%d", openAI403CounterPrefix, accountID)
	return c.rdb.Del(ctx, key, "{"+key+"}:receipt").Err()
}

func (c *openAI403CounterCache) UndoTracked403(ctx context.Context, accountID int64, receipt string) error {
	if c == nil || c.rdb == nil || receipt == "" {
		return nil
	}
	key := fmt.Sprintf("%s%d", openAI403CounterPrefix, accountID)
	return undoTracked403.Run(ctx, c.rdb, []string{key, "{" + key + "}:receipt"}, receipt).Err()
}
