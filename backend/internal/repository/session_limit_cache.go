package repository

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/redis/go-redis/v9"
)

// 会话限制缓存常量定义
//
// 设计说明：
// 使用 Redis 有序集合（Sorted Set）跟踪每个账号的活跃会话：
// - Key: session_limit:account:{accountID}
// - Member: sessionUUID（从 metadata.user_id 中提取）
// - Score: Unix 时间戳（会话最后活跃时间）
//
// 按时间范围统计活跃成员，每次新增最多回收一个过期成员。
const (
	// 会话限制键前缀
	// 格式: session_limit:account:{accountID}
	sessionLimitKeyPrefix = "session_limit:account:"

	// 窗口费用缓存键前缀
	// 格式: window_cost:account:{accountID}
	windowCostKeyPrefix = "window_cost:account:"

	// 窗口费用缓存 TTL（30秒）
	windowCostCacheTTL = 30 * time.Second
)

var (
	// Whole-second scores are established sessions (including all legacy writes).
	// A half-second marker denotes a provisional slot with per-request owners.
	// Production scores remain Unix timestamps for old readers and rolling upgrades.
	registerSessionScript = redis.NewScript(`
		redis.replicate_commands()
		local key, owners = KEYS[1], KEYS[2]
		local limit, idle = tonumber(ARGV[1]), tonumber(ARGV[2])
		local session, owner = ARGV[3], ARGV[4]
		local now = tonumber(redis.call('TIME')[1])
		local cutoff = now - idle
		local score = tonumber(redis.call('ZSCORE', key, session))

		if not score or score <= cutoff then
			if redis.call('ZCOUNT', key, '(' .. cutoff, '+inf') >= limit then
				return 0
			end
			-- Reclaim at most one expired entry for each admission. ZCOUNT
			-- excludes the remaining expired entries without walking them.
			local expired = redis.call('ZRANGEBYSCORE', key, '-inf', cutoff, 'LIMIT', 0, 1)
			if #expired > 0 then redis.call('ZREM', key, expired[1]) end
			redis.call('UNLINK', owners)
			score = nil
		end

        -- A score-zero token fences release of an idle Max binding. Every
        -- successful admission invalidates it, even within the same second.
        redis.call('ZREMRANGEBYSCORE',owners,0,0)
		local value = now
		local status = 1
        local provisional = not score or score ~= math.floor(score)
		if owner ~= '' and (provisional or ARGV[5] == '1') then
			-- A crashed gateway's owner expires independently even if other
			-- requests keep refreshing this same provisional session.
			local stale = redis.call('ZRANGEBYSCORE', owners, '-inf', now, 'LIMIT', 0, 1)
			if #stale > 0 then redis.call('ZREM', owners, stale[1]) end
			redis.call('ZADD', owners, now + idle, owner)
			redis.call('EXPIRE', owners, idle + 60)
            if provisional then value = now - 0.5 end
			status = 2
		end
		redis.call('ZADD', key, value, session)
		redis.call('EXPIRE', key, idle + 60)
		return status
	`)

	// The request token makes retries idempotent and fences out stale owners
	// after expiry and re-registration of the same session.
	finishSessionScript = redis.NewScript(`
		local key, owners = KEYS[1], KEYS[2]
		local session, owner = ARGV[1], ARGV[2]
		redis.replicate_commands()
		local expiry = tonumber(redis.call('ZSCORE', owners, owner))
		if not expiry then return 0 end
		redis.call('ZREM', owners, owner)
		local now = tonumber(redis.call('TIME')[1])
		local score = tonumber(redis.call('ZSCORE', key, session))
		if score and score ~= math.floor(score) then
			if ARGV[3] == '1' then
				-- Preserve last admission time, including concurrent refreshes.
                -- Sibling requests can still be using this Max session.
				redis.call('ZADD', key, math.ceil(score), session)
			elseif redis.call('ZCOUNT', owners, '(' .. now, '+inf') == 0 then
				redis.call('ZREM', key, session)
				redis.call('UNLINK', owners)
			end
		end
		return 1
	`)

	// refreshSessionScript 刷新会话时间戳
	// KEYS[1] = session_limit:account:{accountID}
	// ARGV[1] = idleTimeout（秒）
	// ARGV[2] = sessionUUID
	refreshSessionScript = redis.NewScript(`
		-- Redis 3.2-4.x compat: opt into effects replication so redis.call('TIME')
		-- replicates correctly. No-op on Redis 5.0+ (effects replication is default).
		redis.replicate_commands()
		local key = KEYS[1]
		local idleTimeout = tonumber(ARGV[1])
		local sessionUUID = ARGV[2]

		local timeResult = redis.call('TIME')
		local now = tonumber(timeResult[1])

		-- 仅刷新仍在活跃窗口内的会话，且保留未提交占位的 .5 标记，避免复活已过期会话或提前转正
		local score = tonumber(redis.call('ZSCORE', key, sessionUUID))
		if score and score > now - idleTimeout then
            redis.call('ZREMRANGEBYSCORE',KEYS[2],0,0)
			local value = now
			if score ~= math.floor(score) then
				value = now - 0.5
			end
			redis.call('ZADD', key, value, sessionUUID)
			redis.call('EXPIRE', key, idleTimeout + 60)
		end
		return 1
	`)

	// getActiveSessionCountScript 获取活跃会话数
	// KEYS[1] = session_limit:account:{accountID}
	// ARGV[1] = idleTimeout（秒）
	getActiveSessionCountScript = redis.NewScript(`
		-- Redis 3.2-4.x compat: opt into effects replication so redis.call('TIME')
		-- replicates correctly. No-op on Redis 5.0+ (effects replication is default).
		redis.replicate_commands()
		local key = KEYS[1]
		local idleTimeout = tonumber(ARGV[1])

		local timeResult = redis.call('TIME')
		local now = tonumber(timeResult[1])
		local expireBefore = now - idleTimeout

		return redis.call('ZCOUNT', key, '(' .. expireBefore, '+inf')
	`)

	// isSessionActiveScript 检查会话是否活跃
	// KEYS[1] = session_limit:account:{accountID}
	// ARGV[1] = idleTimeout（秒）
	// ARGV[2] = sessionUUID
	isSessionActiveScript = redis.NewScript(`
		-- Redis 3.2-4.x compat: opt into effects replication so redis.call('TIME')
		-- replicates correctly. No-op on Redis 5.0+ (effects replication is default).
		redis.replicate_commands()
		local key = KEYS[1]
		local idleTimeout = tonumber(ARGV[1])
		local sessionUUID = ARGV[2]

		local timeResult = redis.call('TIME')
		local now = tonumber(timeResult[1])
		local expireBefore = now - idleTimeout

		-- 获取会话的时间戳
		local score = redis.call('ZSCORE', key, sessionUUID)
		if score == false then
			return 0
		end

		-- 检查是否过期
		if tonumber(score) <= expireBefore then
			return 0
		end

		return 1
	`)
)

type sessionLimitCache struct {
	rdb                *redis.Client
	defaultIdleTimeout time.Duration // 默认空闲超时（用于 GetActiveSessionCount）
}

// NewSessionLimitCache 创建会话限制缓存
// defaultIdleTimeoutMinutes: 默认空闲超时时间（分钟），用于无参数查询
func NewSessionLimitCache(rdb *redis.Client, defaultIdleTimeoutMinutes int) service.SessionLimitCache {
	if defaultIdleTimeoutMinutes <= 0 {
		defaultIdleTimeoutMinutes = 5 // 默认 5 分钟
	}

	// 预加载 Lua 脚本到 Redis，避免 Pipeline 中出现 NOSCRIPT 错误
	ctx := context.Background()
	scripts := []*redis.Script{
		registerSessionScript,
		finishSessionScript,
		refreshSessionScript,
		getActiveSessionCountScript,
		isSessionActiveScript,
	}
	for _, script := range scripts {
		if err := script.Load(ctx, rdb).Err(); err != nil {
			log.Printf("[SessionLimitCache] Failed to preload Lua script: %v", err)
		}
	}

	return &sessionLimitCache{
		rdb:                rdb,
		defaultIdleTimeout: time.Duration(defaultIdleTimeoutMinutes) * time.Minute,
	}
}

// sessionLimitKey 生成会话限制的 Redis 键
func sessionLimitKey(accountID int64) string {
	return fmt.Sprintf("%s%d", sessionLimitKeyPrefix, accountID)
}

// windowCostKey 生成窗口费用缓存的 Redis 键
func windowCostKey(accountID int64) string {
	return fmt.Sprintf("%s%d", windowCostKeyPrefix, accountID)
}

// RegisterSession 注册会话活动
func (c *sessionLimitCache) RegisterSession(ctx context.Context, accountID int64, sessionUUID string, maxSessions int, idleTimeout time.Duration) (bool, error) {
	allowed, _, err := c.ReserveSession(ctx, accountID, sessionUUID, maxSessions, idleTimeout, "")
	return allowed, err
}

func sessionReservationKeys(accountID int64, session string) []string {
	key := sessionLimitKey(accountID)
	// The tag keeps this side key in the same slot as the existing untagged key.
	return []string{key, "{" + key + "}:pending:" + session}
}

func (c *sessionLimitCache) ReserveSession(ctx context.Context, accountID int64, session string, maxSessions int, idleTimeout time.Duration, owner string) (allowed, pending bool, err error) {
	return c.reserveSession(ctx, accountID, session, maxSessions, idleTimeout, owner, false)
}

func (c *sessionLimitCache) ReserveStandInSession(ctx context.Context, accountID int64, session string, maxSessions int, idleTimeout time.Duration, owner string) (bool, bool, error) {
	return c.reserveSession(ctx, accountID, session, maxSessions, idleTimeout, owner, true)
}

func (c *sessionLimitCache) reserveSession(ctx context.Context, accountID int64, session string, maxSessions int, idleTimeout time.Duration, owner string, track bool) (bool, bool, error) {
	if session == "" || maxSessions <= 0 {
		return true, false, nil
	}
	seconds := int(idleTimeout.Seconds())
	if seconds <= 0 {
		seconds = int(c.defaultIdleTimeout.Seconds())
	}
	status, err := registerSessionScript.Run(ctx, c.rdb, sessionReservationKeys(accountID, session), maxSessions, seconds, session, owner, track).Int()
	if err != nil {
		return true, false, err
	}
	return status != 0, status == 2, nil
}

func (c *sessionLimitCache) FinishSession(ctx context.Context, accountID int64, session, owner string, served bool) error {
	return finishSessionScript.Run(ctx, c.rdb, sessionReservationKeys(accountID, session), session, owner, served).Err()
}

// A Max slot and its ownership set share a Redis slot, while the sticky key
// lives elsewhere. Fence the cleanup before forwarding, then consume the token
// only after a successful sticky CAS. A crashed gateway leaves only a TTL.
var prepareStandInReleaseScript = redis.NewScript(`
    redis.replicate_commands()
    local score=tonumber(redis.call('ZSCORE',KEYS[1],ARGV[1]))
    if not score or score~=math.floor(score) then return '' end
    local now=tonumber(redis.call('TIME')[1])
    if redis.call('ZCOUNT',KEYS[2],'('..now,'+inf')>0 then return '' end
    local existing=redis.call('ZRANGEBYSCORE',KEYS[2],0,0,'LIMIT',0,1)
    if #existing>0 then return existing[1] end
    redis.call('ZADD',KEYS[2],0,ARGV[2])
    redis.call('EXPIRE',KEYS[2],ARGV[3])
    return ARGV[2]
`)

var releaseStandInScript = redis.NewScript(`
    if tonumber(redis.call('ZSCORE',KEYS[2],ARGV[2]))~=0 then return 0 end
    redis.call('ZREM',KEYS[2],ARGV[2])
    return redis.call('ZREM',KEYS[1],ARGV[1])
`)

func (c *sessionLimitCache) PrepareStandInRelease(ctx context.Context, id int64, key, token string, idle time.Duration) (string, error) {
	return prepareStandInReleaseScript.Run(ctx, c.rdb, sessionReservationKeys(id, key), key, token, int(idle.Seconds())+60).Text()
}

func (c *sessionLimitCache) ReleaseStandIn(ctx context.Context, id int64, key, token string) error {
	return releaseStandInScript.Run(ctx, c.rdb, sessionReservationKeys(id, key), key, token).Err()
}

// UnregisterSession 立即移除会话注册（不等待空闲超时）
// This operation is unconditional. Requests finish their own reservations instead.
func (c *sessionLimitCache) UnregisterSession(ctx context.Context, accountID int64, sessionUUID string) error {
	if sessionUUID == "" {
		return nil
	}
	return c.rdb.ZRem(ctx, sessionLimitKey(accountID), sessionUUID).Err()
}

// RefreshSession 刷新会话时间戳
func (c *sessionLimitCache) RefreshSession(ctx context.Context, accountID int64, sessionUUID string, idleTimeout time.Duration) error {
	if sessionUUID == "" {
		return nil
	}

	keys := sessionReservationKeys(accountID, sessionUUID)
	idleTimeoutSeconds := int(idleTimeout.Seconds())
	if idleTimeoutSeconds <= 0 {
		idleTimeoutSeconds = int(c.defaultIdleTimeout.Seconds())
	}

	_, err := refreshSessionScript.Run(ctx, c.rdb, keys, idleTimeoutSeconds, sessionUUID).Result()
	return err
}

// GetActiveSessionCount 获取活跃会话数
func (c *sessionLimitCache) GetActiveSessionCount(ctx context.Context, accountID int64) (int, error) {
	key := sessionLimitKey(accountID)
	idleTimeoutSeconds := int(c.defaultIdleTimeout.Seconds())

	result, err := getActiveSessionCountScript.Run(ctx, c.rdb, []string{key}, idleTimeoutSeconds).Int()
	if err != nil {
		return 0, err
	}
	return result, nil
}

// GetActiveSessionCountBatch 批量获取多个账号的活跃会话数
func (c *sessionLimitCache) GetActiveSessionCountBatch(ctx context.Context, accountIDs []int64, idleTimeouts map[int64]time.Duration) (map[int64]int, error) {
	if len(accountIDs) == 0 {
		return make(map[int64]int), nil
	}

	results := make(map[int64]int, len(accountIDs))

	// 使用 pipeline 批量执行
	pipe := c.rdb.Pipeline()

	cmds := make(map[int64]*redis.Cmd, len(accountIDs))
	for _, accountID := range accountIDs {
		key := sessionLimitKey(accountID)
		// 使用各账号自己的 idleTimeout，如果没有则用默认值
		idleTimeout := c.defaultIdleTimeout
		if idleTimeouts != nil {
			if t, ok := idleTimeouts[accountID]; ok && t > 0 {
				idleTimeout = t
			}
		}
		idleTimeoutSeconds := int(idleTimeout.Seconds())
		cmds[accountID] = getActiveSessionCountScript.Run(ctx, pipe, []string{key}, idleTimeoutSeconds)
	}

	// 执行 pipeline，即使部分失败也尝试获取成功的结果
	_, _ = pipe.Exec(ctx)

	for accountID, cmd := range cmds {
		if result, err := cmd.Int(); err == nil {
			results[accountID] = result
		}
	}

	return results, nil
}

// IsSessionActive 检查会话是否活跃
func (c *sessionLimitCache) IsSessionActive(ctx context.Context, accountID int64, sessionUUID string) (bool, error) {
	if sessionUUID == "" {
		return false, nil
	}

	key := sessionLimitKey(accountID)
	idleTimeoutSeconds := int(c.defaultIdleTimeout.Seconds())

	result, err := isSessionActiveScript.Run(ctx, c.rdb, []string{key}, idleTimeoutSeconds, sessionUUID).Int()
	if err != nil {
		return false, err
	}
	return result == 1, nil
}

// ========== 5h窗口费用缓存实现 ==========

// GetWindowCost 获取缓存的窗口费用
func (c *sessionLimitCache) GetWindowCost(ctx context.Context, accountID int64) (float64, bool, error) {
	key := windowCostKey(accountID)
	val, err := c.rdb.Get(ctx, key).Float64()
	if err == redis.Nil {
		return 0, false, nil // 缓存未命中
	}
	if err != nil {
		return 0, false, err
	}
	return val, true, nil
}

// SetWindowCost 设置窗口费用缓存
func (c *sessionLimitCache) SetWindowCost(ctx context.Context, accountID int64, cost float64) error {
	key := windowCostKey(accountID)
	return c.rdb.Set(ctx, key, cost, windowCostCacheTTL).Err()
}

// GetWindowCostBatch 批量获取窗口费用缓存
func (c *sessionLimitCache) GetWindowCostBatch(ctx context.Context, accountIDs []int64) (map[int64]float64, error) {
	if len(accountIDs) == 0 {
		return make(map[int64]float64), nil
	}

	// 构建批量查询的 keys
	keys := make([]string, len(accountIDs))
	for i, accountID := range accountIDs {
		keys[i] = windowCostKey(accountID)
	}

	// 使用 MGET 批量获取
	vals, err := c.rdb.MGet(ctx, keys...).Result()
	if err != nil {
		return nil, err
	}

	results := make(map[int64]float64, len(accountIDs))
	for i, val := range vals {
		if val == nil {
			continue // 缓存未命中
		}
		// 尝试解析为 float64
		switch v := val.(type) {
		case string:
			if cost, err := strconv.ParseFloat(v, 64); err == nil {
				results[accountIDs[i]] = cost
			}
		case float64:
			results[accountIDs[i]] = v
		}
	}

	return results, nil
}

func (c *sessionLimitCache) CheckRelaySession(ctx context.Context, id int64, session string, reserve bool) (bool, error) {
	return service.CheckRelaySession(ctx, c.rdb, id, session, reserve)
}
