package redissession

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

// mirrorOpTimeout 限制单次 Redis 操作，避免 Redis 卡顿拖住授权接口。
const mirrorOpTimeout = 3 * time.Second

// Mirror 为进程内 OAuth 会话存储加一层 Redis 共享副本，使生成授权链接与换码落在不同实例、
// 或两者之间发生重启时仍能完成换码。调用方继续维护自己的进程内副本作为兜底：
//
//   - 写：写入 Redis；失败时把该会话记为"仅本地"并打 warn，之后读取直接走调用方的本地副本；
//   - 读：仅本地的会话让调用方读本地；其余以 Redis 为准，未命中即视为不存在或已被其它实例消费
//     （不回退本地，避免复活已完成换码的会话）；Redis 读失败时打 warn 并让调用方退回本地；
//   - 删：删除 Redis 副本与"仅本地"标记。
//
// nil *Mirror 表示未配置 Redis，所有读取都让调用方走本地。
type Mirror[T any] struct {
	remote    *Store
	label     string
	ttl       time.Duration
	mu        sync.Mutex
	localOnly map[string]time.Time // 会话 ID -> 标记失效时间
}

// NewMirror 创建以 prefix 为 key 前缀、TTL 为 ttl 的 Redis 副本；rdb 为 nil 时返回 nil。
func NewMirror[T any](rdb *redis.Client, prefix string, ttl time.Duration, label string) *Mirror[T] {
	if rdb == nil {
		return nil
	}
	store := New(rdb, prefix, ttl)
	return &Mirror[T]{remote: store, label: label, ttl: store.ttl, localOnly: make(map[string]time.Time)}
}

// Save 把会话写入 Redis；写失败时记为仅本地并打 warn。
func (m *Mirror[T]) Save(sessionID string, session *T) {
	if m == nil || session == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), mirrorOpTimeout)
	defer cancel()
	err := m.remote.Set(ctx, sessionID, session)

	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, until := range m.localOnly {
		if now.After(until) {
			delete(m.localOnly, id)
		}
	}
	if err != nil {
		m.localOnly[sessionID] = now.Add(m.ttl)
		slog.Warn("oauth session Redis write failed; using process-local fallback", "store", m.label, "error", err)
		return
	}
	delete(m.localOnly, sessionID)
}

// Load 读取会话。useLocal=true 表示调用方应改读本地副本（未配置 Redis、会话仅在本地或 Redis 读失败）；
// 否则 found 表示 Redis 中是否存在该会话。
func (m *Mirror[T]) Load(sessionID string) (session *T, found bool, useLocal bool) {
	if m == nil || m.isLocalOnly(sessionID) {
		return nil, false, true
	}
	ctx, cancel := context.WithTimeout(context.Background(), mirrorOpTimeout)
	defer cancel()
	var value T
	ok, err := m.remote.Get(ctx, sessionID, &value)
	if err != nil {
		slog.Warn("oauth session Redis read failed; using process-local fallback", "store", m.label, "error", err)
		return nil, false, true
	}
	if !ok {
		return nil, false, false
	}
	return &value, true, false
}

// Delete 删除 Redis 副本与仅本地标记；Redis 删除失败只打 warn（TTL 到期后自然失效）。
func (m *Mirror[T]) Delete(sessionID string) {
	if m == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), mirrorOpTimeout)
	defer cancel()
	if err := m.remote.Delete(ctx, sessionID); err != nil {
		slog.Warn("oauth session Redis delete failed", "store", m.label, "error", err)
	}
	m.mu.Lock()
	delete(m.localOnly, sessionID)
	m.mu.Unlock()
}

func (m *Mirror[T]) isLocalOnly(sessionID string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	until, ok := m.localOnly[sessionID]
	return ok && time.Now().Before(until)
}
