package service

import (
	"context"
	"crypto/sha256"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

// A sample counts only regional accounts that could accept a new session.
// Concurrency and account eligibility remain independent, authoritative gates.
// -1 denotes an eligible member with no session cap.
type RelaySessionSample struct {
	RelayID    int64 `json:"relay_id" binding:"required,gt=0"`
	ObservedMS int64 `json:"observed_ms" binding:"required,gt=0"`
	Remaining  *int  `json:"remaining" binding:"required,min=-1,max=10000000"`
}

func relaySessionKeys(id int64) []string {
	prefix := fmt.Sprintf("anytoken:relay:{%d}:", id)
	return []string{prefix + "capacity", prefix + "inflight"}
}

// Sample timestamps precede the regional reads. Older updates cannot replace a
// newer result. Keep recent admissions across refreshes to cover in-flight hops.
var setRelaySessionSample = redis.NewScript(`
 local prev=tonumber(redis.call('HGET',KEYS[1],'at') or '0')
 local at=tonumber(ARGV[1])
 if at<=prev then return 0 end
 redis.call('HSET',KEYS[1],'at',ARGV[1],'left',ARGV[2])
 redis.call('EXPIRE',KEYS[1],86400)
 redis.call('ZREMRANGEBYSCORE',KEYS[2],'-inf',at-2000)
 return 1
`)

func PublishRelaySessions(ctx context.Context, client *redis.Client, sample RelaySessionSample) (bool, error) {
	n, err := setRelaySessionSample.Run(ctx, client, relaySessionKeys(sample.RelayID), sample.ObservedMS, *sample.Remaining).Int()
	return n == 1, err
}

// A missing sample denotes an unmanaged API key or a rolling upgrade. Never
// reuse stale positive headroom. All SG replicas compete for the same slots.
var claimRelaySession = redis.NewScript(`
 local sample=redis.call('HMGET',KEYS[1],'at','left')
 if not sample[1] then return 1 end
 local now=tonumber(ARGV[1])
 local left=tonumber(sample[2])
 if now-tonumber(sample[1])>20000 or now<tonumber(sample[1])-2000 then return 0 end
 if left<0 then return 1 end
 if left==0 then return 0 end
 if redis.call('ZSCORE',KEYS[2],ARGV[2]) then return 1 end
 if redis.call('ZCARD',KEYS[2])>=left then return 0 end
 if ARGV[3]=='0' then return 1 end
 redis.call('ZADD',KEYS[2],now,ARGV[2])
 redis.call('EXPIRE',KEYS[2],30)
 return 1
`)

func CheckRelaySession(ctx context.Context, client *redis.Client, id int64, session string, reserve bool) (bool, error) {
	if session == "" {
		session = uuid.NewString()
	}
	key := fmt.Sprintf("%x", sha256.Sum256([]byte(session)))
	n, err := claimRelaySession.Run(ctx, client, relaySessionKeys(id), time.Now().UnixMilli(), key, reserve).Int()
	return n == 1, err
}

type relayStickyKey struct{}
type relaySessionStore interface {
	CheckRelaySession(context.Context, int64, string, bool) (bool, error)
}

// Called only after ordinary model, quota, risk and concurrency checks.
// Account IDs come from server-owned sticky state, never a client header.
func (s *GatewayService) admitRelaySession(ctx context.Context, a *Account, session string, reserve bool) bool {
	if a.Type != AccountTypeAPIKey || a.Platform != PlatformAnthropic {
		return true
	}
	sticky, _ := ctx.Value(relayStickyKey{}).(int64)
	if session != "" && sticky > 0 && sticky == a.ID {
		return true
	}
	cache, ok := s.sessionLimitCache.(relaySessionStore)
	if !ok {
		return true
	}
	// Older scheduler projections omit the node marker. Query by immutable
	// account ID during rollout as well. Ordinary API keys have no sample.
	allowed, err := cache.CheckRelaySession(ctx, a.ID, session, reserve)
	if err != nil {
		return a.GetExtraString("anytoken_relay_node_code") == ""
	}
	return allowed
}
