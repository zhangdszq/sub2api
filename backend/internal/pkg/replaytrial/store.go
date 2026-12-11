package replaytrial

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"time"

	"github.com/redis/go-redis/v9"
)

// Only this one-hour run shares the counter. Budget charges reserve room for allocator
// and key overhead. Turn away new diagnostic data before business keys are affected.
var writeRecord = redis.NewScript(`
local now=redis.call('TIME')
if tonumber(ARGV[2])<=tonumber(now[1])*1000+math.floor(tonumber(now[2])/1000) then return 0 end
if redis.call('EXISTS',KEYS[1])==1 then return 1 end
local charge=2048+2*string.len(ARGV[1])
local used=tonumber(redis.call('GET',KEYS[2]) or '0')
if used+charge>1073741824 then return 0 end
redis.call('SET',KEYS[2],used+charge,'PXAT',ARGV[3])
redis.call('SET',KEYS[1],ARGV[1],'PXAT',ARGV[2])
if ARGV[4]~='' then redis.call('SET',KEYS[3],ARGV[4],'PXAT',ARGV[2]) end
return 1`)

func (t *Trial) redisStore(client *redis.Client) func(context.Context, *capture, []byte) (bool, error) {
	return func(ctx context.Context, r *capture, value []byte) (bool, error) {
		key := t.prefix + r.Trace
		keys := []string{key, t.prefix + "budget", key}
		alias := ""
		if r.upstreamID != "" && len(r.upstreamID) <= 256 {
			sum := sha256.Sum256([]byte(r.upstreamID))
			keys[2] = t.prefix + "up:" + hex.EncodeToString(sum[:])
			alias = r.Trace
		}
		expires := r.Start.Add(keep)
		if time.Now().After(expires) {
			return false, nil
		}
		n, err := writeRecord.Run(ctx, client, keys, value, expires.UnixMilli(), t.stop.Add(keep).UnixMilli(), alias).Int()
		return n == 1, err
	}
}
