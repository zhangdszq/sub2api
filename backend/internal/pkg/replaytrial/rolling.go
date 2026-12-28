package replaytrial

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"os"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/replaytrial/slsstore"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

const rollingConfig = "/etc/anytoken-replay/ingress.json"
const recordPrefix = "replay:record:"

// The same atomic write checks the current switch generation and installs expiry.
// A request started before an off/on transition can never reappear afterwards.
var rollingWrite = redis.NewScript(`
local now=redis.call('TIME')
local ms=tonumber(now[1])*1000+math.floor(tonumber(now[2])/1000)
local exp=tonumber(ARGV[2])+3600000
if exp<=ms or tonumber(ARGV[2])>ms+1000 or redis.call('GET',KEYS[1])~=ARGV[1] then return 0 end
if redis.call('EXISTS',KEYS[2])==1 then return 0 end
redis.call('ZREMRANGEBYSCORE',KEYS[3],'-inf',ms-3600000)
redis.call('HSET',KEYS[2],'meta',ARGV[4],'data',ARGV[5])
redis.call('PEXPIREAT',KEYS[2],exp)
redis.call('ZADD',KEYS[3],ARGV[2],ARGV[3])
redis.call('PEXPIRE',KEYS[3],3600000)
return 1`)

func armRolling() func() *Trial {
	var cfg struct {
		Addr, Username, Password string
		Key                      []byte
		SLSMode                  string
	}
	data, err := os.ReadFile(rollingConfig)
	cert, pemErr := os.ReadFile("/etc/anytoken-replay/ca.pem")
	roots := x509.NewCertPool()
	if err != nil || json.Unmarshal(data, &cfg) != nil || len(cfg.Key) != 32 || cfg.Password == "" || cfg.Addr == "" || pemErr != nil || !roots.AppendCertsFromPEM(cert) {
		slog.Error("gateway replay configuration invalid")
		return nil
	}
	block, _ := aes.NewCipher(cfg.Key)
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil
	}
	client := redis.NewClient(&redis.Options{Addr: cfg.Addr, Username: cfg.Username, Password: cfg.Password, TLSConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, PoolSize: 2, MaxActiveConns: 2, MaxRetries: -1, DialTimeout: time.Second, ReadTimeout: 500 * time.Millisecond, WriteTimeout: 500 * time.Millisecond, PoolTimeout: 100 * time.Millisecond, ContextTimeoutEnabled: true})
	t := &Trial{rolling: true, aead: aead, permits: make(chan struct{}, slots), queue: make(chan *capture, slots)}
	if cfg.SLSMode != "" {
		if cfg.SLSMode != "shadow" && cfg.SLSMode != "primary" {
			slog.Error("gateway replay configuration has invalid SLS mode")
			return nil
		}
		slsClient, err := slsstore.NewClient()
		if err != nil {
			slog.Error("gateway replay SLS client unavailable")
			return nil
		}
		t.slsMode = cfg.SLSMode
		t.putReplay = func(started time.Time, fields map[string]string) error {
			return slsstore.Put(slsClient, started, fields)
		}
	}
	go t.pollSwitch(client)
	go t.rollingWorker(client)
	return func() *Trial { return t }
}

func (t *Trial) pollSwitch(client *redis.Client) {
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		g, err := client.Get(ctx, "replay:mode").Result()
		if err != nil || uuid.Validate(g) != nil {
			t.generation.Store(nil)
		} else {
			t.generation.Store(&g)
		}
		cancel()
		<-tick.C
	}
}

type recordMeta struct {
	ID         string `json:"id"`
	Trace      string `json:"trace"`
	Started    int64  `json:"started"`
	Status     int    `json:"status"`
	Model      string `json:"model"`
	Stream     bool   `json:"stream"`
	Partial    bool   `json:"partial"`
	UpstreamMs int64  `json:"upstreamMs,omitempty"`
	TotalMs    int64  `json:"totalMs,omitempty"`
}

func (t *Trial) rollingWorker(client *redis.Client) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			slog.Info("gateway rolling replay", "enabled", t.Active(), "saved", t.recorded.Load(), "busy", t.busy.Load(), "failed", t.failed.Load(), "partial_attempted", t.partial.Load(), "body_too_large", t.bodyTooLarge.Load())
		case r := <-t.queue:
			current := t.generation.Load()
			if current != nil && *current == r.generation && time.Now().Before(r.Start.Add(keep)) {
				if err := t.writeConversation(client, r); err != nil {
					t.failed.Add(1)
				}
			}
			<-t.permits
		}
	}
}
func (t *Trial) writeConversation(client *redis.Client, r *capture) error {
	c, model := extractConversation(r)
	if c.Partial {
		t.partial.Add(1)
	}
	id := uuid.NewString()
	meta, err := json.Marshal(recordMeta{
		ID: id, Trace: r.Trace, Started: r.Start.UnixMilli(), Status: r.Status,
		Model: model, Stream: r.Stream, Partial: c.Partial,
		UpstreamMs: r.upstreamMs, TotalMs: r.totalMs,
	})
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	z, _ := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	if err = json.NewEncoder(z).Encode(c); err != nil {
		return err
	}
	if err = z.Close(); err != nil {
		return err
	}
	sealed := t.aead.Seal(nil, nil, buf.Bytes(), []byte(recordPrefix+id))
	ctx, cancel := context.WithTimeout(context.Background(), 750*time.Millisecond)
	defer cancel()
	payload := base64.StdEncoding.EncodeToString(sealed)
	if t.slsMode == "primary" {
		generation, err := client.Get(ctx, "replay:mode").Result()
		if err == redis.Nil || err == nil && (generation != r.generation || time.Since(r.Start) >= keep) {
			return nil
		}
		if err != nil {
			return err
		}
	} else {
		n, err := rollingWrite.Run(ctx, client, []string{"replay:mode", recordPrefix + id, "replay:index"}, r.generation, r.Start.UnixMilli(), id, meta, payload).Int()
		if err != nil || n != 1 {
			return err
		}
	}
	if t.putReplay != nil {
		if err := t.putReplay(r.Start, map[string]string{
			"trace_id": r.Trace, "replay_id": id, "meta": string(meta), "data": payload,
		}); err != nil {
			return err
		}
	}
	t.recorded.Add(1)
	return nil
}
