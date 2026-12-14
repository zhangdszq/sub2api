package service

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/tidwall/gjson"
)

const enterprisePolicyKey = "anytoken_enterprise_messages_policy"

type EnterpriseMessagesPolicy struct {
	BlockFields bool     `json:"blockFields"`
	Fields      []string `json:"fields"`
	LimitBody   bool     `json:"limitBody"`
	MaxMiB      int      `json:"maxMiB"`
}

func (p EnterpriseMessagesPolicy) Valid() bool {
	if p.MaxMiB < 1 || p.MaxMiB > 32 || len(p.Fields) > 3 || len(p.Fields) == 0 {
		return false
	}
	seen := map[string]bool{}
	for _, k := range p.Fields {
		if seen[k] || (k != "shared_space_id" && k != "uid" && k != "version") {
			return false
		}
		seen[k] = true
	}
	return true
}

type enterprisePolicyCache struct {
	sync.Mutex
	value EnterpriseMessagesPolicy
	until time.Time
}

// Shared DB, short per-process cache. Keep the last verified policy on read
// failure. Administrative reads always check storage, never return stale data.
func (s *SettingService) EnterprisePolicy(ctx context.Context, fresh bool) (EnterpriseMessagesPolicy, error) {
	var p EnterpriseMessagesPolicy
	if s == nil || s.settingRepo == nil {
		return p, errors.New("settings unavailable")
	}
	cache := &s.enterprisePolicy
	cache.Lock()
	defer cache.Unlock()
	if !fresh && time.Now().Before(cache.until) {
		return cache.value, nil
	}
	dbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 500*time.Millisecond)
	defer cancel()
	raw, err := s.settingRepo.GetValue(dbCtx, enterprisePolicyKey)
	if errors.Is(err, ErrSettingNotFound) {
		p = EnterpriseMessagesPolicy{MaxMiB: 5, Fields: []string{"shared_space_id", "uid", "version"}}
		err = nil
	} else if err == nil {
		if json.Unmarshal([]byte(raw), &p) != nil || !p.Valid() {
			err = errors.New("invalid stored messages policy")
		}
	}
	if err != nil {
		if !fresh && cache.value.MaxMiB != 0 {
			cache.until = time.Now().Add(time.Second)
			return cache.value, nil
		}
		return EnterpriseMessagesPolicy{}, err
	}
	cache.value = p
	cache.until = time.Now().Add(2 * time.Second)
	return p, nil
}

func (s *SettingService) SaveEnterprisePolicy(ctx context.Context, p EnterpriseMessagesPolicy) error {
	if !p.Valid() {
		return errors.New("invalid messages policy")
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	cache := &s.enterprisePolicy
	cache.Lock()
	defer cache.Unlock()
	writeCtx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if err = s.settingRepo.Set(writeCtx, enterprisePolicyKey, string(raw)); err != nil {
		return err
	}
	cache.value = p
	cache.until = time.Now().Add(2 * time.Second)
	return nil
}

func (p EnterpriseMessagesPolicy) BlockedField(raw []byte) string {
	var blocked string
	parseRawJSONView(raw).ForEach(func(k, v gjson.Result) bool {
		for _, name := range p.Fields {
			if k.Str == name {
				blocked = name
				return false
			}
		}
		return true
	})
	return blocked
}
