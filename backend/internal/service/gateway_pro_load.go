package service

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

const (
	proUsageWindow    = 30 * time.Minute
	proSampleInterval = 5 * time.Second
	proSampleMaxAge   = 20 * time.Second
)

// A gateway samples recently seen Pro accounts in one batch. No request waits
// on SQL or Redis for these hints. Snapshots are immutable after publication.
type proLoadSampler struct {
	mu      sync.Mutex
	watched map[int64]proWatch
	next    time.Time
	busy    bool
	latest  *proLoadSnapshot
}

type proWatch struct {
	seen time.Time
	idle time.Duration
}

type proLoadSnapshot struct {
	at       time.Time
	accounts map[int64]proLoad
}

type proLoad struct {
	active           int
	idle             time.Duration
	requests, tokens int64
}

func isProMember(a *Account) bool {
	return a != nil && a.ID > 0 && a.Platform == PlatformAnthropic && a.IsOAuth() &&
		a.IsDualPoolEnabled() && a.GetPoolTier() == "PRO"
}

// Only IDs and timeouts leave the request goroutine. Include sticky traffic
// so the next unbound request can use a warm snapshot even in a quiet pool.
func (s *GatewayService) observeProAccounts(accounts []Account) {
	reader, ok := s.usageLogRepo.(usageLogWindowStatsBatchProvider)
	if !ok || s.sessionLimitCache == nil || len(accounts) < 2 {
		return
	}
	type member struct {
		id   int64
		idle time.Duration
	}
	var members []member
	for i := range accounts {
		a := &accounts[i]
		if !isProMember(a) {
			continue
		}
		if members == nil {
			members = make([]member, 0, len(accounts))
		}
		idle, _ := a.SessionIdleTimeout()
		members = append(members, member{id: a.ID, idle: idle})
	}
	if len(members) < 2 {
		return
	}
	sampler := &s.proLoad
	sampler.mu.Lock()
	now := time.Now()
	if sampler.watched == nil {
		sampler.watched = make(map[int64]proWatch)
	}
	for _, m := range members {
		sampler.watched[m.id] = proWatch{seen: now, idle: m.idle}
	}
	if sampler.busy || now.Before(sampler.next) {
		sampler.mu.Unlock()
		return
	}
	batch := make(map[int64]time.Duration, len(sampler.watched))
	for id, w := range sampler.watched {
		if now.Sub(w.seen) > proSampleMaxAge {
			delete(sampler.watched, id)
			continue
		}
		batch[id] = w.idle
	}
	sampler.busy = true
	sampler.next = now.Add(proSampleInterval)
	sampler.mu.Unlock()
	go sampler.refresh(reader, s.sessionLimitCache, batch, now)
}

func (p *proLoadSampler) refresh(reader usageLogWindowStatsBatchProvider, sessions SessionLimitCache, idle map[int64]time.Duration, now time.Time) {
	var snapshot *proLoadSnapshot
	defer func() {
		if recover() != nil {
			slog.Error("gateway.pro_load.refresh_panic")
		}
		p.mu.Lock()
		p.busy = false
		if snapshot != nil {
			p.latest = snapshot
		}
		p.mu.Unlock()
	}()
	ids := make([]int64, 0, len(idle))
	for id := range idle {
		ids = append(ids, id)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	stats, err := reader.GetAccountWindowStatsBatch(ctx, ids, now.Add(-proUsageWindow))
	if err != nil {
		return
	}
	counts, err := sessions.GetActiveSessionCountBatch(ctx, ids, idle)
	if err != nil || ctx.Err() != nil {
		return
	}
	loads := make(map[int64]proLoad, len(ids))
	for _, id := range ids {
		v := stats[id]
		active, ok := counts[id]
		if !ok || v == nil {
			continue
		}
		loads[id] = proLoad{active: active, idle: idle[id], requests: v.Requests, tokens: v.Tokens}
	}
	snapshot = &proLoadSnapshot{at: now, accounts: loads}
}

// Never compare unknown telemetry with zero. Only use these hints inside
// homogeneous Pro tiers. Other account types retain their original order.
func (p *proLoadSampler) forOrder(items []accountWithLoad, model string, now time.Time) *proLoadSnapshot {
	if len(items) < 2 {
		return nil
	}
	p.mu.Lock()
	snap := p.latest
	p.mu.Unlock()
	if snap == nil || now.Sub(snap.at) > proSampleMaxAge {
		return nil
	}
	// Invalidate only the affected priority. An unrelated fallback tier
	// with missing data shouldn't disable a complete primary tier.
	eligible := make(map[int]int)
	for _, item := range items {
		a := item.account
		if a == nil {
			continue
		}
		priority := a.GetEffectivePriorityForModel(model)
		if eligible[priority] < 0 {
			continue
		}
		sample, found := snap.accounts[a.ID]
		if !found || !isProMember(a) {
			eligible[priority] = -1
			continue
		}
		idle, _ := a.SessionIdleTimeout()
		if sample.idle != idle {
			eligible[priority] = -1
			continue
		}
		eligible[priority]++
	}
	var result *proLoadSnapshot
	for _, item := range items {
		a := item.account
		if a == nil || eligible[a.GetEffectivePriorityForModel(model)] < 2 {
			continue
		}
		if result == nil {
			result = &proLoadSnapshot{at: snap.at, accounts: make(map[int64]proLoad, len(items))}
		}
		result.accounts[a.ID] = snap.accounts[a.ID]
	}
	return result
}
