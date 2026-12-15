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
	// Zero tracks in-flight sessions. Skip Redis for untracked account IDs.
	proSessionsUntracked = time.Duration(-1)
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
	rotateQueue      bool // set only on the per-order copy
}

func isProMember(a *Account) bool {
	return a != nil && a.ID > 0 && a.Platform == PlatformAnthropic && a.IsOAuth() &&
		a.IsDualPoolEnabled() && a.GetPoolTier() == "PRO"
}

func proSessionWindow(a *Account) time.Duration {
	if a.GetMaxSessions() <= 0 {
		return proSessionsUntracked
	}
	idle, _ := a.SessionIdleTimeout()
	return idle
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
		members = append(members, member{id: a.ID, idle: proSessionWindow(a)})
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
	tracked := make([]int64, 0, len(idle))
	for id, window := range idle {
		ids = append(ids, id)
		if window != proSessionsUntracked {
			tracked = append(tracked, id)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	stats, err := reader.GetAccountWindowStatsBatch(ctx, ids, now.Add(-proUsageWindow))
	if err != nil {
		return
	}
	var counts map[int64]int
	if len(tracked) > 0 {
		counts, err = sessions.GetActiveSessionCountBatch(ctx, tracked, idle)
		// The Redis pipeline returns only successful commands, including
		// an empty map and nil error on a complete command failure.
		if err != nil || len(counts) == 0 {
			return
		}
	}
	if ctx.Err() != nil {
		return
	}
	loads := make(map[int64]proLoad, len(ids))
	for _, id := range ids {
		v := stats[id]
		active, ok := counts[id]
		if (!ok && idle[id] != proSessionsUntracked) || v == nil {
			continue
		}
		loads[id] = proLoad{active: active, idle: idle[id], requests: v.Requests, tokens: v.Tokens}
	}
	if len(loads) > 0 {
		snapshot = &proLoadSnapshot{at: now, accounts: loads}
	}
}

// Never compare unknown telemetry with zero. Only use these hints inside
// homogeneous Pro tiers. Other account types retain their original order.
func (p *proLoadSampler) forOrder(items []accountWithLoad, model string, now time.Time, queues *localSelectionFreshness) *proLoadSnapshot {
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
	type tier struct {
		count       int
		window      time.Duration
		usageOnly   bool
		rotateQueue bool
	}
	tiers := make(map[int]tier)
	for _, item := range items {
		a := item.account
		if a == nil {
			continue
		}
		priority := a.GetEffectivePriorityForModel(model)
		t := tiers[priority]
		if t.count < 0 {
			continue
		}
		sample, found := snap.accounts[a.ID]
		if !found || !isProMember(a) {
			tiers[priority] = tier{count: -1}
			continue
		}
		window := proSessionWindow(a)
		if window == proSessionsUntracked || sample.idle == proSessionsUntracked {
			t.usageOnly = true
		} else if sample.idle != window {
			tiers[priority] = tier{count: -1}
			continue
		}
		if t.count > 0 && t.window != window {
			t.usageOnly = true
		}
		// The legacy path may queue, but normally acquires immediately.
		// Only a recent non-sticky wait in this tier enables queue rotation.
		if queues != nil && !t.rotateQueue {
			queues.mu.RLock()
			last := queues.entries[a.ID]
			queues.mu.RUnlock()
			t.rotateQueue = last.recentProQueue(now)
		}
		t.window = window
		t.count++
		tiers[priority] = t
	}
	var result *proLoadSnapshot
	for _, item := range items {
		a := item.account
		if a == nil {
			continue
		}
		t := tiers[a.GetEffectivePriorityForModel(model)]
		if t.count < 2 {
			continue
		}
		if result == nil {
			result = &proLoadSnapshot{at: snap.at, accounts: make(map[int64]proLoad, len(items))}
		}
		load := snap.accounts[a.ID]
		load.rotateQueue = t.rotateQueue
		// Session counts are comparable only for a common, tracked window.
		if t.usageOnly {
			load.active = 0
		}
		result.accounts[a.ID] = load
	}
	return result
}
