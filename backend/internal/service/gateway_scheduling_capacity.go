package service

import (
	"container/list"
	"context"
	mathrand "math/rand"
	"sync"
	"time"
)

const (
	// localSelectionFreshnessTTL bounds how long in-memory selection timestamps
	// influence equal-weight LRU tie-breaking. It comfortably bridges the 10s
	// DeferredService DB flush interval and sustained 4xx bursts without letting
	// retired accounts accumulate indefinitely.
	localSelectionFreshnessTTL = 10 * time.Minute

	// maxAccountCapacityWeight caps a single account's scheduling weight so
	// summing weights across arbitrarily large candidate slices can never
	// overflow signed int64.
	maxAccountCapacityWeight = 1 << 30
)

// localSelectionFreshness tracks the most recent time this gateway process
// selected each account for a committed selection (acquired slot, wait plan,
// or legacy/count_tokens selection). It is zero-value safe so struct-literal
// GatewayService instances used in tests work without init.
type localSelectionFreshness struct {
	mu           sync.RWMutex
	entries      map[int64]selectionTimestamp
	oldestFirst  list.List
	pending      map[int64]int
	lastRecorded time.Time
}

type selectionTimestamp struct {
	at           time.Time
	proAdmission time.Time
	proQueued    time.Time
	position     *list.Element
}

func (t selectionTimestamp) recentProQueue(now time.Time) bool {
	return t.proQueued.After(t.proAdmission) && now.Sub(t.proQueued) <= proSampleMaxAge
}

type selectionActivity uint8

const (
	selectionUse selectionActivity = iota
	selectionAdmission
	selectionQueued
)

func (f *localSelectionFreshness) record(accountID int64) {
	f.recordAt(accountID, time.Now())
}

func (f *localSelectionFreshness) recordAt(accountID int64, now time.Time) {
	f.recordSelectionAt(accountID, now, selectionUse)
}

func (f *localSelectionFreshness) recordSelectionAt(accountID int64, now time.Time, activity selectionActivity) {
	if f == nil || accountID <= 0 {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.entries == nil {
		f.entries = make(map[int64]selectionTimestamp)
	}
	ts := now
	if !ts.After(f.lastRecorded) {
		ts = f.lastRecorded.Add(time.Nanosecond)
	}
	f.lastRecorded = ts
	entry := f.entries[accountID]
	if entry.position == nil {
		entry.position = f.oldestFirst.PushBack(accountID)
	} else {
		f.oldestFirst.MoveToBack(entry.position)
	}
	entry.at = ts
	switch activity {
	case selectionAdmission:
		entry.proAdmission = ts
	case selectionQueued:
		entry.proQueued = ts
	}
	f.entries[accountID] = entry

	// Each commit creates at most one new entry. Evict at most two expired
	// accounts so a long idle period never forces a full scan under the lock.
	for i := 0; i < 2; i++ {
		oldest := f.oldestFirst.Front()
		id := oldest.Value.(int64)
		if now.Sub(f.entries[id].at) <= localSelectionFreshnessTTL {
			break
		}
		delete(f.entries, id)
		f.oldestFirst.Remove(oldest)
	}
}

func (f *localSelectionFreshness) lookup(accountID int64, now time.Time) (time.Time, bool) {
	if f == nil || accountID <= 0 {
		return time.Time{}, false
	}
	f.mu.RLock()
	if len(f.entries) == 0 {
		f.mu.RUnlock()
		return time.Time{}, false
	}
	ts, ok := f.entries[accountID]
	f.mu.RUnlock()
	if !ok || now.Sub(ts.at) > localSelectionFreshnessTTL {
		return time.Time{}, false
	}
	return ts.at, true
}

func (s *GatewayService) recordLocalSelection(accountID int64) {
	if s == nil {
		return
	}
	s.selectionFreshness.record(accountID)
}

// Record successful queue placements separately from slot admissions before
// releasing the order's pending claim. Sticky turns update only ordinary LRU.
func (s *GatewayService) recordGatewaySelection(ctx context.Context, account *Account, activity selectionActivity) {
	if account == nil {
		return
	}
	if activity != selectionUse && isProMember(account) {
		bound, _ := ctx.Value(relayStickyKey{}).(int64)
		if bound != account.ID {
			s.selectionFreshness.recordSelectionAt(account.ID, time.Now(), activity)
			return
		}
	}
	s.recordLocalSelection(account.ID)
}

// accountCapacityWeight returns the scheduling weight for an account within an
// equal-(priority, loadRate) candidate group. Using EffectiveLoadFactor()
// reflects true underlying capacity (e.g. a 360-concurrency regional worker
// relay representing 30 accounts vs a 12-concurrency direct OAuth account)
// without distorting ratios on model-specific slot caps.
func accountCapacityWeight(acc *Account) int {
	if acc == nil {
		return 1
	}
	w := acc.EffectiveLoadFactor()
	if w <= 0 {
		return 1
	}
	if w > maxAccountCapacityWeight {
		return maxAccountCapacityWeight
	}
	return w
}

func hasCapacityWeightVariance(accounts []accountWithLoad) bool {
	if len(accounts) <= 1 {
		return false
	}
	first := accountCapacityWeight(accounts[0].account)
	for i := 1; i < len(accounts); i++ {
		if accountCapacityWeight(accounts[i].account) != first {
			return true
		}
	}
	return false
}

// shouldApplySoonestReset reports whether filterBySoonestReset can safely run
// on a priority tier without starving regional relay or API-key accounts (which
// carry no SessionWindowEnd). When a tier mixes differing capacity weights or
// contains API-key accounts alongside OAuth accounts, skipping soonest-reset
// filtering prevents 100% of traffic from collapsing onto windowed direct OAuth
// accounts.
func shouldApplySoonestReset(accounts []accountWithLoad) bool {
	if len(accounts) <= 1 {
		return false
	}
	if hasCapacityWeightVariance(accounts) {
		return false
	}
	for _, item := range accounts {
		if item.account == nil {
			continue
		}
		if item.account.Type != "" && item.account.Type != AccountTypeOAuth && item.account.Type != AccountTypeSetupToken {
			return false
		}
	}
	return true
}

func selectByWeightedCapacity(accounts []accountWithLoad) *accountWithLoad {
	if len(accounts) == 0 {
		return nil
	}
	if len(accounts) == 1 {
		return &accounts[0]
	}

	var totalWeight int64
	for _, item := range accounts {
		totalWeight += int64(accountCapacityWeight(item.account))
	}
	if totalWeight <= 0 {
		return &accounts[mathrand.Intn(len(accounts))]
	}

	target := mathrand.Int63n(totalWeight)
	var cumulative int64
	for i, item := range accounts {
		cumulative += int64(accountCapacityWeight(item.account))
		if target < cumulative {
			return &accounts[i]
		}
	}
	return &accounts[len(accounts)-1]
}

func selectByLRUWithTimes(accounts []accountWithLoad, preferOAuth bool, preferOAuthPlatform string, effTimes []*time.Time) *accountWithLoad {
	if len(accounts) == 0 {
		return nil
	}
	if len(accounts) == 1 {
		return &accounts[0]
	}

	var minTime *time.Time
	hasNil := false
	for i := range accounts {
		var t *time.Time
		if i < len(effTimes) {
			t = effTimes[i]
		} else if accounts[i].account != nil {
			t = accounts[i].account.LastUsedAt
		}
		if t == nil {
			hasNil = true
			continue
		}
		if !hasNil && (minTime == nil || t.Before(*minTime)) {
			minTime = t
		}
	}

	candidateIdxs := make([]int, 0, len(accounts))
	for i := range accounts {
		var t *time.Time
		if i < len(effTimes) {
			t = effTimes[i]
		} else if accounts[i].account != nil {
			t = accounts[i].account.LastUsedAt
		}
		if hasNil {
			if t == nil {
				candidateIdxs = append(candidateIdxs, i)
			}
		} else if t != nil && t.Equal(*minTime) {
			candidateIdxs = append(candidateIdxs, i)
		}
	}
	if len(candidateIdxs) == 0 {
		return &accounts[mathrand.Intn(len(accounts))]
	}
	if len(candidateIdxs) == 1 {
		return &accounts[candidateIdxs[0]]
	}

	if preferOAuth {
		var oauthIdxs []int
		for _, idx := range candidateIdxs {
			acc := accounts[idx].account
			if acc == nil || acc.Type != AccountTypeOAuth {
				continue
			}
			if preferOAuthPlatform != "" && acc.Platform != preferOAuthPlatform {
				continue
			}
			oauthIdxs = append(oauthIdxs, idx)
		}
		if len(oauthIdxs) > 0 {
			candidateIdxs = oauthIdxs
		}
	}

	selectedIdx := candidateIdxs[mathrand.Intn(len(candidateIdxs))]
	return &accounts[selectedIdx]
}
