package service

import (
	mathrand "math/rand"
	"sync"
	"time"
)

const (
	// localSelectionFreshnessTTL bounds how long in-memory selection timestamps
	// influence equal-weight LRU tie-breaking. It comfortably bridges the 10s
	// DeferredService DB flush interval and sustained 4xx bursts without letting
	// retired accounts accumulate indefinitely.
	localSelectionFreshnessTTL           = 10 * time.Minute
	localSelectionFreshnessPruneInterval = 256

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
	entries      map[int64]time.Time
	lastRecorded time.Time
	writeCount   uint64
}

func (f *localSelectionFreshness) record(accountID int64) {
	if f == nil || accountID <= 0 {
		return
	}
	realNow := time.Now()
	f.mu.Lock()
	if f.entries == nil {
		f.entries = make(map[int64]time.Time)
	}
	ts := realNow
	if !ts.After(f.lastRecorded) {
		ts = f.lastRecorded.Add(time.Nanosecond)
	}
	f.lastRecorded = ts
	f.entries[accountID] = ts
	f.writeCount++
	if f.writeCount%localSelectionFreshnessPruneInterval == 0 {
		for id, recordedAt := range f.entries {
			if realNow.Sub(recordedAt) > localSelectionFreshnessTTL {
				delete(f.entries, id)
			}
		}
	}
	f.mu.Unlock()
}

// lookupBatch snapshots the effective LastUsedAt for every candidate under a
// single RLock so concurrent writers cannot invalidate the minimum between
// passes or trigger N-per-selection lock contention.
func (f *localSelectionFreshness) lookupBatch(accounts []accountWithLoad, now time.Time) []*time.Time {
	effTimes := make([]*time.Time, len(accounts))
	if f == nil {
		for i, item := range accounts {
			if item.account != nil {
				effTimes[i] = item.account.LastUsedAt
			}
		}
		return effTimes
	}

	f.mu.RLock()
	hasEntries := len(f.entries) > 0
	for i, item := range accounts {
		if item.account == nil {
			continue
		}
		dbTime := item.account.LastUsedAt
		if hasEntries && item.account.ID > 0 {
			if localTime, ok := f.entries[item.account.ID]; ok && now.Sub(localTime) <= localSelectionFreshnessTTL {
				if dbTime == nil || localTime.After(*dbTime) {
					t := localTime
					effTimes[i] = &t
					continue
				}
			}
		}
		effTimes[i] = dbTime
	}
	f.mu.RUnlock()
	return effTimes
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
	if !ok || now.Sub(ts) > localSelectionFreshnessTTL {
		return time.Time{}, false
	}
	return ts, true
}

func (s *GatewayService) recordLocalSelection(accountID int64) {
	if s == nil {
		return
	}
	s.selectionFreshness.record(accountID)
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

// selectByCapacityOrLRU chooses a candidate from an already priority- and
// load-rate-filtered slice:
//   - When candidates have differing capacity weights (e.g. direct single
//     accounts alongside multi-account regional relays, or relays of different
//     sizes), it selects proportionally to EffectiveLoadFactor() across all
//     candidates in the tier so every underlying account receives equal traffic
//     even at LoadRate == 0 (intentionally overriding preferOAuth tie-breaking
//     so relays are not starved on mixed-capacity tiers).
//   - When all candidates have equal capacity weights (homogeneous single-account
//     pools), it preserves deterministic LRU (including preferOAuth tie-breaking)
//     augmented with in-memory local selection freshness to eliminate 10s
//     deferred flush herding and 4xx stacking.
func (s *GatewayService) selectByCapacityOrLRU(accounts []accountWithLoad, preferOAuth bool) *accountWithLoad {
	return s.selectByCapacityOrLRUWithPlatform(accounts, preferOAuth, "")
}

func (s *GatewayService) selectByCapacityOrLRUWithPlatform(accounts []accountWithLoad, preferOAuth bool, preferOAuthPlatform string) *accountWithLoad {
	if len(accounts) == 0 {
		return nil
	}
	if len(accounts) == 1 {
		return &accounts[0]
	}
	if hasCapacityWeightVariance(accounts) {
		return selectByWeightedCapacity(accounts)
	}
	var freshness *localSelectionFreshness
	if s != nil {
		freshness = &s.selectionFreshness
	}
	effTimes := freshness.lookupBatch(accounts, time.Now())
	return selectByLRUWithTimes(accounts, preferOAuth, preferOAuthPlatform, effTimes)
}

// selectForFallbackWait chooses a wait-plan target from an equal-priority tier.
// Heterogeneous-capacity tiers always weight by EffectiveLoadFactor so waiting
// requests do not stampede small direct accounts' wait queues; equal-weight
// tiers honor FallbackSelectionMode ("random" or default freshness-aware LRU).
func (s *GatewayService) selectForFallbackWait(accounts []accountWithLoad, preferOAuth bool, mode string) *accountWithLoad {
	if len(accounts) == 0 {
		return nil
	}
	if len(accounts) == 1 {
		return &accounts[0]
	}
	if hasCapacityWeightVariance(accounts) {
		return selectByWeightedCapacity(accounts)
	}
	if mode == "random" {
		if preferOAuth {
			oauthIdxs := make([]int, 0, len(accounts))
			for i, item := range accounts {
				if item.account != nil && item.account.Type == AccountTypeOAuth {
					oauthIdxs = append(oauthIdxs, i)
				}
			}
			if len(oauthIdxs) > 0 {
				return &accounts[oauthIdxs[mathrand.Intn(len(oauthIdxs))]]
			}
		}
		return &accounts[mathrand.Intn(len(accounts))]
	}
	return s.selectByCapacityOrLRU(accounts, preferOAuth)
}

// selectLegacyCandidate selects a single account from eligible legacy/count_tokens
// candidates using the same min-priority + capacity-weighted / local-freshness
// LRU policy as load-aware selection.
func (s *GatewayService) selectLegacyCandidate(candidates []*Account, preferOAuth bool, preferOAuthPlatform string, requestedModel string) *Account {
	if len(candidates) == 0 {
		return nil
	}
	if len(candidates) == 1 {
		return candidates[0]
	}
	wrapped := make([]accountWithLoad, 0, len(candidates))
	for _, acc := range candidates {
		if acc == nil {
			continue
		}
		wrapped = append(wrapped, accountWithLoad{
			account:  acc,
			loadInfo: &AccountLoadInfo{AccountID: acc.ID},
		})
	}
	if len(wrapped) == 0 {
		return nil
	}
	tier := filterByMinPriorityForModel(wrapped, requestedModel)
	selected := s.selectByCapacityOrLRUWithPlatform(tier, preferOAuth, preferOAuthPlatform)
	if selected == nil {
		return nil
	}
	return selected.account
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

func removeAccountWithLoad(accounts []accountWithLoad, accountID int64) []accountWithLoad {
	capHint := len(accounts) - 1
	if capHint < 0 {
		capHint = 0
	}
	next := make([]accountWithLoad, 0, capHint)
	for _, acc := range accounts {
		if acc.account == nil || acc.account.ID != accountID {
			next = append(next, acc)
		}
	}
	return next
}
