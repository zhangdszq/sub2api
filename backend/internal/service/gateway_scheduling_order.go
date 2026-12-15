package service

import (
	"cmp"
	"math/rand"
	"slices"
	"time"
)

type schedulingOrderOptions struct {
	preferOAuth         bool
	preferOAuthPlatform string
	soonestReset        bool
	random              bool
	ignoreLoad          bool
	mayQueue            bool
	queueLimit          int
}

// The successful first attempt only scans the candidates. A retry orders the
// remaining snapshot once. All tier scans combined are linear, and all sorts
// combined are O(N log N).
type schedulingOrder struct {
	options       schedulingOrderOptions
	model         string
	freshness     *localSelectionFreshness
	proLoad       *proLoadSnapshot
	input         []accountWithLoad
	retries       []rankedAccount
	firstTried    int64
	nextTier      int
	tierRemaining int
	started       bool
	held          int64
}

func (s *GatewayService) newSchedulingOrder(accounts []accountWithLoad, model string, options schedulingOrderOptions) *schedulingOrder {
	o := &schedulingOrder{input: accounts, model: model, options: options, freshness: &s.selectionFreshness}
	if !options.random {
		var queues *localSelectionFreshness
		if options.mayQueue {
			queues = o.freshness
		}
		o.proLoad = s.proLoad.forOrder(accounts, model, time.Now(), queues)
	}
	return o
}

func (o *schedulingOrder) next() *accountWithLoad {
	if !o.started {
		o.started = true
		selected := o.first()
		if selected != nil {
			o.firstTried = selected.account.ID
		} else {
			o.input = nil
		}
		return selected
	}
	o.close()
	if o.input != nil {
		o.retries = o.orderRetries(o.firstTried)
		o.input = nil
	}
	if len(o.retries) == 0 {
		return nil
	}
	rows := o.retries
	window := 1
	if rows[0].localTier != 0 {
		if o.tierRemaining == 0 {
			// Refresh the entire equal-capacity tier on entry. This covers
			// simultaneous failover to a lower-priority or higher-load tier.
			for window < len(rows) && rows[window].localTier == rows[0].localTier {
				window++
			}
			o.tierRemaining = window
		} else {
			// Once inside the same tier, cap work per rejected account. The
			// preordered suffix is already sorted by the freshness snapshot.
			const retryLookahead = 8
			window = min(o.tierRemaining, retryLookahead)
		}
		o.tierRemaining--
	}
	now := time.Now()
	f := o.freshness
	f.mu.Lock()
	index := 0
	if window > 1 {
		best := o.rankLocked(rows[0].item.account, now)
		for i := 1; i < window; i++ {
			rank := o.rankLocked(rows[i].item.account, now)
			if compareLocalRank(rank, best) < 0 {
				best, index = rank, i
			}
		}
	}
	picked := rows[index]
	o.holdLocked(picked.item.account.ID)
	f.mu.Unlock()
	// Preserve the original order of skipped candidates. A full shift is
	// possible once per disjoint tier; subsequent shifts are bounded.
	copy(rows[1:index+1], rows[:index])
	rows[0] = picked
	o.retries = rows[1:]
	return &rows[0].item
}

func (o *schedulingOrder) holdLocked(id int64) {
	if id <= 0 {
		return
	}
	if o.freshness.pending == nil {
		o.freshness.pending = make(map[int64]int)
	}
	o.freshness.pending[id]++
	o.held = id
}

// close removes only this request's tentative claim. Committed freshness is
// recorded by the caller after admission and hydration succeed.
func (o *schedulingOrder) close() {
	if o == nil || o.held == 0 {
		return
	}
	f := o.freshness
	f.mu.Lock()
	if f.pending[o.held] <= 1 {
		delete(f.pending, o.held)
	} else {
		f.pending[o.held]--
	}
	o.held = 0
	f.mu.Unlock()
}

func (o schedulingOrderOptions) queueFull(item accountWithLoad) bool {
	return o.queueLimit > 0 && item.loadInfo != nil && item.loadInfo.WaitingCount >= o.queueLimit
}

func (o schedulingOrderOptions) load(item accountWithLoad) int {
	if o.ignoreLoad || item.loadInfo == nil {
		return 0
	}
	return item.loadInfo.LoadRate
}

// Compare (priority, queue full), preserving a full queue as a fallback when a
// snapshot is stale. Only candidates in the best tier need a freshness lookup.
func (o *schedulingOrder) first() *accountWithLoad {
	tier := make([]accountWithLoad, 0, len(o.input))
	var bestPriority int
	var bestFull bool
	for _, item := range o.input {
		if item.account == nil {
			continue
		}
		priority, full := item.account.GetEffectivePriorityForModel(o.model), o.options.queueFull(item)
		if len(tier) == 0 || priority < bestPriority || (priority == bestPriority && bestFull && !full) {
			bestPriority, bestFull = priority, full
			tier = tier[:0]
		}
		if priority == bestPriority && full == bestFull {
			tier = append(tier, item)
		}
	}
	if len(tier) == 0 {
		return nil
	}
	if o.options.soonestReset && shouldApplySoonestReset(tier) {
		tier = filterBySoonestReset(tier)
	}
	bestLoad := o.options.load(tier[0])
	available := tier[:0]
	for _, item := range tier {
		load := o.options.load(item)
		if load < bestLoad {
			bestLoad = load
			available = available[:0]
		}
		if load == bestLoad {
			available = append(available, item)
		}
	}
	f := o.freshness
	if hasCapacityWeightVariance(available) {
		selected := selectByWeightedCapacity(available)
		f.mu.Lock()
		o.holdLocked(selected.account.ID)
		f.mu.Unlock()
		return selected
	}

	// Choose and claim under the same lock. A simultaneous request sees the
	// claim even while Redis slot admission or account hydration is in flight.
	now := time.Now()
	f.mu.Lock()
	winner, ties := 0, 1
	best := o.rankLocked(available[0].account, now)
	for i := 1; i < len(available); i++ {
		rank := o.rankLocked(available[i].account, now)
		switch compareLocalRank(rank, best) {
		case -1:
			winner, ties, best = i, 1, rank
		case 0:
			ties++
			if rand.Intn(ties) == 0 {
				winner = i
			}
		}
	}
	o.holdLocked(available[winner].account.ID)
	f.mu.Unlock()
	return &available[winner]
}

type localAccountRank struct {
	pending          int
	queueRotation    time.Time
	admitted         time.Time
	activeSessions   int
	requests, tokens int64
	used             time.Time
	preferred        bool
}

func (o *schedulingOrder) rankLocked(a *Account, now time.Time) localAccountRank {
	r := localAccountRank{preferred: o.options.preferOAuth && a.Type == AccountTypeOAuth &&
		(o.options.preferOAuthPlatform == "" || a.Platform == o.options.preferOAuthPlatform)}
	if o.options.random {
		return r
	}
	r.pending = o.freshness.pending[a.ID]
	if a.LastUsedAt != nil {
		r.used = *a.LastUsedAt
	}
	local := o.freshness.entries[a.ID]
	if now.Sub(local.at) <= localSelectionFreshnessTTL && local.at.After(r.used) {
		r.used = local.at
	}
	if o.proLoad != nil {
		load, ok := o.proLoad.accounts[a.ID]
		if !ok {
			return r
		}
		// A just-admitted session may not yet appear in either batch.
		if local.proAdmission.After(o.proLoad.at) {
			r.admitted = local.proAdmission
		}
		if o.options.mayQueue && local.recentProQueue(now) {
			// Check under the same lock as pending. A queue placement may
			// have committed since this order's candidate snapshot.
			r.queueRotation = local.proQueued
		} else if load.rotateQueue && now.Sub(local.proAdmission) <= proSampleMaxAge {
			// Legacy selection can reserve a queue place or acquire a slot
			// in the same traversal. Advance rotation on either outcome.
			r.queueRotation = local.proAdmission
		}
		r.activeSessions = load.active
		r.requests, r.tokens = load.requests, load.tokens
	}
	return r
}

func compareLocalRank(a, b localAccountRank) int {
	if c := cmp.Compare(a.pending, b.pending); c != 0 {
		return c
	}
	if c := a.queueRotation.Compare(b.queueRotation); c != 0 {
		return c
	}
	if c := cmp.Compare(a.activeSessions, b.activeSessions); c != 0 {
		return c
	}
	// A zero value wins until each peer has taken a new session. Then rotate
	// by admission time, never by sticky turns or asynchronous DB flushes.
	if c := a.admitted.Compare(b.admitted); c != 0 {
		return c
	}
	if c := cmp.Compare(a.requests, b.requests); c != 0 {
		return c
	}
	if c := cmp.Compare(a.tokens, b.tokens); c != 0 {
		return c
	}
	if c := a.used.Compare(b.used); c != 0 {
		return c
	}
	return falseFirst(!a.preferred, !b.preferred)
}

func falseFirst(a, b bool) int {
	if a == b {
		return 0
	}
	if a {
		return 1
	}
	return -1
}

type rankedAccount struct {
	localTier int
	item      accountWithLoad
	priority  int
	full      bool
	weight    int
	reset     time.Time
	local     localAccountRank
	draw      float64
}

func (o *schedulingOrder) orderRetries(tried int64) []rankedAccount {
	if len(o.input) <= 1 {
		return nil
	}
	now := time.Now()
	seen := map[int64]struct{}{tried: {}}
	rows := make([]rankedAccount, 0, len(o.input)-1)
	for _, item := range o.input {
		if item.account == nil {
			continue
		}
		a := item.account
		if _, ok := seen[a.ID]; ok {
			continue
		}
		seen[a.ID] = struct{}{}
		r := rankedAccount{item: item, priority: a.GetEffectivePriorityForModel(o.model),
			full: o.options.queueFull(item), weight: accountCapacityWeight(a), draw: rand.ExpFloat64()}
		if end := a.SessionWindowEnd; end != nil && end.After(now) {
			r.reset = *end
		}
		rows = append(rows, r)
	}
	o.freshness.mu.RLock()
	for i := range rows {
		rows[i].local = o.rankLocked(rows[i].item.account, now)
	}
	o.freshness.mu.RUnlock()
	slices.SortFunc(rows, func(a, b rankedAccount) int {
		if c := cmp.Compare(a.priority, b.priority); c != 0 {
			return c
		}
		return falseFirst(a.full, b.full)
	})
	for start := 0; start < len(rows); {
		end := start + 1
		for end < len(rows) && rows[end].priority == rows[start].priority && rows[end].full == rows[start].full {
			end++
		}
		o.orderPriorityTier(rows[start:end])
		start = end
	}
	return rows
}

func resetEligible(a rankedAccount) bool {
	t := a.item.account.Type
	return t == "" || t == AccountTypeOAuth || t == AccountTypeSetupToken
}

// A mixed priority tier can become eligible for soonest-reset after the last
// relay or different-weight account is tried. Reorder its homogeneous suffix
// once. Each row participates in a bounded number of sorts.
func (o *schedulingOrder) orderPriorityTier(rows []rankedAccount) {
	if !o.options.soonestReset {
		o.orderLoadTiers(rows)
		return
	}
	last := rows[len(rows)-1]
	allEligible := true
	for _, a := range rows {
		if !resetEligible(a) || a.weight != last.weight {
			allEligible = false
			break
		}
	}
	if !allEligible {
		o.orderLoadTiers(rows)
		last = rows[len(rows)-1]
		start := len(rows)
		for start > 0 && resetEligible(rows[start-1]) && rows[start-1].weight == last.weight {
			start--
		}
		rows = rows[start:]
	}
	slices.SortFunc(rows, func(a, b rankedAccount) int {
		if c := falseFirst(a.reset.IsZero(), b.reset.IsZero()); c != 0 {
			return c
		}
		return a.reset.Compare(b.reset)
	})
	for start := 0; start < len(rows); {
		end := start + 1
		for end < len(rows) && rows[end].reset.Equal(rows[start].reset) {
			end++
		}
		o.orderLoadTiers(rows[start:end])
		start = end
	}
}

func (o *schedulingOrder) orderLoadTiers(rows []rankedAccount) {
	slices.SortFunc(rows, func(a, b rankedAccount) int { return cmp.Compare(o.options.load(a.item), o.options.load(b.item)) })
	for start := 0; start < len(rows); {
		end := start + 1
		for end < len(rows) && o.options.load(rows[start].item) == o.options.load(rows[end].item) {
			end++
		}
		o.orderCapacityTier(rows[start:end])
		start = end
	}
}

func (o *schedulingOrder) orderCapacityTier(rows []rankedAccount) {
	// Independent exponential draws divided by weight give the same order in
	// distribution as weighted draws without replacement.
	for _, a := range rows[1:] {
		if a.weight != rows[0].weight {
			slices.SortFunc(rows, func(a, b rankedAccount) int { return cmp.Compare(a.draw/float64(a.weight), b.draw/float64(b.weight)) })
			start := len(rows) - 1
			for start > 0 && rows[start-1].weight == rows[len(rows)-1].weight {
				start--
			}
			for i := range rows[:start] {
				rows[i].localTier = 0
			}
			rows = rows[start:]
			break
		}
	}
	o.nextTier++
	for i := range rows {
		rows[i].localTier = o.nextTier
	}
	slices.SortFunc(rows, func(a, b rankedAccount) int {
		if c := compareLocalRank(a.local, b.local); c != 0 {
			return c
		}
		return cmp.Compare(a.draw, b.draw)
	})
}
