package service

import (
	"context"
	"fmt"
	"maps"

	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	"github.com/Wei-Shaw/sub2api/internal/pkg/logger"
)

// A nil result without an error rejects this candidate and continues the same traversal.
type legacyAccountAdmission func(context.Context, *Account, string) (*AccountSelectionResult, error)

// selectLegacyFromPool keeps routed and general candidates disjoint. Each candidate
// is admitted at most once, including a sticky account encountered in either tier.
func (s *GatewayService) selectLegacyFromPool(ctx context.Context, groupID *int64, sessionHash, model string, excluded map[int64]struct{}, platform string, mixed bool, admit legacyAccountAdmission) (*legacyAccountChoice, error) {
	var group *Group
	if groupID != nil {
		group = s.groupFromContext(ctx, *groupID)
		if group == nil && s.groupRepo != nil {
			var err error
			group, err = s.groupRepo.GetByIDLite(ctx, *groupID)
			if err != nil {
				return nil, fmt.Errorf("query group failed: %w", err)
			}
		}
	}
	var tierErr error
	group, tierErr = s.refreshTierRules(ctx, group)
	if tierErr != nil {
		return nil, tierErr
	}

	var routeIDs []int64
	var strictRoute bool
	if groupID != nil && model != "" && modelRoutingAppliesToTargetPlatform(platform) {
		routeGroup := s.groupFromContext(ctx, *groupID)
		if routeGroup == nil {
			routeGroup = group
		}
		if routeGroup == nil {
			return nil, ErrGroupNotFound
		}
		if modelRoutingAppliesToPlatform(platform, routeGroup.Platform) {
			routeIDs, strictRoute = routeGroup.schedulingModelRoute(model)
			strictRoute = strictRoute || (isCrossPoolOverflowPass(ctx) && len(routeIDs) > 0)
			if strictRoute && len(routeIDs) == 0 {
				return nil, ErrNoAvailableAccounts
			}
		}
	}
	if hasTierRules(ctx, group) {
		ctx = withStrictTierAdmission(ctx)
	}
	// Resolve dynamic preferences from this group's current schedulable snapshot
	// before sticky lookup, so an old non-preferred binding does not shadow it.
	var preferenceAccounts []Account
	var preferenceListed bool
	if requiredTierForRequest(ctx, group, model) != "" || (ctx != nil && requiredTierFromAuthenticatedContext(ctx, model)) {
		forcePlatform, _ := ctx.Value(ctxkey.ForcePlatform).(string)
		var err error
		preferenceAccounts, _, err = s.listSchedulableAccounts(ctx, groupID, platform, !mixed && forcePlatform != "")
		if err != nil {
			return nil, fmt.Errorf("query accounts failed: %w", err)
		}
		preferenceListed = true
		routeIDs, strictRoute = requiredTierRoute(ctx, group, model, preferenceAccounts, routeIDs, strictRoute)
		if len(routeIDs) == 0 {
			return nil, ErrNoAvailableAccounts
		}
	}
	routed := accountIDSet(routeIDs)

	restrictUpstream := s.needsUpstreamChannelRestrictionCheck(ctx, groupID)
	isRestricted := func(a *Account) bool {
		if tierRejectsCandidate(ctx, group, model, a) {
			return true
		}
		return restrictUpstream && s.isUpstreamModelRestrictedByChannel(ctx, *groupID, a, model)
	}

	// The lightweight snapshot supplies the ordering. The full account supplies
	// the actual risk, concurrency and session settings used for admission.
	diagnosticExcluded := excluded
	var rejected map[int64]struct{}
	try := func(a *Account, sticky bool, route []int64) (*legacyAccountChoice, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		account, err := s.hydrateSelectedAccount(ctx, a)
		if err != nil {
			return nil, err
		}
		// A stale snapshot must never authorize a hydrated non-MAX account.
		if tierRejectsCandidate(ctx, group, model, account) {
			return nil, nil
		}
		// A fresh account can have a different upstream mapping from the snapshot.
		if account != a && isRestricted(account) {
			return nil, nil
		}
		selection := &AccountSelectionResult{Account: account}
		if admit != nil {
			selection, err = admit(ctx, account, model)
			if err != nil {
				return nil, err
			}
			if selection == nil {
				if rejected == nil {
					rejected = make(map[int64]struct{}, len(excluded)+1)
					maps.Copy(rejected, excluded)
					diagnosticExcluded = rejected
				}
				rejected[a.ID] = struct{}{}
				return nil, nil
			}
		} else {
			if !sticky && !s.admitRelaySession(ctx, account, sessionHash, false) {
				return nil, nil
			}
		}
		// The legacy lookup can discover a binding after the ingress lookup.
		// A count-only selection can also establish a new binding without a slot.
		activity := selectionUse
		if !sticky && selection.Acquired {
			activity = selectionAdmission
		} else if !sticky && selection.WaitPlan != nil {
			activity = selectionQueued
		}
		if !sticky && admit == nil && sessionHash != "" && s.cache != nil {
			if err := s.bindGatewayStickySessionForAccountDuringSelection(ctx, groupID, sessionHash, selection.Account); err != nil {
				logger.LegacyPrintf("service.gateway", "set session account failed: session=%s account_id=%d err=%v", sessionHash, account.ID, err)
			} else if !gatewayProfitControlGateActive(ctx) && !stickyBindingSuppressed(ctx, account.ID) {
				activity = selectionAdmission
			}
		}
		s.recordGatewaySelection(ctx, selection.Account, activity)
		return &legacyAccountChoice{Account: selection.Account, sticky: sticky, routedIDs: route, selection: selection}, nil
	}

	var stickyID int64
	if sessionHash != "" && s.cache != nil && !isCrossPoolOverflowPass(ctx) {
		stickyID, _ = s.cache.GetSessionAccountID(ctx, derefGroupID(groupID), sessionHash)
	}
	_, stickyRouted := routed[stickyID]
	forcePlatform, _ := ctx.Value(ctxkey.ForcePlatform).(string)
	var triedSticky int64
	trySticky := func() (*legacyAccountChoice, error) {
		if _, skip := excluded[stickyID]; stickyID <= 0 || skip {
			return nil, nil
		}
		a, err := s.getSchedulableAccount(ctx, stickyID)
		if err != nil || a == nil {
			return nil, nil
		}
		if shouldClearStickySession(a, model) {
			_, _ = s.deleteStickyIfBound(ctx, derefGroupID(groupID), sessionHash, stickyID)
			return nil, nil
		}
		if !s.isGatewayAccountProfitEligible(ctx, a) || !s.isAccountInGroup(a, groupID) ||
			!s.isAccountAllowedForPlatform(a, platform, mixed) ||
			(model != "" && !s.isModelSupportedByAccountWithContext(ctx, a, model)) ||
			!s.isAccountSchedulableForModelSelection(ctx, a, model) || !s.isAccountSchedulableForQuota(a) ||
			!s.isAccountSchedulableForWindowCost(ctx, a, true) || !s.isAccountSchedulableForRPM(ctx, a, true) ||
			isRestricted(a) {
			return nil, nil
		}
		// Non-batch selection keeps its usual traversal. Only a real, eligible
		// standby turn needs the extra candidate and live headroom lookup.
		if admit != nil {
			candidates := func() []*Account {
				accounts, _, err := s.listSchedulableAccounts(ctx, groupID, platform, !mixed && forcePlatform != "")
				if err != nil {
					return nil
				}
				var pool []*Account
				for i := range accounts {
					acc := &accounts[i]
					if _, inRoute := routed[acc.ID]; inRoute != stickyRouted {
						continue
					}
					if group != nil && group.RequirePrivacySet && !acc.IsPrivacySet() {
						continue
					}
					pool = append(pool, acc)
				}
				return pool
			}
			skip := func(id int64) bool { _, excluded := diagnosticExcluded[id]; return excluded }
			sel, switched, err := s.tryBackSwitchStandInToPrimary(ctx, groupID, sessionHash, model, a, candidates, skip, isRestricted, nil, platform, mixed, schedulingOrderOptions{})
			if err != nil {
				return nil, err
			}
			if switched {
				return &legacyAccountChoice{Account: sel.Account, selection: sel}, nil
			}
		}
		triedSticky = a.ID
		return try(a, true, nil)
	}
	if len(routeIDs) == 0 || stickyRouted {
		if choice, err := trySticky(); choice != nil || err != nil {
			return choice, err
		}
	}

	accounts := preferenceAccounts
	if !preferenceListed {
		var err error
		accounts, _, err = s.listSchedulableAccounts(ctx, groupID, platform, !mixed && forcePlatform != "")
		if err != nil {
			return nil, fmt.Errorf("query accounts failed: %w", err)
		}
	}
	s.observeProAccounts(accounts)
	ctx = s.withWindowCostPrefetch(ctx, accounts)
	ctx = s.withRPMPrefetch(ctx, accounts)
	opts := schedulingOrderOptions{preferOAuth: platform == PlatformGemini, mayQueue: admit != nil}
	if mixed {
		opts.preferOAuthPlatform = PlatformGemini
	}
	tryTier := func(route []int64) (*legacyAccountChoice, error) {
		routedTier := len(route) > 0
		var candidates []accountWithLoad
		for i := range accounts {
			a := &accounts[i]
			_, inRoute := routed[a.ID]
			if inRoute != routedTier {
				continue
			}
			if _, skip := diagnosticExcluded[a.ID]; skip || a.ID == triedSticky {
				continue
			}
			if !s.isAccountSchedulableForSelection(a) || !s.isGatewayAccountProfitEligible(ctx, a) {
				continue
			}
			if group != nil && group.RequirePrivacySet && !a.IsPrivacySet() {
				_ = s.accountRepo.SetError(ctx, a.ID, fmt.Sprintf("Privacy not set, required by group [%s]", group.Name))
				continue
			}
			if (mixed && a.Platform == PlatformAntigravity && !a.IsMixedSchedulingEnabled()) ||
				(model != "" && !s.isModelSupportedByAccountWithContext(ctx, a, model)) ||
				isRestricted(a) ||
				!s.isAccountSchedulableForModelSelection(ctx, a, model) || !s.isAccountSchedulableForQuota(a) ||
				!s.isAccountSchedulableForWindowCost(ctx, a, false) || !s.isAccountSchedulableForRPM(ctx, a, false) {
				continue
			}
			candidates = append(candidates, accountWithLoad{account: a})
		}
		order := s.newSchedulingOrder(candidates, model, opts)
		defer order.close()
		for next := order.next(); next != nil; next = order.next() {
			if choice, err := try(next.account, false, route); choice != nil || err != nil {
				return choice, err
			}
		}
		return nil, nil
	}
	if len(routeIDs) > 0 {
		if choice, err := tryTier(routeIDs); choice != nil || err != nil {
			return choice, err
		}
		// Never retry a sticky account or admit a queue outside a department route.
		if strictRoute {
			return nil, ErrNoAvailableAccounts
		}
	}
	if len(routeIDs) > 0 && !stickyRouted {
		if choice, err := trySticky(); choice != nil || err != nil {
			return choice, err
		}
	}
	if choice, err := tryTier(nil); choice != nil || err != nil {
		return choice, err
	}
	stats := s.logDetailedSelectionFailure(ctx, groupID, sessionHash, model, platform, accounts, diagnosticExcluded, mixed)
	if model != "" {
		return nil, fmt.Errorf("%w supporting model: %s (%s)", ErrNoAvailableAccounts, model, summarizeSelectionFailureStats(stats))
	}
	return nil, ErrNoAvailableAccounts
}

func accountIDSet(ids []int64) map[int64]struct{} {
	if len(ids) == 0 {
		return nil
	}
	set := make(map[int64]struct{}, len(ids))
	for _, id := range ids {
		set[id] = struct{}{}
	}
	return set
}
