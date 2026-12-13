package service

import (
	"context"
	"errors"
	"slices"
	"time"
)

// StickySessionUpdate may be repeated after a conflicting write. A nil result
// leaves both keys untouched. An absent binding is represented by account 0.
type StickySessionUpdate func(current int64, prev *StickySessionMeta) (*StickySessionMeta, time.Duration)

type GatewayStickySessionAtomicCache interface {
	UpdateStickySession(ctx context.Context, groupID int64, key string, update StickySessionUpdate) (bool, error)
}

func (s *GatewayService) readStickyMeta(ctx context.Context, groupID *int64, key string) (*StickySessionMeta, error) {
	if s == nil || key == "" {
		return nil, nil
	}
	if cache, ok := s.cache.(GatewayStickySessionMetaCache); ok {
		return cache.GetStickySessionMeta(ctx, derefGroupID(groupID), key)
	}
	return nil, nil
}

func (s *GatewayService) GetStickySessionMeta(ctx context.Context, groupID *int64, key string) *StickySessionMeta {
	meta, _ := s.readStickyMeta(ctx, groupID, key)
	return meta
}

func (s *GatewayService) deleteStickyIfBound(ctx context.Context, gid int64, key string, id int64) (bool, error) {
	if cache, ok := s.cache.(interface {
		DeleteStickySessionIfBound(context.Context, int64, string, int64) (bool, error)
	}); ok {
		return cache.DeleteStickySessionIfBound(ctx, gid, key, id)
	}
	current, err := s.cache.GetSessionAccountID(ctx, gid, key)
	if err != nil || current != id {
		return false, err
	}
	err = s.cache.DeleteSessionAccountID(ctx, gid, key)
	return err == nil, err
}

func stickyRefreshTTL(account *Account, meta *StickySessionMeta, now time.Time) time.Duration {
	ttl := stickySessionTTL
	if account != nil {
		ttl = account.GetStickySessionTTL()
	}
	if meta != nil && (account == nil || meta.AccountID == account.ID) && meta.longCacheDeadline() > now.Unix() {
		extended := StickyExtended1hSessionTTL
		if meta.Cache1hUntilUnix > 0 {
			extended = time.Duration(meta.Cache1hUntilUnix-now.Unix())*time.Second + StickyExtended1hSessionTTL - StickyExtended1hCacheTTL
		}
		if extended > ttl {
			return extended
		}
	}
	return ttl
}

func (s *GatewayService) resolveStickyRefreshTTL(ctx context.Context, groupID *int64, key string, account *Account) (time.Duration, *StickySessionMeta) {
	meta := s.GetStickySessionMeta(ctx, groupID, key)
	return stickyRefreshTTL(account, meta, time.Now()), meta
}

// Before forwarding, preserve existing cache evidence. A new overflow has no
// LastActiveUnix until its first response, so it cannot be switched mid-turn.
func (s *GatewayService) prepareSticky(ctx context.Context, groupID *int64, key string, account *Account, overflow, refreshOnly bool, observed int64) error {
	if s == nil || s.cache == nil || key == "" || account == nil || account.ID <= 0 || stickyBindingSuppressed(ctx, account.ID) {
		return nil
	}
	gid := derefGroupID(groupID)
	if cache, ok := s.cache.(GatewayStickySessionAtomicCache); ok {
		_, err := cache.UpdateStickySession(ctx, gid, key, func(id int64, prev *StickySessionMeta) (*StickySessionMeta, time.Duration) {
			if refreshOnly && id != account.ID {
				return nil, 0
			}
			if id != 0 && id != account.ID && (gatewayProfitControlGateActive(ctx) || id != observed) {
				return nil, 0
			}
			meta := StickySessionMeta{AccountID: account.ID, CacheTTLSeconds: int(StickyDefaultCacheTTL / time.Second)}
			if prev != nil && prev.AccountID == account.ID {
				meta = *prev
			}
			if overflow && account.IsDualPoolEnabled() && account.GetPoolTier() == "MAX" {
				meta.StandIn = true
			}
			return &meta, stickyRefreshTTL(account, &meta, time.Now())
		})
		return err
	}
	// Adapters without atomic metadata can only write the decimal binding.
	if refreshOnly {
		if cache, ok := s.cache.(GatewayStickySessionCompareRefreshCache); ok {
			_, err := cache.CompareAndRefreshSessionAccountID(ctx, gid, key, account.ID, account.GetStickySessionTTL())
			return err
		}
		return s.cache.RefreshSessionTTL(ctx, gid, key, account.GetStickySessionTTL())
	}
	return s.BindStickySessionAfterProfitAdmissionWithTTL(ctx, groupID, key, account.ID, account.GetStickySessionTTL())
}

// BindAdmittedSelection handles a queued or gated account after the final
// admission check. A tentative back-switch cannot write until Pro succeeds.
func (s *GatewayService) BindAdmittedSelection(ctx context.Context, sel *AccountSelectionResult, key string) error {
	if sel == nil || sel.StandInBackSwitched || sel.CrossPoolOverflow {
		return nil
	}
	return s.prepareSticky(ctx, sel.StickyGroupID, key, sel.Account, sel.ProCapacityFallback, false, sel.StickyBoundAccountID)
}

func (s *GatewayService) BindAdmittedAccountSession(ctx context.Context, groupID *int64, key string, account *Account) error {
	return s.prepareSticky(ctx, groupID, key, account, false, false, 0)
}

func (s *GatewayService) bindGatewayStickySessionForAccountDuringSelection(ctx context.Context, groupID *int64, key string, account *Account) error {
	if gatewayProfitControlGateActive(ctx) {
		return nil
	}
	return s.prepareSticky(ctx, groupID, key, account, false, false, 0)
}

// BindStickySessionAfterForward is also used outside the handler selection loop.
func (s *GatewayService) BindStickySessionAfterForward(ctx context.Context, groupID *int64, key string, account *Account, replaceable []int64, usage *ClaudeUsage, overflow, force bool) error {
	return s.commitSticky(ctx, groupID, key, account, replaceable, usage, overflow, force, nil)
}

// BindSelectionAfterForward commits in the namespace and against the Max
// account actually observed by this selection, even if ingress lookup failed.
func (s *GatewayService) BindSelectionAfterForward(ctx context.Context, sel *AccountSelectionResult, key string, initial int64, attempted []int64, usage *ClaudeUsage, overflow bool) error {
	if sel == nil || sel.Account == nil || sel.CrossPoolOverflow {
		return nil
	}
	force := initial == 0 || initial == sel.Account.ID || sel.StandInBackSwitched
	if sel.StandInBackSwitched {
		attempted = []int64{sel.StickyBoundAccountID}
	}
	return s.commitSticky(ctx, sel.StickyGroupID, key, sel.Account, attempted, usage, overflow, force, sel)
}

func (s *GatewayService) commitSticky(ctx context.Context, groupID *int64, key string, account *Account, replaceable []int64, usage *ClaudeUsage, overflow, force bool, sel *AccountSelectionResult) error {
	if s == nil || s.cache == nil || key == "" || account == nil || account.ID <= 0 || stickyBindingSuppressed(ctx, account.ID) {
		return nil
	}
	gid := derefGroupID(groupID)
	if cache, ok := s.cache.(GatewayStickySessionAtomicCache); ok {
		var swapped bool
		bound, err := cache.UpdateStickySession(ctx, gid, key, func(id int64, prev *StickySessionMeta) (*StickySessionMeta, time.Duration) {
			if id != account.ID && (!force || (id != 0 && !slices.Contains(replaceable, id))) {
				return nil, 0
			}
			swapped = sel != nil && sel.StandInBackSwitched && id > 0 && id == sel.StickyBoundAccountID
			if swapped && (prev == nil || sel.standInMeta == nil || *prev != *sel.standInMeta) {
				// Another Max turn completed during the tentative Pro request.
				return nil, 0
			}
			next, ttl := stickyTurn(account, usage, prev, time.Now())
			next.StandIn = account.IsDualPoolEnabled() && account.GetPoolTier() == "MAX" && (overflow || (prev != nil && prev.AccountID == account.ID && prev.StandIn))
			return next, ttl
		})
		if err == nil && bound && swapped && sel.standInReleaseToken != "" {
			return s.releaseStandIn(ctx, sel, key)
		}
		return err
	}
	ttl, _, _ := ResolveEffectiveStickyTTL(account, usage, nil, time.Now())
	if force {
		return s.BindStickySessionUnlessReboundWithTTL(ctx, groupID, key, account.ID, replaceable, ttl)
	}
	if cache, ok := s.cache.(GatewayStickySessionCompareRefreshCache); ok {
		_, err := cache.CompareAndRefreshSessionAccountID(ctx, gid, key, account.ID, ttl)
		return err
	}
	id, err := s.cache.GetSessionAccountID(ctx, gid, key)
	if errors.Is(err, ErrStickySessionNotFound) || (err == nil && id != account.ID) {
		return nil
	}
	if err != nil {
		return err
	}
	return s.cache.RefreshSessionTTL(ctx, gid, key, ttl)
}

func (s *GatewayService) BindThreadStickySessionAfterForward(ctx context.Context, groupID *int64, prevKey, threadKey string, account *Account, usage *ClaudeUsage) error {
	if s == nil || s.cache == nil || threadKey == "" || account == nil || account.ID <= 0 || stickyBindingSuppressed(ctx, account.ID) {
		return nil
	}
	prev, err := s.readStickyMeta(ctx, groupID, prevKey)
	if err != nil {
		return err
	}
	if cache, ok := s.cache.(GatewayStickySessionAtomicCache); ok {
		_, err = cache.UpdateStickySession(ctx, derefGroupID(groupID), threadKey, func(id int64, current *StickySessionMeta) (*StickySessionMeta, time.Duration) {
			if id != 0 && id != account.ID {
				return nil, 0
			}
			source := prev
			if current != nil && current.longCacheDeadline() > prev.longCacheDeadline() {
				source = current
			}
			return stickyTurn(account, usage, source, time.Now())
		})
		return err
	}
	ttl, _, _ := ResolveEffectiveStickyTTL(account, usage, prev, time.Now())
	return s.BindStickySessionUnlessReboundWithTTL(ctx, groupID, threadKey, account.ID, nil, ttl)
}
