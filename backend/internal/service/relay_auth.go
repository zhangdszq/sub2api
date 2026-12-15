package service

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
)

const RelayAuthError = "Relay authentication failed (401)"
const relayAuthHoldKey = "anytoken_relay_auth_hold"

// The optional capability keeps ordinary account repositories independent of
// relay control. A failed compare-and-set must never fall back to SetError.
type relayAuthStore interface {
	HoldRelayAuth(context.Context, *Account, string) (bool, error)
	RecordRelayProbe(context.Context, *Account, RelayAuthCheck, bool) (string, bool, error)
	RecoverRelayAuth(context.Context, *Account, RelayAuthCheck) (bool, error)
}

func managedRelay(a *Account) bool {
	return a != nil && a.ID > 0 && a.Type == AccountTypeAPIKey &&
		strings.TrimSpace(a.GetExtraString("anytoken_relay_node_code")) != "" &&
		strings.TrimSpace(a.GetExtraString("anytoken_cluster_code")) != "" &&
		strings.TrimSpace(a.GetCredential("api_key")) != "" &&
		strings.TrimSpace(a.GetCredential("base_url")) != ""
}

func (s *RateLimitService) holdRelayAuth(ctx context.Context, a *Account) {
	store, ok := s.accountRepo.(relayAuthStore)
	if !ok {
		slog.Error("relay_auth_storage_unavailable", "relay", a.ID)
		return
	}
	event := uuid.NewString()
	applied, err := store.HoldRelayAuth(ctx, a, event)
	if err != nil {
		slog.Error("relay_auth_hold_failed", "relay", a.ID)
		return
	}
	if applied {
		// The durable block is in the scheduler snapshot. Never leave a
		// permanent process-local block behind on a different gateway replica.
		s.notifyAccountSchedulingBlocked(a, time.Now().Add(15*time.Second), "relay_auth")
		slog.Warn("relay_auth_held", "relay", a.ID, "event", event, "node", a.GetExtraString("anytoken_relay_node_code"),
			"pool", a.GetExtraString("anytoken_cluster_code"))
	}
}

// KeyProof binds a regional administrator's key lookup to the saved ingress
// credential without putting the key itself into an administrative request.
type RelayAuthCheck struct {
	EventID    string `json:"event_id" binding:"required,uuid4"`
	Node       string `json:"node" binding:"required"`
	Pool       string `json:"pool" binding:"required"`
	BaseURL    string `json:"base_url" binding:"required"`
	GroupID    int64  `json:"group_id" binding:"gt=0"`
	KeyID      int64  `json:"key_id" binding:"gt=0"`
	KeyProof   string `json:"key_proof" binding:"required,len=64"`
	ObservedMS int64  `json:"observed_ms" binding:"gt=0"`
	ProbeID    string `json:"probe_id" binding:"omitempty,uuid4"`
}

type RelayAuthResult struct {
	State   string `json:"state"`
	ProbeID string `json:"probe_id,omitempty"`
}

func (q RelayAuthCheck) Scope() string {
	return fmt.Sprintf("%d/%d", q.GroupID, q.KeyID)
}

func (q RelayAuthCheck) eligible(a *Account, now time.Time) bool {
	if !managedRelay(a) || a.Status != StatusError || a.Schedulable || a.ErrorMessage != RelayAuthError ||
		q.Node != a.GetExtraString("anytoken_relay_node_code") || q.Pool != a.GetExtraString("anytoken_cluster_code") ||
		q.BaseURL != strings.TrimRight(strings.TrimSpace(a.GetCredential("base_url")), "/") ||
		q.ObservedMS < now.Add(-15*time.Second).UnixMilli() || q.ObservedMS > now.Add(2*time.Second).UnixMilli() {
		return false
	}
	hold, ok := a.Extra[relayAuthHoldKey].(map[string]any)
	if !ok || hold["event_id"] != q.EventID || hold["reason"] != "relay_401" || hold["manual_only"] != false ||
		hold["was_schedulable"] != true || a.Extra["anytoken_capacity_paused"] == true {
		return false
	}
	digest := sha256.Sum256([]byte(q.EventID + ":" + a.GetCredential("api_key")))
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(digest[:])), []byte(q.KeyProof)) != 1 {
		return false
	}
	// Reuse normal quota, expiry, overload and temporary scheduling guards.
	candidate := *a
	candidate.Status, candidate.Schedulable = StatusActive, true
	return candidate.RelayMemberReady(now)
}

// RelayMemberReady is conservative across models. Do not restore a whole
// route based only on a partially blocked or unverified member.
func (a *Account) RelayMemberReady(now time.Time) bool {
	if a == nil || !a.IsSchedulable() {
		return false
	}
	if raw := a.Extra[modelRateLimitsKey]; raw != nil {
		limits, ok := raw.(map[string]any)
		if !ok {
			return false
		}
		for model := range limits {
			if reset := a.modelRateLimitResetAt(model); reset == nil || reset.After(now) {
				return false
			}
		}
	}
	return true
}

// A check performs a real models GET using the stored key, URL and proxy.
// Commit accepts only the fresh, one-use proof of two successful checks.
// No arbitrary target from the caller is ever contacted.
func (s *AccountTestService) CheckRelayAuth(ctx context.Context, id int64, q RelayAuthCheck) (RelayAuthResult, error) {
	store, ok := s.accountRepo.(relayAuthStore)
	if !ok {
		return RelayAuthResult{}, errors.New("relay auth storage unavailable")
	}
	a, err := s.accountRepo.GetByID(ctx, id)
	if err != nil {
		return RelayAuthResult{}, err
	}
	blocked := RelayAuthResult{State: "blocked"}
	if !q.eligible(a, time.Now()) {
		return blocked, nil
	}
	if q.ProbeID != "" {
		applied, err := store.RecoverRelayAuth(ctx, a, q)
		if err != nil || !applied {
			return blocked, err
		}
		slog.Info("relay_auth_recovered", "relay", id, "event", q.EventID, "node", q.Node, "pool", q.Pool)
		return RelayAuthResult{State: "recovered"}, nil
	}
	limit, probeErr := s.ProbeRelayModels(ctx, a)
	healthy := probeErr == nil && limit != nil && q.eligible(a, time.Now())
	// A timeout must invalidate earlier samples, even if the HTTP caller left.
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	proof, applied, err := store.RecordRelayProbe(saveCtx, a, q, healthy && ctx.Err() == nil)
	if err != nil || !applied || !healthy || ctx.Err() != nil {
		return blocked, err
	}
	if proof == "" {
		return RelayAuthResult{State: "observing"}, nil
	}
	return RelayAuthResult{State: "verified", ProbeID: proof}, nil
}
