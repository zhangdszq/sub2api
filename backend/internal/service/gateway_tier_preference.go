package service

import (
	"context"
	"fmt"
	"strings"

	"github.com/Wei-Shaw/sub2api/internal/pkg/claude"
	"github.com/Wei-Shaw/sub2api/internal/pkg/requestmodel"
)

type authenticatedTierRestrictionsKey struct{}

// withAuthenticatedTierRestrictions preserves the authenticated group policy
// when routing falls back to another group; only trusted server code sets it.
func withAuthenticatedTierRestrictions(ctx context.Context, group *Group) context.Context {
	if ctx == nil || group == nil || len(group.ModelTierRestrictions) == 0 {
		return ctx
	}
	rules := make(map[string]string, len(group.ModelTierRestrictions))
	for k, v := range group.ModelTierRestrictions {
		rules[k] = v
	}
	return context.WithValue(ctx, authenticatedTierRestrictionsKey{}, rules)
}

// requiredTier returns a configured strict tier. Exact model names take
// precedence over the most-specific trailing-wildcard rule.
func requiredTier(group *Group, model string) string {
	if group == nil || model == "" {
		return ""
	}
	tier, exact := group.ModelTierRestrictions[model]
	matched := exact
	if !exact {
		best := -1
		for pattern, value := range group.ModelTierRestrictions {
			if strings.HasSuffix(pattern, "*") && strings.HasPrefix(model, strings.TrimSuffix(pattern, "*")) && len(pattern) > best {
				tier, best, matched = value, len(pattern), true
			}
		}
	}
	if !matched {
		return ""
	}
	if tier != "MAX_ONLY" {
		return "INVALID"
	}
	return "MAX"
}

type tierMappedModelKey struct{}
type tierAdvisorModelsKey struct{}

// WithTierRoutingAdvisors carries Fable advisor models through scheduling,
// group fallback and the last authoritative check before forwarding.
func WithTierRoutingAdvisors(ctx context.Context, body []byte) context.Context {
	if ctx == nil {
		return ctx
	}
	if models := requestmodel.FableAdvisorModels(body); len(models) != 0 {
		for _, raw := range models {
			if canonical := canonicalAnthropicCreditModel(raw); canonical != raw {
				models = append(models, canonical)
			}
		}
		return context.WithValue(ctx, tierAdvisorModelsKey{}, models)
	}
	return ctx
}

// WithTierRoutingMappedModel is set by server-side channel resolution, never
// from an unverified header.
func WithTierRoutingMappedModel(ctx context.Context, model string) context.Context {
	if ctx == nil || model == "" {
		return ctx
	}
	return context.WithValue(ctx, tierMappedModelKey{}, model)
}
func requiredTierForRequest(ctx context.Context, group *Group, model string) string {
	if group == nil || len(group.ModelTierRestrictions) == 0 {
		return ""
	}
	var mapped string
	var advisors []string
	if ctx != nil {
		mapped, _ = ctx.Value(tierMappedModelKey{}).(string)
		advisors, _ = ctx.Value(tierAdvisorModelsKey{}).([]string)
	}
	tier := ""
	for _, candidates := range [][]string{{model, claude.NormalizeModelID(model), mapped, claude.NormalizeModelID(mapped)}, advisors} {
		for _, candidate := range candidates {
			if candidate == "" {
				continue
			}
			value := requiredTier(group, candidate)
			if value == "INVALID" {
				return value
			}
			if value != "" {
				tier = value
			}
		}
	}
	return tier
}

// requiredTierRoute can narrow an explicit route, never widen it. The account
// list is already restricted to the authenticated group by the scheduler.
func requiredTierRoute(ctx context.Context, group *Group, model string, accounts []Account, explicit []int64, explicitStrict bool) ([]int64, bool) {
	tier := requiredTierForRequest(ctx, group, model)
	if ctx != nil {
		if rules, ok := ctx.Value(authenticatedTierRestrictionsKey{}).(map[string]string); ok {
			originalTier := requiredTierForRequest(ctx, &Group{ModelTierRestrictions: rules}, model)
			if originalTier == "INVALID" || tier == "INVALID" {
				tier = "INVALID"
			} else if originalTier != "" {
				tier = originalTier
			}
		}
	}
	if tier == "" {
		return explicit, explicitStrict
	}
	allowed := accountIDSet(explicit)
	var ids []int64
	for i := range accounts {
		if tier != "MAX" || !isStrictTierEligible(&accounts[i]) {
			continue
		}
		if len(explicit) > 0 {
			if _, ok := allowed[accounts[i].ID]; !ok {
				continue
			}
		}
		if explicitStrict && len(explicit) == 0 {
			continue
		}
		ids = append(ids, accounts[i].ID)
	}
	return ids, true
}

func requiredTierFromAuthenticatedContext(ctx context.Context, model string) bool {
	if ctx == nil {
		return false
	}
	rules, ok := ctx.Value(authenticatedTierRestrictionsKey{}).(map[string]string)
	return ok && requiredTierForRequest(ctx, &Group{ModelTierRestrictions: rules}, model) != ""
}

// Strict account-tier decisions must not rely on an API-key relay: the remote
// scheduler has no authenticated MAX_ONLY assertion for the original group.
func isStrictTierEligible(account *Account) bool {
	return account != nil && account.Platform == PlatformAnthropic && account.GetPoolTier() == "MAX" && account.IsOAuth() && !account.IsCustomBaseURLEnabled()
}

// Candidate-specific mappings may resolve an otherwise unrestricted client
// model to a restricted upstream model. Filter those candidates before any
// sticky or capacity selection, and recheck the hydrated account as well.
func tierRejectsCandidate(ctx context.Context, group *Group, model string, account *Account) bool {
	if account == nil {
		return true
	}
	inputs := []string{model}
	if ctx != nil {
		if channelModel, ok := ctx.Value(tierMappedModelKey{}).(string); ok && channelModel != "" && channelModel != model {
			inputs = append(inputs, channelModel)
		}
	}
	for _, input := range inputs {
		mappedModels := []string{input}
		if account.Platform == PlatformAntigravity {
			// The Antigravity forwarder resolves thinking variants after account
			// selection. Consider every possible variant so an unknown thinking
			// level cannot turn an apparently harmless alias into Fable.
			for _, level := range []string{"", "low", "medium", "high"} {
				mappedModels = append(mappedModels, resolveAntigravityTarget(account, input, level))
			}
		} else if account.Platform != PlatformAnthropic || account.Type == AccountTypeAPIKey || account.Type == AccountTypeServiceAccount {
			mappedModels = append(mappedModels, account.GetMappedModel(input))
		}
		for _, mapped := range mappedModels {
			tier := requiredTierForRequest(ctx, group, mapped)
			if ctx != nil {
				if rules, ok := ctx.Value(authenticatedTierRestrictionsKey{}).(map[string]string); ok {
					original := requiredTierForRequest(ctx, &Group{ModelTierRestrictions: rules}, mapped)
					if original == "INVALID" || tier == "INVALID" {
						return true
					}
					if original != "" {
						tier = original
					}
				}
			}
			if tier != "" && (tier != "MAX" || !isStrictTierEligible(account)) {
				return true
			}
		}
	}
	return false
}

func hasTierRules(ctx context.Context, group *Group) bool {
	if group != nil && len(group.ModelTierRestrictions) > 0 {
		return true
	}
	if ctx == nil {
		return false
	}
	rules, _ := ctx.Value(authenticatedTierRestrictionsKey{}).(map[string]string)
	return len(rules) > 0
}

type strictTierAdmissionKey struct{}

func withStrictTierAdmission(ctx context.Context) context.Context {
	return context.WithValue(ctx, strictTierAdmissionKey{}, true)
}
func strictTierAdmission(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(strictTierAdmissionKey{}).(bool)
	return v
}

// A closure is installed only by authentication and uses the repository,
// rather than the key authentication snapshot, for the original group.
type authenticatedTierLookupKey struct{}
type authenticatedTierResolvedKey struct{}
type authoritativeTierGroupIDKey struct{}
type authoritativeTierLookup func(context.Context) (*Group, error)
type selectedTierGroupKey struct{}
type selectedTierGroup struct{ id *int64 }
type tierGroupLookupKey struct{}
type tierGroupLookup func(context.Context, int64) (*Group, error)

// WithTierSelectedGroup records the effective server-selected group, never a client header.
func WithTierSelectedGroup(ctx context.Context, groupID *int64) context.Context {
	if ctx == nil {
		return ctx
	}
	var copyID *int64
	if groupID != nil {
		value := *groupID
		copyID = &value
	}
	return context.WithValue(ctx, selectedTierGroupKey{}, selectedTierGroup{id: copyID})
}

type authoritativeTierKeyReader interface {
	GetAuthoritativeTierGroup(context.Context, int64, int64, string, *int64) (*Group, error)
}

func (s *APIKeyService) WithAuthoritativeTierPolicyLookup(ctx context.Context, key *APIKey) context.Context {
	if ctx == nil || key == nil {
		return ctx
	}
	var groupID *int64
	if key.GroupID != nil {
		id := *key.GroupID
		groupID = &id
	}
	keyID, ownerID, credential := key.ID, key.UserID, key.Key
	lookup := authoritativeTierLookup(func(ctx context.Context) (*Group, error) {
		if s == nil || s.apiKeyRepo == nil {
			return nil, fmt.Errorf("authoritative group source unavailable")
		}
		if reader, ok := s.apiKeyRepo.(authoritativeTierKeyReader); ok {
			return reader.GetAuthoritativeTierGroup(ctx, keyID, ownerID, credential, groupID)
		}
		// Authentication snapshots may predate a key rebind, disable or rotation.
		// Never trust the old group to decide which strict policy applies.
		current, err := s.apiKeyRepo.GetByID(ctx, keyID)
		if err != nil {
			return nil, fmt.Errorf("authoritative key source unavailable: %w", err)
		}
		if current == nil || current.ID != keyID || current.UserID != ownerID ||
			(current.GroupID == nil) != (groupID == nil) ||
			(groupID != nil && *current.GroupID != *groupID) || !current.IsActive() ||
			current.Key != credential {
			return nil, fmt.Errorf("authenticated key changed during tier policy resolution")
		}
		if groupID == nil {
			return &Group{}, nil
		}
		if current.Group == nil || current.Group.ID != *groupID {
			return nil, fmt.Errorf("authoritative key group unavailable")
		}
		return current.Group, nil
	})
	ctx = context.WithValue(ctx, authenticatedTierLookupKey{}, lookup)
	return context.WithValue(ctx, tierGroupLookupKey{}, tierGroupLookup(func(ctx context.Context, id int64) (*Group, error) {
		if s == nil || s.groupRepo == nil {
			return nil, fmt.Errorf("authoritative destination group unavailable")
		}
		return s.groupRepo.GetByIDLite(ctx, id)
	}))
}
func resolveAuthenticatedTierPolicy(ctx context.Context) (context.Context, error) {
	if ctx == nil {
		return ctx, fmt.Errorf("tier policy context unavailable")
	}
	if ok, _ := ctx.Value(authenticatedTierResolvedKey{}).(bool); ok {
		return ctx, nil
	}
	lookup, ok := ctx.Value(authenticatedTierLookupKey{}).(authoritativeTierLookup)
	if !ok {
		return ctx, nil
	}
	group, err := lookup(ctx)
	if err != nil {
		return ctx, fmt.Errorf("authoritative group tier policy unavailable: %w", err)
	}
	if group == nil {
		return ctx, fmt.Errorf("authoritative group tier policy missing")
	}
	rules := make(map[string]string, len(group.ModelTierRestrictions))
	for k, v := range group.ModelTierRestrictions {
		rules[k] = v
	}
	ctx = context.WithValue(ctx, authenticatedTierRestrictionsKey{}, rules)
	ctx = context.WithValue(ctx, authoritativeTierGroupIDKey{}, group.ID)
	return context.WithValue(ctx, authenticatedTierResolvedKey{}, true), nil
}

// A resolved group in the scheduling cache can predate an admin policy edit.
// Refresh only tier rules, leaving existing routing and accounting fields intact.
func (s *GatewayService) refreshTierRules(ctx context.Context, group *Group) (*Group, error) {
	if group == nil {
		return nil, nil
	}
	if ok, _ := ctx.Value(authenticatedTierResolvedKey{}).(bool); !ok {
		return group, nil
	}
	fresh := *group
	if id, _ := ctx.Value(authoritativeTierGroupIDKey{}).(int64); id == group.ID {
		fresh.ModelTierRestrictions, _ = ctx.Value(authenticatedTierRestrictionsKey{}).(map[string]string)
		return &fresh, nil
	}
	if s == nil || s.groupRepo == nil {
		return nil, fmt.Errorf("authoritative destination group unavailable")
	}
	actual, err := s.groupRepo.GetByIDLite(ctx, group.ID)
	if err != nil || actual == nil || actual.ModelTierRestrictions == nil {
		return nil, fmt.Errorf("authoritative destination group unavailable")
	}
	fresh.ModelTierRestrictions = actual.ModelTierRestrictions
	return &fresh, nil
}

// verifyFinalTierPolicy is the last barrier before forwarding. Account and
// channel aliases can resolve only after selection; never let an alias send a
// restricted model through an ineligible account. It intentionally rejects
// rather than silently retrying a different account.
// VerifyFinalTierPolicy checks current source/destination restrictions before upstream dispatch.
func (s *GatewayService) VerifyFinalTierPolicy(ctx context.Context, account *Account, upstreamModel string) error {
	return s.verifyFinalTierPolicy(ctx, account, upstreamModel)
}

func (s *GatewayService) verifyFinalTierPolicy(ctx context.Context, account *Account, upstreamModel string) error {
	// Revalidate immediately before dispatch: a group rule or key binding can
	// change after scheduling, and a previously resolved context is not a fence.
	if ctx != nil {
		if _, ok := ctx.Value(authenticatedTierLookupKey{}).(authoritativeTierLookup); ok {
			ctx = context.WithValue(ctx, authenticatedTierResolvedKey{}, false)
		}
	}
	ctx, err := resolveAuthenticatedTierPolicy(ctx)
	if err != nil {
		return err
	}
	tier := ""
	if requiredTierFromAuthenticatedContext(ctx, upstreamModel) {
		tier = requiredTierForRequest(ctx, &Group{ModelTierRestrictions: ctx.Value(authenticatedTierRestrictionsKey{}).(map[string]string)}, upstreamModel)
	}
	if _, authenticated := ctx.Value(authenticatedTierLookupKey{}).(authoritativeTierLookup); authenticated {
		selected, known := ctx.Value(selectedTierGroupKey{}).(selectedTierGroup)
		if !known {
			return fmt.Errorf("selected group unavailable")
		}
		source, _ := ctx.Value(authoritativeTierGroupIDKey{}).(int64)
		if selected.id == nil {
			if source > 0 {
				return fmt.Errorf("selected group unavailable")
			}
		} else if *selected.id != source {
			lookup, ok := ctx.Value(tierGroupLookupKey{}).(tierGroupLookup)
			if !ok {
				return fmt.Errorf("destination group source unavailable")
			}
			group, err := lookup(ctx, *selected.id)
			if err != nil || group == nil || group.ModelTierRestrictions == nil {
				return fmt.Errorf("destination group policy unavailable")
			}
			target := requiredTierForRequest(ctx, group, upstreamModel)
			if target == "INVALID" || tier == "INVALID" {
				tier = "INVALID"
			} else if target != "" {
				tier = target
			}
		}
	}
	if tier == "" {
		return nil
	}
	if tier != "MAX" || !isStrictTierEligible(account) {
		return fmt.Errorf("account does not satisfy strict tier policy")
	}
	if s == nil || s.accountRepo == nil {
		return fmt.Errorf("authoritative account source unavailable")
	}
	fresh, err := s.accountRepo.GetByID(ctx, account.ID)
	if err != nil {
		return fmt.Errorf("authoritative account source unavailable: %w", err)
	}
	if !isStrictTierEligible(fresh) {
		return fmt.Errorf("account does not satisfy strict tier policy")
	}
	return nil
}
