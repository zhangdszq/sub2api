//go:build unit

package service

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/pkg/typesafe"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

type tierPolicyKeyRepo struct {
	APIKeyRepository
	current *APIKey
	err     error
}

func (r *tierPolicyKeyRepo) GetByID(context.Context, int64) (*APIKey, error) { return r.current, r.err }

func TestAuthoritativeTierPolicyRejectsKeyRebindAndRotation(t *testing.T) {
	id, newID := int64(48), int64(49)
	cached := &APIKey{ID: 4, UserID: 2, Key: "test-key", GroupID: &id, Status: StatusActive, Group: &Group{ID: id, Platform: PlatformAnthropic}}
	fresh := *cached
	fresh.Group = &Group{ID: id, ModelTierRestrictions: map[string]string{"claude-fable-5-2": "MAX_ONLY"}}
	repo := &tierPolicyKeyRepo{current: &fresh}
	groups := &mockGroupRepoForGateway{groups: map[int64]*Group{id: {ID: id, ModelTierRestrictions: map[string]string{"claude-fable-5-2": "MAX_ONLY"}}}}
	svc := &APIKeyService{apiKeyRepo: repo, groupRepo: groups}
	ctx := svc.WithAuthoritativeTierPolicyLookup(context.Background(), cached)
	resolved, err := resolveAuthenticatedTierPolicy(ctx)
	require.NoError(t, err)
	require.True(t, requiredTierFromAuthenticatedContext(resolved, "claude-fable-5-2"))
	fresh.GroupID = &newID
	_, err = resolveAuthenticatedTierPolicy(ctx)
	require.Error(t, err)
	fresh.GroupID = &id
	fresh.Key = "rotated-key"
	_, err = resolveAuthenticatedTierPolicy(ctx)
	require.Error(t, err)
	fresh.Key = cached.Key
	fresh.Status = StatusAPIKeyDisabled
	_, err = resolveAuthenticatedTierPolicy(ctx)
	require.Error(t, err)
}

func TestFinalTierPolicyBlocksProAccountAlias(t *testing.T) {
	group := &Group{ModelTierRestrictions: map[string]string{"claude-fable-5-2": "MAX_ONLY"}}
	ctx := withAuthenticatedTierRestrictions(context.Background(), group)
	account := &Account{ID: 13, Platform: PlatformAnthropic, Type: AccountTypeAPIKey, Extra: map[string]any{"anytoken_pool_tier": "PRO"}, Credentials: map[string]any{"model_mapping": map[string]any{"alias": "claude-fable-5-2"}}}
	upstream := &anthropicHTTPUpstreamRecorder{}
	svc := &GatewayService{httpUpstream: upstream}
	for _, count := range []bool{false, true} {
		t.Run(map[bool]string{false: "messages", true: "count"}[count], func(t *testing.T) {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil).WithContext(ctx)
			parsed, err := ParseGatewayRequest(NewRequestBodyRef([]byte(`{"model":"alias","max_tokens":8,"messages":[{"role":"user","content":"hi"}]}`)), PlatformAnthropic)
			require.NoError(t, err)
			if count {
				err = svc.ForwardCountTokens(ctx, c, account, parsed)
			} else {
				_, err = svc.Forward(ctx, c, account, parsed)
			}
			require.Error(t, err)
			require.Equal(t, http.StatusServiceUnavailable, w.Code)
			require.Empty(t, upstream.lastBody)
		})
	}
}

func TestAntigravityMappedAliasCannotSatisfyClaudeMaxRestriction(t *testing.T) {
	group := &Group{ModelTierRestrictions: map[string]string{"claude-fable-5-2": "MAX_ONLY"}}
	for _, tier := range []string{"PRO", "MAX"} {
		account := &Account{Platform: PlatformAntigravity, Type: AccountTypeOAuth, Extra: map[string]any{"anytoken_pool_tier": tier, "mixed_scheduling": true}, Credentials: map[string]any{"model_mapping": map[string]any{"alias": "claude-fable-5-2"}}}
		require.True(t, tierRejectsCandidate(context.Background(), group, "alias", account), tier)
	}
}

func TestFinalTierPolicyRefreshesAfterSelection(t *testing.T) {
	rules := map[string]string{}
	lookup := authoritativeTierLookup(func(context.Context) (*Group, error) {
		return &Group{ID: 1, ModelTierRestrictions: rules}, nil
	})
	ctx := context.WithValue(context.Background(), authenticatedTierLookupKey{}, lookup)
	selected, err := resolveAuthenticatedTierPolicy(ctx)
	require.NoError(t, err)
	selectedGroup := int64(1)
	selected = WithTierSelectedGroup(selected, &selectedGroup)
	account := &Account{ID: 13, Platform: PlatformAntigravity, Type: AccountTypeOAuth, Extra: map[string]any{"anytoken_pool_tier": "PRO"}}
	rules = map[string]string{"claude-fable-5-2": "MAX_ONLY"}
	require.Error(t, (&GatewayService{}).verifyFinalTierPolicy(selected, account, "claude-fable-5-2"))
	require.NoError(t, (&GatewayService{}).verifyFinalTierPolicy(selected, account, "claude-opus-5-5"))
}

func TestAntigravityForwardRejectsNewStrictRuleAfterSelection(t *testing.T) {
	rules := map[string]string{}
	lookup := authoritativeTierLookup(func(context.Context) (*Group, error) {
		return &Group{ID: 1, ModelTierRestrictions: rules}, nil
	})
	ctx := context.WithValue(context.Background(), authenticatedTierLookupKey{}, lookup)
	selected, err := resolveAuthenticatedTierPolicy(ctx)
	require.NoError(t, err)
	selectedGroup := int64(1)
	selected = WithTierSelectedGroup(selected, &selectedGroup)
	account := &Account{ID: 13, Platform: PlatformAntigravity, Type: AccountTypeOAuth, Extra: map[string]any{"anytoken_pool_tier": "PRO"}, Credentials: map[string]any{"model_mapping": map[string]any{"alias": "claude-fable-5-2"}}}
	rules = map[string]string{"claude-fable-5-2": "MAX_ONLY"}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil).WithContext(selected)
	_, err = (&AntigravityGatewayService{}).Forward(selected, c, account, []byte(`{"model":"alias","max_tokens":8,"messages":[{"role":"user","content":"hi"}]}`), false)
	require.Error(t, err)
	require.Equal(t, http.StatusServiceUnavailable, w.Code)
}

func TestFinalTierPolicyRefreshesFallbackGroupAfterSelection(t *testing.T) {
	ctx := context.WithValue(context.Background(), authenticatedTierLookupKey{}, authoritativeTierLookup(func(context.Context) (*Group, error) {
		return &Group{ID: 1, ModelTierRestrictions: map[string]string{}}, nil
	}))
	rules := map[string]string{}
	ctx = context.WithValue(ctx, tierGroupLookupKey{}, tierGroupLookup(func(_ context.Context, id int64) (*Group, error) {
		return &Group{ID: id, ModelTierRestrictions: rules}, nil
	}))
	groupID := int64(2)
	ctx = WithTierSelectedGroup(ctx, &groupID)
	account := &Account{ID: 13, Platform: PlatformAntigravity, Type: AccountTypeOAuth, Extra: map[string]any{"anytoken_pool_tier": "PRO"}}
	svc := &GatewayService{}
	require.NoError(t, svc.verifyFinalTierPolicy(ctx, account, "claude-fable-5-2"))
	rules = map[string]string{"claude-fable-5-2": "MAX_ONLY"}
	require.Error(t, svc.verifyFinalTierPolicy(ctx, account, "claude-fable-5-2"))
	rules = nil
	require.Error(t, svc.verifyFinalTierPolicy(ctx, account, "claude-fable-5-2"), "missing destination policy must fail closed")
}

func TestSystemOneRejectsMappedFableAfterRuleChange(t *testing.T) {
	rules := map[string]string{}
	ctx := context.WithValue(context.Background(), authenticatedTierLookupKey{}, authoritativeTierLookup(func(context.Context) (*Group, error) {
		return &Group{ID: 1, ModelTierRestrictions: rules}, nil
	}))
	selected, err := resolveAuthenticatedTierPolicy(ctx)
	require.NoError(t, err)
	groupID := int64(1)
	selected = WithTierSelectedGroup(selected, &groupID)
	rules = map[string]string{"claude-fable-5-2": "MAX_ONLY"}
	called := false
	svc := newSystemOneTestService(&systemOneHTTPUpstream{do: func(*http.Request) (*http.Response, error) { called = true; return nil, nil }})
	account := &Account{ID: 13, Platform: PlatformTypeSafe, Type: AccountTypeAPIKey, Credentials: map[string]any{"api_key": "unit", "base_url": "http://localhost:1234", "model_mapping": map[string]any{typesafe.JevLatestModel: "claude-fable-5-2"}}}
	_, err = svc.ForwardSystemOne(selected, newSystemOneTestContext(), account, []byte(`{}`))
	require.Error(t, err)
	require.False(t, called, "restricted mapped model must not reach upstream")
}

func TestAntigravityThinkingVariantCannotEscapeTierRestriction(t *testing.T) {
	group := &Group{ModelTierRestrictions: map[string]string{"claude-fable-5-2": "MAX_ONLY"}}
	account := &Account{Platform: PlatformAntigravity, Type: AccountTypeOAuth, Extra: map[string]any{"anytoken_pool_tier": "PRO", "mixed_scheduling": true}, Credentials: map[string]any{"model_mapping": map[string]any{"gemini-3.8-flash": "gemini-3.8-flash", "gemini-3.8-flash-high": "claude-fable-5-2"}}}
	require.Equal(t, "claude-fable-5-2", resolveAntigravityTarget(account, "gemini-3.8-flash", "high"))
	require.True(t, tierRejectsCandidate(context.Background(), group, "gemini-3.8-flash", account))
}

func TestAntigravityVariantRestrictionIsConservative(t *testing.T) {
	group := &Group{ModelTierRestrictions: map[string]string{"claude-fable-5-2": "MAX_ONLY"}}
	account := &Account{Platform: PlatformAntigravity, Type: AccountTypeOAuth, Extra: map[string]any{"anytoken_pool_tier": "PRO"}, Credentials: map[string]any{"model_mapping": map[string]any{"gemini-3.8-flash": "gemini-3.8-flash", "gemini-3.8-flash-low": "gemini-low", "gemini-3.8-flash-high": "claude-fable-5-2"}}}
	require.Equal(t, "gemini-low", resolveAntigravityTarget(account, "gemini-3.8-flash", "low"))
	// The current selection context does not carry a verified thinking level;
	// reject this candidate because another possible variant is restricted.
	require.True(t, tierRejectsCandidate(context.Background(), group, "gemini-3.8-flash", account))
}

func TestChannelThenAccountAliasCannotEscapeTierRestriction(t *testing.T) {
	group := &Group{ModelTierRestrictions: map[string]string{"claude-fable-5-2": "MAX_ONLY"}}
	ctx := WithTierRoutingMappedModel(context.Background(), "alias2")
	for _, test := range []struct{ platform, kind string }{
		{PlatformAntigravity, AccountTypeOAuth}, {PlatformGemini, AccountTypeAPIKey}, {PlatformGemini, AccountTypeServiceAccount},
	} {
		a := &Account{Platform: test.platform, Type: test.kind, Extra: map[string]any{"anytoken_pool_tier": "PRO"}, Credentials: map[string]any{"model_mapping": map[string]any{"alias": "harmless-model", "alias2": "claude-fable-5-2"}}}
		require.True(t, tierRejectsCandidate(ctx, group, "alias", a), "%s/%s", test.platform, test.kind)
	}
}

func TestRefreshTierRulesRejectsStaleSourceAndFallbackSnapshot(t *testing.T) {
	source := &Group{ID: 1, ModelTierRestrictions: map[string]string{"claude-fable-5-2": "MAX_ONLY"}}
	fallback := &Group{ID: 2}
	ctx := context.WithValue(context.Background(), authenticatedTierResolvedKey{}, true)
	ctx = context.WithValue(ctx, authoritativeTierGroupIDKey{}, int64(1))
	ctx = context.WithValue(ctx, authenticatedTierRestrictionsKey{}, map[string]string{})
	svc := &GatewayService{groupRepo: &mockGroupRepoForGateway{groups: map[int64]*Group{2: {ID: 2, ModelTierRestrictions: map[string]string{"claude-fable-5-2": "MAX_ONLY"}}}}}
	freshSource, err := svc.refreshTierRules(ctx, source)
	require.NoError(t, err)
	require.Empty(t, freshSource.ModelTierRestrictions, "a removed rule cannot be revived by a stale source snapshot")
	freshFallback, err := svc.refreshTierRules(ctx, fallback)
	require.NoError(t, err)
	require.Equal(t, "MAX", requiredTier(freshFallback, "claude-fable-5-2"))
	delete(svc.groupRepo.(*mockGroupRepoForGateway).groups, 2)
	_, err = svc.refreshTierRules(ctx, fallback)
	require.Error(t, err, "destination lookup failure must not silently remove restrictions")
}

func TestRequiredTierRouteMatchingAndExplicitIsolation(t *testing.T) {
	group := &Group{ModelTierRestrictions: map[string]string{"claude-fable-5-2*": "MAX_ONLY"}}
	accounts := []Account{{ID: 1, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Extra: map[string]any{"anytoken_pool_tier": "PRO"}}, {ID: 2, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Extra: map[string]any{"anytoken_pool_tier": "MAX"}}}
	got, strict := requiredTierRoute(context.Background(), group, "claude-fable-5-2", accounts, nil, false)
	require.Equal(t, []int64{2}, got)
	require.True(t, strict)
	got, strict = requiredTierRoute(context.Background(), group, "claude-fable-5-2-20261201", accounts, nil, false)
	require.Equal(t, []int64{2}, got)
	require.True(t, strict)
	got, strict = requiredTierRoute(context.Background(), group, "claude-opus-5-5", accounts, nil, false)
	require.Nil(t, got)
	require.False(t, strict)
	got, strict = requiredTierRoute(context.Background(), group, "claude-fable-5-2", accounts, []int64{1}, false)
	require.Empty(t, got)
	require.True(t, strict)
	got, strict = requiredTierRoute(context.Background(), group, "claude-fable-5-2", accounts, []int64{1, 2}, true)
	require.Equal(t, []int64{2}, got)
	require.True(t, strict)
	accounts = append(accounts, Account{ID: 3, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Extra: map[string]any{"anytoken_pool_tier": "MAX"}})
	got, strict = requiredTierRoute(context.Background(), group, "claude-fable-5-2", accounts, nil, false)
	require.Equal(t, []int64{2, 3}, got)
	require.True(t, strict)
}

func TestLegacyTierRestrictionAndFallback(t *testing.T) {
	groupID := int64(12)
	group := &Group{ID: groupID, Platform: PlatformAnthropic, Status: StatusActive, Hydrated: true, ModelTierRestrictions: map[string]string{"claude-fable-5-2*": "MAX_ONLY"}}
	repo := &mockAccountRepoForPlatform{accounts: []Account{
		{ID: 1, Platform: PlatformAnthropic, Priority: 10, Status: StatusActive, Schedulable: true, Type: AccountTypeOAuth, Extra: map[string]any{"anytoken_pool_tier": "PRO"}},
		{ID: 2, Platform: PlatformAnthropic, Priority: 80, Status: StatusActive, Schedulable: true, Type: AccountTypeOAuth, Extra: map[string]any{"anytoken_pool_tier": "MAX"}},
	}, accountsByID: map[int64]*Account{}}
	for i := range repo.accounts {
		repo.accountsByID[repo.accounts[i].ID] = &repo.accounts[i]
	}
	cache := &mockGatewayCacheForPlatform{sessionBindings: map[string]int64{"sess": 1}}
	svc := &GatewayService{accountRepo: repo, cache: cache, cfg: testConfig(), groupRepo: &mockGroupRepoForGateway{groups: map[int64]*Group{groupID: group}}}
	got, err := svc.selectLegacyFromPool(context.Background(), &groupID, "sess", "claude-fable-5-2", nil, PlatformAnthropic, false, nil)
	require.NoError(t, err)
	require.Equal(t, int64(2), got.ID)
	_, err = svc.selectLegacyFromPool(context.Background(), &groupID, "", "claude-fable-5-2", map[int64]struct{}{2: {}}, PlatformAnthropic, false, nil)
	require.ErrorIs(t, err, ErrNoAvailableAccounts)
	got, err = svc.selectLegacyFromPool(context.Background(), &groupID, "", "claude-opus-5-5", nil, PlatformAnthropic, false, nil)
	require.NoError(t, err)
	require.Equal(t, int64(1), got.ID)
}

func TestAuthenticatedTierRestrictionSurvivesOverflowAndGroupFallback(t *testing.T) {
	original := &Group{ModelTierRestrictions: map[string]string{"claude-fable-5-2*": "MAX_ONLY"}}
	key := &APIKey{Group: original}
	ctx := WithAPIKeyOverflowScope(context.Background(), key)
	fallback := &Group{}
	accounts := []Account{{ID: 1, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Extra: map[string]any{"anytoken_pool_tier": "PRO"}}, {ID: 2, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Extra: map[string]any{"anytoken_pool_tier": "MAX"}}}
	got, strict := requiredTierRoute(ctx, fallback, "claude-fable-5-2", accounts, nil, false)
	require.True(t, strict)
	require.Equal(t, []int64{2}, got)
	got, strict = requiredTierRoute(ctx, fallback, "claude-fable-5-2", accounts, []int64{1}, true)
	require.True(t, strict)
	require.Empty(t, got)
	got, strict = requiredTierRoute(ctx, fallback, "claude-opus-5-5", accounts, nil, false)
	require.False(t, strict)
	require.Nil(t, got)
}

func TestLoadAwareTierRestrictionStickyAndNoMax(t *testing.T) {
	group := &Group{ID: 120, Platform: PlatformAnthropic, Status: StatusActive, Hydrated: true, ModelTierRestrictions: map[string]string{"claude-fable-5-2*": "MAX_ONLY"}}
	accounts := []Account{
		{ID: 1, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Priority: 10, Concurrency: 1, Status: StatusActive, Schedulable: true, Extra: map[string]any{"anytoken_pool_tier": "PRO"}},
		{ID: 2, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Priority: 80, Concurrency: 1, Status: StatusActive, Schedulable: true, Extra: map[string]any{"anytoken_pool_tier": "MAX"}},
	}
	svc, cache := newCapacitySchedulingService(accounts, group, map[int64]*AccountLoadInfo{1: {AccountID: 1}, 2: {AccountID: 2}}, nil, nil)
	cache.sessionBindings = map[string]int64{"sess": 1}
	id := group.ID
	sel, err := svc.selectAccountWithLoadAwarenessInGroup(context.Background(), &id, "sess", "claude-fable-5-2", nil, "", 0)
	require.NoError(t, err)
	require.Equal(t, int64(2), sel.Account.ID)
	if sel.ReleaseFunc != nil {
		sel.ReleaseFunc()
	}
	_, err = svc.selectAccountWithLoadAwarenessInGroup(context.Background(), &id, "", "claude-fable-5-2", map[int64]struct{}{2: {}}, "", 0)
	require.ErrorIs(t, err, ErrNoAvailableAccounts)
}

func TestLegacyGroupLookupFailureFailsClosed(t *testing.T) {
	id := int64(999)
	svc := &GatewayService{groupRepo: &mockGroupRepoForGateway{groups: map[int64]*Group{}}, cfg: testConfig()}
	_, err := svc.selectLegacyFromPool(context.Background(), &id, "", "claude-fable-5-2", nil, PlatformAnthropic, false, nil)
	require.Error(t, err)
}

func TestRequiredTierRejectsRelayAndUnknownButAllowsDirectSetupToken(t *testing.T) {
	group := &Group{ModelTierRestrictions: map[string]string{"claude-fable-5-2*": "MAX_ONLY"}}
	accounts := []Account{
		{ID: 1, Type: AccountTypeAPIKey, Extra: map[string]any{"anytoken_pool_tier": "MAX"}},
		{ID: 2, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Extra: map[string]any{}},
		{ID: 3, Platform: PlatformAnthropic, Type: AccountTypeSetupToken, Extra: map[string]any{"anytoken_pool_tier": "MAX"}},
	}
	got, strict := requiredTierRoute(context.Background(), group, "claude-fable-5-2", accounts, nil, false)
	require.True(t, strict)
	require.Equal(t, []int64{3}, got)
	got, strict = requiredTierRoute(context.Background(), group, "claude-fable-5-2", accounts[:2], nil, false)
	require.True(t, strict)
	require.Empty(t, got)
	require.False(t, isStrictTierEligible(&accounts[0]))
	require.False(t, isStrictTierEligible(&accounts[1]))
	require.True(t, isStrictTierEligible(&accounts[2]))
}

func TestRequiredTierFailsClosedOnUnknownPolicyAndCustomRelay(t *testing.T) {
	group := &Group{ModelTierRestrictions: map[string]string{"claude-fable-5-2*": "FUTURE_UNKNOWN"}}
	acc := Account{ID: 1, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Extra: map[string]any{"anytoken_pool_tier": "MAX"}}
	got, strict := requiredTierRoute(context.Background(), group, "claude-fable-5-2", []Account{acc}, nil, false)
	require.True(t, strict)
	require.Empty(t, got)
	group.ModelTierRestrictions["claude-fable-5-2*"] = "MAX_ONLY"
	acc.Extra["custom_base_url_enabled"] = true
	require.False(t, isStrictTierEligible(&acc))
	got, strict = requiredTierRoute(context.Background(), group, "claude-fable-5-2", []Account{acc}, nil, false)
	require.True(t, strict)
	require.Empty(t, got)
}

func TestLegacyTierRestrictionRejectsStaleTierAtAdmission(t *testing.T) {
	id := int64(13)
	group := &Group{ID: id, Platform: PlatformAnthropic, Status: StatusActive, Hydrated: true, ModelTierRestrictions: map[string]string{"claude-fable-5-2*": "MAX_ONLY"}}
	snapshot := Account{ID: 5, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Priority: 1, Status: StatusActive, Schedulable: true, Extra: map[string]any{"anytoken_pool_tier": "MAX"}}
	fresh := snapshot
	fresh.Extra = map[string]any{"anytoken_pool_tier": "PRO"}
	repo := &mockAccountRepoForPlatform{accounts: []Account{snapshot}, accountsByID: map[int64]*Account{5: &fresh}}
	svc := &GatewayService{accountRepo: repo, cfg: testConfig(), groupRepo: &mockGroupRepoForGateway{groups: map[int64]*Group{id: group}}}
	_, err := svc.selectLegacyFromPool(context.Background(), &id, "", "claude-fable-5-2", nil, PlatformAnthropic, false, nil)
	require.ErrorIs(t, err, ErrNoAvailableAccounts)
}

// Fable 5 releases use a narrow date suffix rather than a family-wide wildcard.
// New minor versions neither inherit these grants nor replace the 5.2 policy.
func TestRequiredTierFableFiveAndFiveOneOnly(t *testing.T) {
	g := &Group{ModelTierRestrictions: map[string]string{
		"claude-fable-5": "MAX_ONLY", "claude-fable-5-20*": "MAX_ONLY",
		"claude-fable-5-1": "MAX_ONLY", "claude-fable-5-1-20*": "MAX_ONLY",
	}}
	require.NoError(t, validateModelTierRestrictions(g.ModelTierRestrictions))
	candidates := []Account{
		{ID: 1, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Extra: map[string]any{"anytoken_pool_tier": "PRO"}},
		{ID: 2, Platform: PlatformAnthropic, Type: AccountTypeAPIKey, Extra: map[string]any{"anytoken_pool_tier": "MAX"}},
		{ID: 3, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Extra: map[string]any{"anytoken_pool_tier": "MAX"}},
	}
	ctx := withAuthenticatedTierRestrictions(context.Background(), g)
	for _, m := range []string{"claude-fable-5", "claude-fable-5-1", "claude-fable-5-20261201", "claude-fable-5-1-20261201"} {
		t.Run(m, func(t *testing.T) {
			ids, strict := requiredTierRoute(ctx, &Group{}, m, candidates, nil, false)
			require.True(t, strict)
			require.Equal(t, []int64{3}, ids)
			ids, strict = requiredTierRoute(ctx, g, m, candidates[:2], nil, false)
			require.True(t, strict)
			require.Empty(t, ids)
			require.True(t, tierRejectsCandidate(ctx, &Group{}, m, &candidates[0]))
			require.True(t, tierRejectsCandidate(ctx, &Group{}, m, &candidates[1]))
			require.False(t, tierRejectsCandidate(ctx, &Group{}, m, &candidates[2]))
		})
	}
	for _, m := range []string{"claude-fable-5-2", "claude-fable-5-2-20261201", "claude-fable-5-3", "claude-mythos-5-2", "claude-opus-5-5"} {
		require.Empty(t, requiredTierForRequest(ctx, g, m), m)
	}
}

func TestRequiredTierFableAdvisor(t *testing.T) {
	g := &Group{ModelTierRestrictions: map[string]string{
		"claude-fable-5": "MAX_ONLY", "claude-fable-5-20*": "MAX_ONLY",
		"claude-fable-5-1": "MAX_ONLY", "claude-fable-5-1-20*": "MAX_ONLY",
	}}
	const main = "claude-sonnet-5-5"
	candidates := []Account{
		{ID: 1, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Extra: map[string]any{"anytoken_pool_tier": "PRO"}},
		{ID: 2, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Extra: map[string]any{"anytoken_pool_tier": "MAX"}},
	}
	for _, m := range []string{"claude-fable-5", "claude-fable-5-1", "claude-fable-5-20261201", "claude-fable-5-1-20261201", "claude-fable-5-1[1m]"} {
		t.Run(m, func(t *testing.T) {
			body := []byte(`{"tools":[{"type":"advisor_20260301","name":"advisor","model":"` + m + `"}]}`)
			ctx := WithTierRoutingAdvisors(withAuthenticatedTierRestrictions(context.Background(), g), body)
			clear(body)
			ctx = WithTierRoutingMappedModel(ctx, main)
			require.True(t, requiredTierFromAuthenticatedContext(ctx, main))
			ids, strict := requiredTierRoute(ctx, &Group{}, main, candidates, nil, false)
			require.True(t, strict)
			require.Equal(t, []int64{2}, ids)
			require.True(t, tierRejectsCandidate(ctx, &Group{}, main, &candidates[0]))
			ids, strict = requiredTierRoute(ctx, g, main, candidates, []int64{1}, true)
			require.True(t, strict)
			require.Empty(t, ids)
			require.Error(t, (&GatewayService{}).VerifyFinalTierPolicy(ctx, &candidates[0], main))
		})
	}
	// No expansion of a group's Fable 5.2 permissions or any unrelated advisor.
	for _, advisor := range []string{"claude-fable-5-2", "claude-opus-5-5"} {
		raw := []byte(`{"tools":[{"type":"advisor_20260301","name":"advisor","model":"` + advisor + `"}]}`)
		ctx := WithTierRoutingAdvisors(context.Background(), raw)
		require.Empty(t, requiredTierForRequest(ctx, g, main))
		require.Equal(t, "MAX", requiredTierForRequest(ctx, g, "claude-fable-5"))
	}
}

func TestFinalTierAdvisorPolicyRefresh(t *testing.T) {
	rules := map[string]string{}
	lookup := authoritativeTierLookup(func(context.Context) (*Group, error) {
		return &Group{ID: 1, ModelTierRestrictions: rules}, nil
	})
	ctx := context.WithValue(context.Background(), authenticatedTierLookupKey{}, lookup)
	ctx = WithTierRoutingAdvisors(ctx, []byte(`{"tools":[{"type":"advisor_20260301","name":"advisor","model":"claude-fable-5-1"}]}`))
	selected, err := resolveAuthenticatedTierPolicy(ctx)
	require.NoError(t, err)
	id := int64(1)
	selected = WithTierSelectedGroup(selected, &id)
	pro := &Account{ID: 13, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Extra: map[string]any{"anytoken_pool_tier": "PRO"}}
	require.NoError(t, (&GatewayService{}).VerifyFinalTierPolicy(selected, pro, "claude-sonnet-5-5"))
	rules = map[string]string{"claude-fable-5-1": "MAX_ONLY"}
	require.Error(t, (&GatewayService{}).VerifyFinalTierPolicy(selected, pro, "claude-sonnet-5-5"))
}
