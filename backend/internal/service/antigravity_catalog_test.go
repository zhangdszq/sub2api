package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

type agCatalogRepo struct {
	AccountRepository
	saved  map[string]any
	writes int
}

func (r *agCatalogRepo) UpdateExtra(ctx context.Context, id int64, extra map[string]any) error {
	r.saved = extra
	r.writes++
	return nil
}

func TestAntigravityCatalog(t *testing.T) {
	repo := &agCatalogRepo{}
	s := AccountUsageService{accountRepo: repo}
	a := &Account{ID: 140, Platform: PlatformAntigravity, Type: AccountTypeOAuth, Status: "active", Schedulable: true}
	raw := map[string]any{"models": map[string]any{"gemini-3-flash": map[string]any{}, "gemini-3.8-flash-tiered": true, "claude-other": true}}
	result := &QuotaResult{UsageInfo: &UsageInfo{}, Raw: raw}
	require.False(t, a.advertisesGeminiModel("gemini-3.1-pro", nil))
	s.saveAntigravityCatalog(context.Background(), a, result)
	a.Extra = repo.saved
	require.Len(t, a.Extra[AntigravityCatalogKey], 2)
	require.True(t, a.advertisesGeminiModel("gemini-3-flash", nil))
	require.False(t, a.advertisesGeminiModel("gemini-3.1-pro", nil))
	require.True(t, a.advertisesGeminiModel("gemini-3.8-flash-tiered", nil))
	s.saveAntigravityCatalog(context.Background(), a, result)
	result.UsageInfo.IsForbidden = true
	result.Raw = map[string]any{"models": map[string]any{}}
	s.saveAntigravityCatalog(context.Background(), a, result)
	require.Equal(t, 1, repo.writes)
	result.UsageInfo.IsForbidden = false
	s.saveAntigravityCatalog(context.Background(), a, result)
	require.Empty(t, repo.saved[AntigravityCatalogKey])
	a.Credentials = map[string]any{"model_mapping": map[string]any{"gemini-custom": "gemini-3-flash", "gemini-retired": "gemini-pro-agent"}}
	require.True(t, a.advertisesGeminiModel("gemini-custom", nil))
	require.False(t, a.advertisesGeminiModel("gemini-retired", nil))
	group := &Group{Platform: PlatformAntigravity, SupportedModelScopes: []string{"gemini_text"}}
	a.Credentials = map[string]any{"model_mapping": map[string]any{"gemini-alias": "gemini-3.1-flash-image"}}
	a.Extra[AntigravityCatalogKey].(map[string]any)["gemini-3.1-flash-image"] = true
	require.True(t, a.advertisesGeminiModel("gemini-alias", nil))
	require.False(t, a.advertisesGeminiModel("gemini-alias", group))
	require.True(t, group.AllowsAntigravityGeminiListing("gemini-3-flash"))
	require.False(t, group.AllowsAntigravityGeminiListing("gemini-3.1-flash-image"))
}
