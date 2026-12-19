package service

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAPIKeyAuthSnapshotGroupTierRestrictionsRoundtrip(t *testing.T) {
	groupID := int64(60)
	apiKey := &APIKey{ID: 92, UserID: 46, GroupID: &groupID, Key: "sk-test-tier", Status: StatusActive,
		User: &User{ID: 46, Status: StatusActive},
		Group: &Group{ID: groupID, Name: "tier", Platform: PlatformAnthropic, Status: StatusActive, Hydrated: true,
			ModelTierRestrictions: map[string]string{"claude-fable-5-2*": "MAX_ONLY"}}}
	svc := &APIKeyService{}
	payload, err := json.Marshal(&APIKeyAuthCacheEntry{Snapshot: svc.snapshotFromAPIKey(context.Background(), apiKey)})
	require.NoError(t, err)
	var cached APIKeyAuthCacheEntry
	require.NoError(t, json.Unmarshal(payload, &cached))
	got, used, err := svc.applyAuthCacheEntry(apiKey.Key, &cached)
	require.NoError(t, err)
	require.True(t, used)
	require.NotNil(t, got.Group)
	require.Equal(t, apiKey.Group.ModelTierRestrictions, got.Group.ModelTierRestrictions)
	cached.Snapshot.Version = 29
	_, used, err = svc.applyAuthCacheEntry(apiKey.Key, &cached)
	require.NoError(t, err)
	require.False(t, used, "stale pre-restriction snapshots must be rejected")
}
