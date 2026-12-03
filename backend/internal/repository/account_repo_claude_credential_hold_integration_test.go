//go:build integration

package repository

import (
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/stretchr/testify/require"
)

func TestAccountRepositoryClaudeCredentialHold(t *testing.T) {
	ctx := context.Background()
	tx := testEntTx(t)
	repo := newAccountRepositoryWithSQL(tx.Client(), tx, nil)
	a := mustCreateAccount(t, tx.Client(), &service.Account{Name: "oauth-hold", Credentials: map[string]any{"access_token": "old"}})
	verdict := func(token string, accepted bool) {
		hash := sha256.Sum256([]byte(token))
		require.NoError(t, repo.SetClaudeCredentialVerdict(ctx, a.ID, hash[:], accepted))
	}
	dispatch := func(want string) {
		token, err := repo.ClaudeDispatchToken(ctx, a.ID)
		require.NoError(t, err)
		require.Equal(t, want, token)
	}
	dispatch("old")
	verdict("old", false)
	require.NoError(t, repo.SetTempUnschedulable(ctx, a.ID, time.Now().Add(-time.Minute), "OAuth 401: expired"))
	require.NoError(t, repo.UpdateExtra(ctx, a.ID, map[string]any{service.ClaudeCredentialHoldKey: false}))
	held, err := repo.GetByID(ctx, a.ID)
	require.NoError(t, err)
	require.True(t, held.ClaudeCredentialHeld())
	require.True(t, held.Schedulable)
	require.False(t, held.IsSchedulable())
	verdict("old", true)
	dispatch("")
	require.NoError(t, repo.SetSchedulable(ctx, a.ID, false))
	require.NoError(t, repo.UpdateCredentials(ctx, a.ID, map[string]any{"access_token": "new"}))
	dispatch("")
	verdict("new", true)
	dispatch("")
	require.NoError(t, repo.SetSchedulable(ctx, a.ID, true))
	verdict("old", false)
	require.NoError(t, repo.SetTempUnschedulable(ctx, a.ID, time.Now().Add(time.Hour), "OAuth 401: delayed"))
	dispatch("new")
	verdict("new", false)
	verdict("old", true)
	dispatch("")
	require.NoError(t, repo.SetTempUnschedulable(ctx, a.ID, time.Now().Add(time.Hour), "proxy unavailable"))
	require.NoError(t, repo.UpdateCredentials(ctx, a.ID, map[string]any{"access_token": "third"}))
	verdict("third", true)
	dispatch("")
	require.NoError(t, repo.ClearTempUnschedulable(ctx, a.ID))
	dispatch("third")
	require.NoError(t, repo.UpdateCredentials(ctx, a.ID, map[string]any{"access_token": "third", "expires_at": time.Now().Add(-time.Hour).Format(time.RFC3339)}))
	dispatch("")
}
