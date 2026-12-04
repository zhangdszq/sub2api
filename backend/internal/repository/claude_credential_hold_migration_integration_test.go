//go:build integration

package repository

import (
	"context"
	"testing"

	dbmigrations "github.com/Wei-Shaw/sub2api/migrations"
	"github.com/stretchr/testify/require"
)

func TestMigration254RepairsOnlyReplacedCredentials(t *testing.T) {
	ctx := context.Background()
	tx := testTx(t)
	_, err := tx.ExecContext(ctx, "DROP TRIGGER clear_inapplicable_claude_hold ON accounts")
	require.NoError(t, err)
	type fixture struct {
		token, cooldown string
		held, cooling   bool
		id              int64
	}
	cases := []fixture{
		{token: "replacement", cooldown: "OAuth 401: rejected"},
		{token: "replacement", cooldown: "maintenance", cooling: true},
		{token: "rejected", cooldown: "OAuth 401: rejected", held: true, cooling: true},
	}
	for i := range cases {
		sample := &cases[i]
		require.NoError(t, tx.QueryRowContext(ctx, `INSERT INTO accounts
            (name, platform, type, credentials, extra, claude_rejected_token_hash, temp_unschedulable_until, temp_unschedulable_reason)
            VALUES ('migration-254', 'anthropic', 'setup-token', jsonb_build_object('access_token', $1::text),
                '{"preserved":true}', sha256(convert_to('rejected','UTF8')), NOW() + INTERVAL '1 hour', $2)
            RETURNING id`, sample.token, sample.cooldown).Scan(&sample.id))
	}
	migration, err := dbmigrations.FS.ReadFile("254_clear_inapplicable_claude_hold.sql")
	require.NoError(t, err)
	for i := 0; i < 2; i++ {
		_, err = tx.ExecContext(ctx, string(migration))
		require.NoError(t, err)
	}
	for _, sample := range cases {
		var held, projected, cooling, preserved bool
		var events int
		err = tx.QueryRowContext(ctx, `SELECT claude_rejected_token_hash IS NOT NULL,
            extra ? 'claude_oauth_refresh_required', temp_unschedulable_until IS NOT NULL,
            extra @> '{"preserved":true}', (SELECT COUNT(*) FROM scheduler_outbox
            WHERE account_id = a.id AND event_type = 'account_changed') FROM accounts a WHERE a.id = $1`, sample.id).
			Scan(&held, &projected, &cooling, &preserved, &events)
		require.NoError(t, err)
		require.Equal(t, sample.held, held)
		require.Equal(t, sample.held, projected)
		require.Equal(t, sample.cooling, cooling)
		require.True(t, preserved)
		if sample.held {
			require.Zero(t, events)
		} else {
			require.Equal(t, 1, events)
		}
	}
}
