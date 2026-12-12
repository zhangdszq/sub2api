//go:build unit

package repository

import (
	"context"
	"database/sql"
	"os"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/Wei-Shaw/sub2api/migrations"
	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/stretchr/testify/require"
)

// Runs against an isolated schema in a test Postgres database. The transaction
// also rolls back DDL, so the test never creates persistent account data.
func TestVerifiedPoolProfileBinding(t *testing.T) {
	dsn := os.Getenv("TEST_VERIFIED_PROFILE_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set TEST_VERIFIED_PROFILE_POSTGRES_DSN to run the PostgreSQL regression")
	}
	ctx := context.Background()
	db, err := sql.Open("postgres", dsn)
	require.NoError(t, err)
	defer db.Close()
	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer tx.Rollback()
	exec := func(query string, args ...any) {
		t.Helper()
		_, e := tx.ExecContext(ctx, query, args...)
		require.NoError(t, e)
	}
	schema := pq.QuoteIdentifier("review_" + uuid.NewString())
	exec("CREATE SCHEMA " + schema)
	exec("SET LOCAL search_path TO " + schema)
	exec("CREATE TABLE accounts (id bigint PRIMARY KEY, name text, proxy_id bigint, deleted_at timestamptz, platform text, type text, status text, extra jsonb, credentials jsonb)")
	migration, err := migrations.FS.ReadFile("256_anytoken_verified_oauth_profiles.sql")
	require.NoError(t, err)
	exec(string(migration))
	p := service.PoolProfileFields{Subject: uuid.NewString(), Organization: uuid.NewString(), Email: "owner@example.test"}
	a := &service.Account{ID: 9, Name: "TEST-009", Credentials: map[string]any{"access_token": "first"}}
	exec(`INSERT INTO accounts(id,name,platform,type,status,extra,credentials) VALUES ($1,$2,'anthropic','oauth','active',jsonb_build_object('anytoken_account_code',$2::text,'anytoken_email',$3::text),'{"access_token":"first"}')`, a.ID, a.Name, p.Email)
	repo := &accountRepository{sql: tx}
	get := func() *service.VerifiedPoolProfile {
		t.Helper()
		row, err := repo.ReadPoolProfile(ctx, a.ID)
		require.NoError(t, err)
		require.Equal(t, p, row.Fields)
		return row
	}
	_, err = repo.ReadPoolProfile(ctx, a.ID)
	require.ErrorIs(t, err, sql.ErrNoRows)
	require.NoError(t, repo.RecordPoolProfile(ctx, a, p))
	require.NoError(t, repo.RecordPoolProfile(ctx, a, p))
	get()
	exec(`UPDATE accounts SET extra=extra || '{"anytoken_account_id":21}'::jsonb`)
	require.ErrorIs(t, repo.RecordPoolProfile(ctx, a, p), service.ErrPoolProfileConflict)
	a.Extra = map[string]any{"anytoken_account_id": float64(21)}
	require.NoError(t, repo.RecordPoolProfile(ctx, a, p))
	require.Equal(t, "21", get().PoolID)
	a.Extra = nil
	// A managed account's ordinary update replaces the entire extra document.
	exec(`UPDATE accounts SET extra='{"anytoken_account_code":"TEST-009","anytoken_email":"owner@example.test","ordinary_setting":true}'`)
	get()
	var raw sql.NullString
	require.NoError(t, tx.QueryRow("SELECT extra->>'account_uuid' FROM accounts").Scan(&raw))
	require.False(t, raw.Valid)
	conflict := p
	conflict.Subject = uuid.NewString()
	require.ErrorIs(t, repo.RecordPoolProfile(ctx, a, conflict), service.ErrPoolProfileConflict)
	get()
	exec(`UPDATE accounts SET credentials='{"access_token":"rotated"}'`)
	_, err = repo.ReadPoolProfile(ctx, a.ID)
	require.ErrorIs(t, err, sql.ErrNoRows)
	require.ErrorIs(t, repo.RecordPoolProfile(ctx, a, p), service.ErrPoolProfileConflict)
	a.Credentials["access_token"] = "rotated"
	require.NoError(t, repo.RecordPoolProfile(ctx, a, p))
	get()
	exec("UPDATE accounts SET proxy_id=27")
	_, err = repo.ReadPoolProfile(ctx, a.ID)
	require.ErrorIs(t, err, sql.ErrNoRows)
	require.ErrorIs(t, repo.RecordPoolProfile(ctx, a, p), service.ErrPoolProfileConflict)
}
