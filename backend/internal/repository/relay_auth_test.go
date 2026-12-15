//go:build unit

package repository

import (
	"context"
	"database/sql"
	"os"
	"testing"
	"time"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	"github.com/DATA-DOG/go-sqlmock"
	dbent "github.com/Wei-Shaw/sub2api/ent"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/Wei-Shaw/sub2api/migrations"
	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/stretchr/testify/require"
)

// Uses an isolated schema. Roll back DDL along with the incident and outbox.
func TestRelayAuthPostgres(t *testing.T) {
	dsn := os.Getenv("TEST_RELAY_AUTH_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set TEST_RELAY_AUTH_POSTGRES_DSN for the PostgreSQL regression")
	}
	ctx := context.Background()
	db, err := sql.Open("postgres", dsn)
	require.NoError(t, err)
	defer db.Close()
	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer tx.Rollback()
	exec := func(q string, args ...any) {
		t.Helper()
		_, err := tx.ExecContext(ctx, q, args...)
		require.NoError(t, err)
	}
	schema := pq.QuoteIdentifier("relay_test_" + uuid.NewString())
	exec("CREATE SCHEMA " + schema)
	exec("SET LOCAL search_path TO " + schema)
	exec(`CREATE TABLE accounts(id bigint PRIMARY KEY, status text, schedulable boolean, error_message text,
        deleted_at timestamptz, platform text,type text,credentials jsonb,extra jsonb,proxy_id bigint,
        updated_at timestamptz DEFAULT now(), temp_unschedulable_until timestamptz,overload_until timestamptz,
        rate_limit_reset_at timestamptz,auto_pause_on_expired boolean,expires_at timestamptz);
        CREATE TABLE scheduler_outbox(event_type text,account_id bigint)`)
	migration, err := migrations.FS.ReadFile("258_relay_auth_hold.sql")
	require.NoError(t, err)
	exec(string(migration))
	exec(string(migration))
	exec(`INSERT INTO accounts(id,status,schedulable,platform,type,credentials,extra)
        VALUES(42,'active',true,'anthropic','apikey','{"base_url":"https://region","api_key":"saved"}',
          '{"anytoken_relay_node_code":"N","anytoken_cluster_code":"P","operator":"keep","anytoken_relay_auth_hold":{"fake":true}}')`)
	repo := &accountRepository{sql: tx}
	a := &service.Account{ID: 42, Platform: "anthropic", Credentials: map[string]any{"api_key": "saved", "base_url": "https://region"},
		Extra: map[string]any{"anytoken_relay_node_code": "N", "anytoken_cluster_code": "P"}}
	q := service.RelayAuthCheck{KeyID: 3, GroupID: 4, ObservedMS: time.Now().UnixMilli()}
	check := func(want bool, event string, manual bool) {
		t.Helper()
		var on, blocked bool
		var projected, operator string
		err := tx.QueryRow(`SELECT schedulable,coalesce(extra->'anytoken_relay_auth_hold'->>'event_id',''),
            coalesce((relay_auth_hold->>'manual_only')::boolean,false),extra->>'operator' FROM accounts`).Scan(&on, &projected, &blocked, &operator)
		require.NoError(t, err)
		require.Equal(t, want, on)
		require.Equal(t, event, projected)
		require.Equal(t, manual, blocked)
		require.Equal(t, "keep", operator)
	}
	reload := func() { require.NoError(t, tx.QueryRow("SELECT updated_at FROM accounts").Scan(&a.UpdatedAt)) }
	hold := func(want bool) {
		t.Helper()
		q.EventID = uuid.NewString()
		ok, err := repo.HoldRelayAuth(ctx, a, q.EventID)
		require.NoError(t, err)
		require.Equal(t, want, ok)
		reload()
	}
	probe := func(pass bool, wantApplied bool) string {
		t.Helper()
		q.ObservedMS++
		token, applied, err := repo.RecordRelayProbe(ctx, a, q, pass)
		require.NoError(t, err)
		require.Equal(t, wantApplied, applied)
		reload()
		return token
	}
	recoverEvent := func(want bool) {
		t.Helper()
		ok, err := repo.RecoverRelayAuth(ctx, a, q)
		require.NoError(t, err)
		require.Equal(t, want, ok)
	}
	age := func() {
		exec(`UPDATE accounts SET relay_auth_hold=jsonb_set(relay_auth_hold,'{probe,first_at}',to_jsonb(now()-interval '31 seconds'))`)
	}
	check(true, "", false)
	a.Credentials["api_key"] = "old"
	hold(false)
	a.Credentials["api_key"] = "saved"
	hold(true)
	check(false, q.EventID, false)
	require.Empty(t, probe(true, true))
	require.Empty(t, probe(true, true))
	age()
	require.Empty(t, probe(false, true))
	require.Empty(t, probe(true, true))
	age()
	q.ProbeID = probe(true, true)
	require.NotEmpty(t, q.ProbeID)
	// An older failed sample must not erase a newer proof and must report applied=false.
	late := q
	late.ObservedMS--
	_, applied, err := repo.RecordRelayProbe(ctx, a, late, false)
	require.NoError(t, err)
	require.False(t, applied)
	var proof string
	require.NoError(t, tx.QueryRow("SELECT relay_auth_hold->'probe'->>'id' FROM accounts").Scan(&proof))
	require.Equal(t, q.ProbeID, proof)
	q.KeyID++
	recoverEvent(false)
	q.KeyID--
	// A second explicit OFF must revoke ownership even though the switch already reads false.
	exec("UPDATE accounts SET schedulable=false")
	check(false, "", false)
	recoverEvent(false)
	hold(false)
	exec("UPDATE accounts SET schedulable=true,status='active',error_message=''")
	hold(true)
	require.Empty(t, probe(true, true))
	age()
	q.ProbeID = probe(true, true)
	require.NotEmpty(t, q.ProbeID)
	previous := q
	hold(true)
	current := q
	q = previous
	recoverEvent(false)
	q = current
	require.Empty(t, probe(true, true))
	age()
	q.ProbeID = probe(true, true)
	exec("UPDATE accounts SET overload_until=now()+interval '1 hour'")
	recoverEvent(false)
	exec("UPDATE accounts SET overload_until=now()-interval '1 hour'")
	exec(`UPDATE accounts SET relay_auth_hold=jsonb_set(relay_auth_hold,'{probe,at}',to_jsonb(now()-interval '16 seconds'))`)
	recoverEvent(false)
	q.ProbeID = probe(true, true)
	recoverEvent(true)
	reload()
	recoverEvent(false)
	check(true, "", false)
	var n int
	require.NoError(t, tx.QueryRow("SELECT count(*) FROM scheduler_outbox WHERE account_id=42").Scan(&n))
	require.Equal(t, 4, n)
	hold(true)
	check(false, q.EventID, true)
	require.Empty(t, probe(true, false))
	// A subsequent 401 after 30 minutes must NOT clear manual_only back to false.
	exec("UPDATE accounts SET relay_auth_recovered_at=now()-interval '31 minutes'")
	hold(true)
	check(false, q.EventID, true)
	require.Empty(t, probe(true, false))
	exec(`UPDATE accounts SET extra=extra || '{"anytoken_cluster_code":"other"}'`)
	check(false, "", false)
}

func TestRelayPutConcurrentModificationReturnsConflictNotNotFound(t *testing.T) {
	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	client := dbent.NewClient(dbent.Driver(entsql.OpenDB(dialect.Postgres, db)))
	t.Cleanup(func() { _ = client.Close() })
	repo := newAccountRepositoryWithSQL(client, db, nil)

	account := &service.Account{
		ID:        42,
		Platform:  service.PlatformAnthropic,
		Type:      service.AccountTypeAPIKey,
		Status:    "inactive",
		UpdatedAt: time.Now().UTC().Add(-time.Second),
		Extra:     map[string]any{"anytoken_relay_node_code": "us-worker-01"},
	}

	mock.ExpectBegin()
	mock.ExpectQuery("(?s)SELECT.*FOR NO KEY UPDATE").
		WillReturnRows(sqlmock.NewRows([]string{"identity", "ollama_group", "ollama_proxy", "enabled", "rate_sync", "probe", "session", "auto", "snapshot", "opencode_group", "opencode_auto", "opencode_snapshot", "grok", "metadata", "groups"}).
			AddRow(true, false, true, nil, nil, nil, nil, nil, nil, false, nil, nil, nil, nil, nil))
	mock.ExpectExec(`(?s)UPDATE .*accounts.*SET.*WHERE .*"id".*"updated_at"`).
		WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectQuery(`(?s)SELECT EXISTS.*FROM "accounts" WHERE "id" = \$1 AND "accounts"\."updated_at" = \$2`).
		WillReturnRows(sqlmock.NewRows([]string{"exists"}).AddRow(false))
	mock.ExpectRollback()

	err = repo.UpdateWithAccountBillingSettings(context.Background(), account, service.AccountBillingSettingsUpdate{
		SkipCredentialsUpdate: true,
	})
	require.ErrorIs(t, err, service.ErrAccountConcurrentUpdate)
	require.NotErrorIs(t, err, service.ErrAccountNotFound)
	require.NoError(t, mock.ExpectationsWereMet())
}
