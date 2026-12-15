//go:build unit

package repository

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	"github.com/DATA-DOG/go-sqlmock"
	dbent "github.com/Wei-Shaw/sub2api/ent"
	"github.com/Wei-Shaw/sub2api/internal/pkg/adminaccess"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/Wei-Shaw/sub2api/migrations"
	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

// Use the same isolated schema on every connection in the test pool. Appending
// URL parameters to a keyword DSN silently leaves DDL in the default schema.
func openRelayTestSchema(t *testing.T, ctx context.Context, dsn, schema string) *sql.DB {
	t.Helper()
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		parsed, err := pq.ParseURL(dsn)
		require.NoError(t, err)
		dsn = parsed
	}
	// All callers use a fixed prefix and a dash-free UUID.
	db, err := sql.Open("postgres", dsn+" search_path="+schema)
	require.NoError(t, err)
	var current string
	if err := db.QueryRowContext(ctx, "SELECT current_schema()").Scan(&current); err != nil || current != schema {
		_ = db.Close()
		t.Fatalf("expected isolated schema %q, got %q (error %v)", schema, current, err)
	}
	return db
}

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
        CREATE TABLE account_groups(account_id bigint, group_id bigint);
        CREATE TABLE scheduler_outbox(event_type text,account_id bigint)`)
	migration258, err := migrations.FS.ReadFile("258_relay_auth_hold.sql")
	require.NoError(t, err)
	sum258 := sha256.Sum256([]byte(strings.TrimSpace(string(migration258))))
	require.True(t, strings.HasPrefix(hex.EncodeToString(sum258[:]), "6486741a1f15940a"),
		"258_relay_auth_hold.sql must remain immutable for already-upgraded databases")
	migration259, err := migrations.FS.ReadFile("259_relay_auth_hold_epoch_and_key_fp.sql")
	require.NoError(t, err)
	exec(string(migration258))
	exec(string(migration258))
	exec(string(migration259))
	exec(string(migration259))
	exec(`INSERT INTO accounts(id,status,schedulable,platform,type,credentials,extra)
        VALUES(42,'active',true,'anthropic','apikey','{"base_url":"https://region","api_key":"saved"}',
          '{"anytoken_relay_node_code":"N","anytoken_cluster_code":"P","operator":"keep","anytoken_relay_auth_hold":{"fake":true},"anytoken_relay_auth_epoch":99}')`)
	exec(`INSERT INTO accounts(id,status,schedulable,platform,type,credentials,extra)
        VALUES(43,'active',true,'anthropic','apikey','{"base_url":"https://region","api_key":"saved-b"}',
          '{"anytoken_relay_node_code":"N","anytoken_cluster_code":"P2"}')`)
	repo := &accountRepository{sql: tx}
	a := &service.Account{ID: 42, Platform: "anthropic", Credentials: map[string]any{"api_key": "saved", "base_url": "https://region"},
		Extra: map[string]any{"anytoken_relay_node_code": "N", "anytoken_cluster_code": "P"}}
	q := service.RelayAuthCheck{KeyID: 3, GroupID: 4, ObservedMS: time.Now().UnixMilli()}
	check := func(want bool, event string, manual bool) {
		t.Helper()
		var on, blocked bool
		var projected, operator string
		err := tx.QueryRow(`SELECT schedulable,coalesce(extra->'anytoken_relay_auth_hold'->>'event_id',''),
            coalesce((relay_auth_hold->>'manual_only')::boolean,false),extra->>'operator' FROM accounts WHERE id=42`).Scan(&on, &projected, &blocked, &operator)
		require.NoError(t, err)
		require.Equal(t, want, on)
		require.Equal(t, event, projected)
		require.Equal(t, manual, blocked)
		require.Equal(t, "keep", operator)
	}
	reload := func() {
		var epoch, cacheVer int64
		require.NoError(t, tx.QueryRow("SELECT updated_at, relay_auth_epoch, relay_cache_ver FROM accounts WHERE id=42").Scan(&a.UpdatedAt, &epoch, &cacheVer))
		if epoch > 0 {
			a.Extra["anytoken_relay_auth_epoch"] = float64(epoch)
		} else {
			delete(a.Extra, "anytoken_relay_auth_epoch")
		}
		if cacheVer > 0 {
			a.Extra["anytoken_relay_cache_ver"] = float64(cacheVer)
		} else {
			delete(a.Extra, "anytoken_relay_cache_ver")
		}
	}
	// INSERT trigger must strip both spoofed hold and spoofed epoch.
	var initialEpoch int64
	var initialEpochProjected string
	require.NoError(t, tx.QueryRow("SELECT relay_auth_epoch, coalesce(extra->>'anytoken_relay_auth_epoch','') FROM accounts WHERE id=42").Scan(&initialEpoch, &initialEpochProjected))
	require.Zero(t, initialEpoch)
	require.Empty(t, initialEpochProjected)
	hold := func(want bool) {
		t.Helper()
		q.EventID = uuid.NewString()
		ok, err := repo.HoldRelayAuth(ctx, a, q.EventID)
		require.NoError(t, err)
		require.Equal(t, want, ok)
		reload()
	}
	probeWithWindow := func(pass bool, wantApplied bool) (string, string) {
		t.Helper()
		q.ObservedMS++
		token, windowID, applied, err := repo.RecordRelayProbe(ctx, a, q, pass)
		require.NoError(t, err)
		require.Equal(t, wantApplied, applied)
		reload()
		return token, windowID
	}
	probe := func(pass bool, wantApplied bool) string {
		t.Helper()
		token, _ := probeWithWindow(pass, wantApplied)
		return token
	}
	recoverEvent := func(want bool) {
		t.Helper()
		ok, err := repo.RecoverRelayAuth(ctx, a, q)
		require.NoError(t, err)
		require.Equal(t, want, ok)
	}
	age := func() {
		exec(`UPDATE accounts SET relay_auth_hold=jsonb_set(relay_auth_hold,'{probe,first_at}',to_jsonb(now()-interval '31 seconds')) WHERE id=42`)
	}
	check(true, "", false)
	a.Credentials["api_key"] = "old"
	hold(false)
	a.Credentials["api_key"] = "saved"
	hold(true)
	check(false, q.EventID, false)
	// key_fp is projected for rotation drift detection and is domain-separated from key_proof.
	var keyFP string
	require.NoError(t, tx.QueryRow("SELECT coalesce(extra->'anytoken_relay_auth_hold'->>'key_fp','') FROM accounts WHERE id=42").Scan(&keyFP))
	wantFP := sha256.Sum256([]byte(service.RelayKeyFingerprintPrefix + q.EventID + ":saved"))
	keyProof := sha256.Sum256([]byte(q.EventID + ":saved"))
	require.Equal(t, hex.EncodeToString(wantFP[:]), keyFP)
	require.NotEqual(t, hex.EncodeToString(keyProof[:]), keyFP)
	p1, w1 := probeWithWindow(true, true)
	require.Empty(t, p1)
	require.NotEmpty(t, w1)
	p2, w2 := probeWithWindow(true, true)
	require.Empty(t, p2)
	require.Equal(t, w1, w2, "rapid repeat within the same observation window must keep the same window_id")
	age()
	pFail, wFail := probeWithWindow(false, true)
	require.Empty(t, pFail)
	require.Empty(t, wFail)
	p3, w3 := probeWithWindow(true, true)
	require.Empty(t, p3)
	require.NotEmpty(t, w3)
	require.NotEqual(t, w1, w3, "new observation window after failure must allocate a fresh window_id")
	age()
	p4, w4 := probeWithWindow(true, true)
	q.ProbeID = p4
	require.NotEmpty(t, q.ProbeID)
	require.Equal(t, w3, w4, "verified second check must report the same window_id as its first observation")
	// An older failed sample must not erase a newer proof and must report applied=false.
	late := q
	late.ObservedMS--
	_, _, applied, err := repo.RecordRelayProbe(ctx, a, late, false)
	require.NoError(t, err)
	require.False(t, applied)
	var proof string
	require.NoError(t, tx.QueryRow("SELECT relay_auth_hold->'probe'->>'id' FROM accounts WHERE id=42").Scan(&proof))
	require.Equal(t, q.ProbeID, proof)
	q.KeyID++
	recoverEvent(false)
	q.KeyID--
	// A second explicit OFF must revoke ownership even though the switch already reads false.
	exec("UPDATE accounts SET schedulable=false WHERE id=42")
	check(false, "", false)
	recoverEvent(false)
	hold(false)
	exec("UPDATE accounts SET schedulable=true,status='active',error_message='' WHERE id=42")
	reload()
	// Snapshot dispatched BEFORE the next hold + recovery (carries current epoch).
	preRecoverySnapshot := &service.Account{
		ID: 42, Platform: "anthropic",
		Credentials: map[string]any{"api_key": "saved", "base_url": "https://region"},
		Extra: map[string]any{
			"anytoken_relay_node_code":  "N",
			"anytoken_cluster_code":     "P",
			"anytoken_relay_auth_epoch": a.Extra["anytoken_relay_auth_epoch"],
		},
	}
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
	exec("UPDATE accounts SET overload_until=now()+interval '1 hour' WHERE id=42")
	recoverEvent(false)
	exec("UPDATE accounts SET overload_until=now()-interval '1 hour' WHERE id=42")
	exec(`UPDATE accounts SET relay_auth_hold=jsonb_set(relay_auth_hold,'{probe,at}',to_jsonb(now()-interval '16 seconds')) WHERE id=42`)
	recoverEvent(false)
	q.ProbeID = probe(true, true)
	recoverEvent(true)
	reload()
	recoverEvent(false)
	check(true, "", false)
	// Routine traffic updates (updated_at / extra) while active must NOT bump relay_auth_epoch.
	epochAfterRecover := a.RelayAuthEpoch()
	require.Greater(t, epochAfterRecover, preRecoverySnapshot.RelayAuthEpoch())
	exec(`UPDATE accounts SET updated_at = clock_timestamp(), extra = extra || '{"last_seen":1}' WHERE id=42`)
	var epochAfterTraffic int64
	require.NoError(t, tx.QueryRow("SELECT relay_auth_epoch FROM accounts WHERE id=42").Scan(&epochAfterTraffic))
	require.Equal(t, epochAfterRecover, epochAfterTraffic)
	// A delayed 401 from a pre-recovery in-flight request must NOT re-hold or set manual_only=true.
	staleApplied, err := repo.HoldRelayAuth(ctx, preRecoverySnapshot, uuid.NewString())
	require.NoError(t, err)
	require.False(t, staleApplied)
	check(true, "", false)
	var n int
	require.NoError(t, tx.QueryRow("SELECT count(*) FROM scheduler_outbox WHERE account_id=42").Scan(&n))
	require.Equal(t, 4, n)
	// A genuine post-recovery 401 (with the new epoch, even after updated_at moved) MUST hold and mark manual_only=true.
	hold(true)
	check(false, q.EventID, true)
	require.Empty(t, probe(true, false))
	// A subsequent 401 after 30 minutes must NOT clear manual_only back to false.
	exec("UPDATE accounts SET relay_auth_recovered_at=now()-interval '31 minutes' WHERE id=42")
	hold(true)
	check(false, q.EventID, true)
	require.Empty(t, probe(true, false))
	// A bulk/direct group rebind (account_groups change) must clear relay_auth_hold and advance relay_auth_epoch.
	epochBeforeGroupInsert := a.RelayAuthEpoch()
	exec(`INSERT INTO account_groups(account_id, group_id) VALUES (42, 99)`)
	check(false, "", false)
	reload()
	require.Greater(t, a.RelayAuthEpoch(), epochBeforeGroupInsert)
	// Re-activate both relays and hold both; reassigning account_groups.account_id from 42 to 43
	// must invalidate holds and advance relay_auth_epoch on BOTH source (42) and destination (43).
	exec("UPDATE accounts SET schedulable=true,status='active',error_message='' WHERE id IN (42, 43)")
	reload()
	hold(true)
	check(false, q.EventID, false)
	b := &service.Account{ID: 43, Platform: "anthropic", Credentials: map[string]any{"api_key": "saved-b", "base_url": "https://region"},
		Extra: map[string]any{"anytoken_relay_node_code": "N", "anytoken_cluster_code": "P2"}}
	var epoch43Before int64
	require.NoError(t, tx.QueryRow("SELECT relay_auth_epoch FROM accounts WHERE id=43").Scan(&epoch43Before))
	b.Extra["anytoken_relay_auth_epoch"] = float64(epoch43Before)
	bHeld, err := repo.HoldRelayAuth(ctx, b, uuid.NewString())
	require.NoError(t, err)
	require.True(t, bHeld)
	epoch42BeforeReassign := a.RelayAuthEpoch()
	exec(`UPDATE account_groups SET account_id = 43 WHERE account_id = 42 AND group_id = 99`)
	check(false, "", false)
	reload()
	require.Greater(t, a.RelayAuthEpoch(), epoch42BeforeReassign, "source account epoch must advance on reassignment")
	var bEvent string
	var epoch43After int64
	require.NoError(t, tx.QueryRow("SELECT coalesce(extra->'anytoken_relay_auth_hold'->>'event_id',''), relay_auth_epoch FROM accounts WHERE id=43").Scan(&bEvent, &epoch43After))
	require.Empty(t, bEvent, "destination account hold must clear on reassignment")
	require.Greater(t, epoch43After, epoch43Before, "destination account epoch must advance on reassignment")
	// Re-activate after reassignment; cluster code change in extra still clears relay_auth_hold.
	verBeforeReactivate := a.RelayCacheVersion()
	exec("UPDATE accounts SET schedulable=true,status='active',error_message='' WHERE id=42")
	reload()
	require.Greater(t, a.RelayCacheVersion(), verBeforeReactivate, "relay_cache_ver must advance on reactivation")
	verBeforeHold := a.RelayCacheVersion()
	hold(true)
	check(false, q.EventID, false)
	reload()
	require.Greater(t, a.RelayCacheVersion(), verBeforeHold, "relay_cache_ver must advance on hold")
	exec(`UPDATE accounts SET extra=extra || '{"anytoken_cluster_code":"other"}' WHERE id=42`)
	check(false, "", false)
}

// Exercises an in-place upgrade from the earlier 258-only revision through the
// actual migration runner checksum verification, confirming 258 stays immutable
// and 259 backfills key_fp onto pre-existing genuine holds.
func TestRelayAuthMigrationUpgradeViaRunnerPostgres(t *testing.T) {
	dsn := os.Getenv("TEST_RELAY_AUTH_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set TEST_RELAY_AUTH_POSTGRES_DSN for the PostgreSQL upgrade regression")
	}
	ctx := context.Background()
	schemaName := "relay_upg_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	adminDB, err := sql.Open("postgres", dsn)
	require.NoError(t, err)
	defer adminDB.Close()
	_, err = adminDB.ExecContext(ctx, "CREATE SCHEMA "+pq.QuoteIdentifier(schemaName))
	require.NoError(t, err)
	defer func() {
		_, _ = adminDB.ExecContext(context.Background(), "DROP SCHEMA IF EXISTS "+pq.QuoteIdentifier(schemaName)+" CASCADE")
	}()

	schemaDB := openRelayTestSchema(t, ctx, dsn, schemaName)
	defer schemaDB.Close()
	schemaDB.SetMaxOpenConns(1)

	_, err = schemaDB.ExecContext(ctx, `
		CREATE TABLE accounts(id bigint PRIMARY KEY, status text, schedulable boolean, error_message text,
			deleted_at timestamptz, platform text, type text, credentials jsonb, extra jsonb, proxy_id bigint,
			updated_at timestamptz DEFAULT now());
		CREATE TABLE account_groups(account_id bigint, group_id bigint);
	`)
	require.NoError(t, err)

	m258, err := migrations.FS.ReadFile("258_relay_auth_hold.sql")
	require.NoError(t, err)
	m259, err := migrations.FS.ReadFile("259_relay_auth_hold_epoch_and_key_fp.sql")
	require.NoError(t, err)

	fsOld := fstest.MapFS{
		"258_relay_auth_hold.sql": &fstest.MapFile{Data: m258},
	}
	require.NoError(t, applyMigrationsFS(ctx, schemaDB, fsOld))
	// Baseline detection must use the same schema as the migration DDL,
	// regardless of the presence or absence of migration tables in public.
	var baselines int
	require.NoError(t, schemaDB.QueryRowContext(ctx, "SELECT count(*) FROM atlas_schema_revisions").Scan(&baselines))
	require.Equal(t, 1, baselines)

	// Simulate a pre-259 genuine hold recorded without key_fp.
	eventID := uuid.NewString()
	_, err = schemaDB.ExecContext(ctx, `
		INSERT INTO accounts(id,status,schedulable,platform,type,credentials,extra,relay_auth_hold)
		VALUES(7,'error',false,'anthropic','apikey',
			'{"base_url":"https://region","api_key":"legacy-secret"}',
			'{"anytoken_relay_node_code":"N","anytoken_cluster_code":"P"}',
			jsonb_build_object('event_id',$1::text,'reason','relay_401','was_schedulable',true,'manual_only',false))
	`, eventID)
	require.NoError(t, err)

	fsNew := fstest.MapFS{
		"258_relay_auth_hold.sql":                  &fstest.MapFile{Data: m258},
		"259_relay_auth_hold_epoch_and_key_fp.sql": &fstest.MapFile{Data: m259},
	}
	require.NoError(t, applyMigrationsFS(ctx, schemaDB, fsNew))

	var projectedFP, storedFP string
	require.NoError(t, schemaDB.QueryRowContext(ctx, `
		SELECT coalesce(extra->'anytoken_relay_auth_hold'->>'key_fp',''),
		       coalesce(relay_auth_hold->>'key_fp','')
		FROM accounts WHERE id = 7
	`).Scan(&projectedFP, &storedFP))
	want := sha256.Sum256([]byte(service.RelayKeyFingerprintPrefix + eventID + ":legacy-secret"))
	require.Equal(t, hex.EncodeToString(want[:]), storedFP)
	require.Equal(t, hex.EncodeToString(want[:]), projectedFP)
}

func TestRelayPutConcurrentModificationReturnsConflictNotNotFound(t *testing.T) {
	for _, tc := range []struct {
		name               string
		extra              map[string]any
		relayVersionFenced bool
	}{
		{
			name:  "relay_extra_present",
			extra: map[string]any{"anytoken_relay_node_code": "us-worker-01"},
		},
		{
			name:               "relay_node_code_removed_still_fenced",
			extra:              map[string]any{},
			relayVersionFenced: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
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
				Extra:     tc.extra,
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
				RelayVersionFenced:    tc.relayVersionFenced,
			})
			require.ErrorIs(t, err, service.ErrAccountConcurrentUpdate)
			require.NotErrorIs(t, err, service.ErrAccountNotFound)
			require.NoError(t, mock.ExpectationsWereMet())
		})
	}
}

func TestRelayPutExpectedUpdatedAtAndPreserveHold(t *testing.T) {
	t.Run("expected_updated_at_fence_returns_conflict", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		client := dbent.NewClient(dbent.Driver(entsql.OpenDB(dialect.Postgres, db)))
		t.Cleanup(func() { _ = client.Close() })
		repo := newAccountRepositoryWithSQL(client, db, nil)

		expected := time.Now().UTC().Add(-10 * time.Second).Truncate(time.Microsecond)
		account := &service.Account{
			ID:        42,
			Platform:  service.PlatformAnthropic,
			Type:      service.AccountTypeAPIKey,
			Status:    service.StatusError,
			UpdatedAt: time.Now().UTC(),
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
			ExpectedUpdatedAt:     &expected,
			PreserveRelayAuthHold: true,
		})
		require.ErrorIs(t, err, service.ErrAccountConcurrentUpdate)
		require.NoError(t, mock.ExpectationsWereMet())
	})

	t.Run("preserve_hold_omits_invalidation_trigger_columns", func(t *testing.T) {
		var capturedUpdateSQL string
		matcher := sqlmock.QueryMatcherFunc(func(expectedSQL, actualSQL string) error {
			if expectedSQL == "CAPTURE_UPDATE_ACCOUNTS" {
				capturedUpdateSQL = actualSQL
				return nil
			}
			return sqlmock.QueryMatcherRegexp.Match(expectedSQL, actualSQL)
		})
		db, mock, err := sqlmock.New(sqlmock.QueryMatcherOption(matcher))
		require.NoError(t, err)
		client := dbent.NewClient(dbent.Driver(entsql.OpenDB(dialect.Postgres, db)))
		t.Cleanup(func() { _ = client.Close() })
		repo := newAccountRepositoryWithSQL(client, db, nil)

		updatedAt := time.Now().UTC().Truncate(time.Microsecond)
		account := &service.Account{
			ID:        42,
			Platform:  service.PlatformAnthropic,
			Type:      service.AccountTypeAPIKey,
			Status:    service.StatusError,
			UpdatedAt: updatedAt,
			Extra:     map[string]any{"anytoken_relay_node_code": "us-worker-01"},
		}

		mock.ExpectBegin()
		mock.ExpectQuery("(?s)SELECT.*FOR NO KEY UPDATE").
			WillReturnRows(sqlmock.NewRows([]string{"identity", "ollama_group", "ollama_proxy", "enabled", "rate_sync", "probe", "session", "auto", "snapshot", "opencode_group", "opencode_auto", "opencode_snapshot", "grok", "metadata", "groups"}).
				AddRow(true, false, true, nil, nil, nil, nil, nil, nil, false, nil, nil, nil, nil, nil))
		mock.ExpectExec("CAPTURE_UPDATE_ACCOUNTS").
			WillReturnResult(sqlmock.NewResult(0, 0))
		mock.ExpectQuery(`(?s)SELECT EXISTS.*FROM "accounts"`).
			WillReturnRows(sqlmock.NewRows([]string{"exists"}).AddRow(false))
		mock.ExpectRollback()

		err = repo.UpdateWithAccountBillingSettings(context.Background(), account, service.AccountBillingSettingsUpdate{
			RelayVersionFenced:    true,
			PreserveRelayAuthHold: true,
		})
		require.ErrorIs(t, err, service.ErrAccountConcurrentUpdate)
		require.NoError(t, mock.ExpectationsWereMet())

		setClause, _, hasWhere := strings.Cut(capturedUpdateSQL, " WHERE ")
		require.True(t, hasWhere, "expected UPDATE with WHERE clause: %s", capturedUpdateSQL)
		for _, forbidden := range []string{`"status"`, `"schedulable"`, `"error_message"`, `"platform"`, `"type"`, `"credentials"`, `"proxy_id"`} {
			require.NotContains(t, setClause, forbidden, "PreserveRelayAuthHold must not touch invalidate_relay_auth_hold trigger column %s", forbidden)
		}
	})
	t.Run("atomic_account_cas_and_group_replacement_rolls_back_on_conflict", func(t *testing.T) {
		db, mock, err := sqlmock.New()
		require.NoError(t, err)
		client := dbent.NewClient(dbent.Driver(entsql.OpenDB(dialect.Postgres, db)))
		t.Cleanup(func() { _ = client.Close() })
		repo := newAccountRepositoryWithSQL(client, db, nil)

		stale := time.Now().UTC().Add(-15 * time.Second).Truncate(time.Microsecond)
		newGroups := []int64{11, 12}
		account := &service.Account{
			ID:        42,
			Platform:  service.PlatformAnthropic,
			Type:      service.AccountTypeAPIKey,
			Status:    service.StatusActive,
			UpdatedAt: time.Now().UTC(),
			Extra:     map[string]any{"anytoken_relay_node_code": "us-worker-01"},
		}

		mock.ExpectBegin()
		mock.ExpectQuery(`(?s)SELECT id FROM groups.*FOR SHARE`).
			WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(11).AddRow(12))
		mock.ExpectQuery("(?s)SELECT.*FOR NO KEY UPDATE").
			WillReturnRows(sqlmock.NewRows([]string{"identity", "ollama_group", "ollama_proxy", "enabled", "rate_sync", "probe", "session", "auto", "snapshot", "opencode_group", "opencode_auto", "opencode_snapshot", "grok", "metadata", "groups"}).
				AddRow(true, false, true, nil, nil, nil, nil, nil, nil, false, nil, nil, nil, nil, nil))
		mock.ExpectExec(`(?s)UPDATE .*accounts.*SET.*WHERE .*"id".*"updated_at"`).
			WillReturnResult(sqlmock.NewResult(0, 0))
		mock.ExpectQuery(`(?s)SELECT EXISTS.*FROM "accounts"`).
			WillReturnRows(sqlmock.NewRows([]string{"exists"}).AddRow(false))
		mock.ExpectRollback()

		err = repo.UpdateWithAccountBillingSettings(context.Background(), account, service.AccountBillingSettingsUpdate{
			ExpectedUpdatedAt: &stale,
			GroupIDs:          &newGroups,
		})
		require.ErrorIs(t, err, service.ErrAccountConcurrentUpdate)
		require.NoError(t, mock.ExpectationsWereMet())
	})
}

func TestAPIKeyUpdateConditionalCAS(t *testing.T) {
	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	client := dbent.NewClient(dbent.Driver(entsql.OpenDB(dialect.Postgres, db)))
	t.Cleanup(func() { _ = client.Close() })
	repo := &apiKeyRepository{client: client}

	expectedGroup := int64(0)
	expectedUser := int64(1)
	expectedUpdatedAt := time.Now().UTC().Add(-time.Minute).Truncate(time.Microsecond)
	newGroup := int64(55)
	key := &service.APIKey{ID: 9, UserID: 1, GroupID: &newGroup, Status: service.StatusActive}

	mock.ExpectExec(`(?s)UPDATE "api_keys" SET .*"group_id" = .*WHERE .*"api_keys"\."id" = .*AND "api_keys"\."deleted_at" IS NULL.*AND "api_keys"\."user_id" = .*AND "api_keys"\."status" = .*AND "api_keys"\."group_id" IS NULL.*AND "api_keys"\."updated_at" = .*`).
		WillReturnResult(sqlmock.NewResult(0, 0))
	mock.ExpectQuery(`(?s)SELECT "api_keys"\."id" FROM "api_keys" WHERE .*"api_keys"\."id" = \$1 AND "api_keys"\."deleted_at" IS NULL.*LIMIT 1`).
		WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(9))

	err = repo.Update(context.Background(), key, service.APIKeyUpdateFields{
		GroupID:           true,
		ExpectedGroupID:   &expectedGroup,
		ExpectedUserID:    &expectedUser,
		RequireActive:     true,
		ExpectedUpdatedAt: &expectedUpdatedAt,
	})
	require.ErrorIs(t, err, service.ErrAPIKeyConcurrentUpdate)
	require.NoError(t, mock.ExpectationsWereMet())
}

func TestSchedulerCacheMonotonicVersionFence(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	cache := NewSchedulerCache(rdb).(*schedulerCache)
	ctx := context.Background()

	t1 := time.Now().UTC().Add(-2 * time.Second).Truncate(time.Microsecond)
	t2 := t1.Add(time.Second)
	t3 := t2.Add(time.Second)

	activeOld := service.Account{
		ID: 42, Name: "relay-active", Platform: service.PlatformAnthropic, Type: service.AccountTypeAPIKey,
		Status: service.StatusActive, Schedulable: true, UpdatedAt: t1,
		Extra: map[string]any{
			"anytoken_relay_node_code":  "jp-1",
			"anytoken_cluster_code":     "CLAUDE",
			"anytoken_relay_auth_epoch": float64(1),
			"anytoken_relay_cache_ver":  float64(1),
		},
	}
	heldMid := service.Account{
		ID: 42, Name: "relay-held", Platform: service.PlatformAnthropic, Type: service.AccountTypeAPIKey,
		Status: service.StatusError, Schedulable: false, ErrorMessage: service.RelayAuthError, UpdatedAt: t2,
		Extra: map[string]any{
			"anytoken_relay_node_code":  "jp-1",
			"anytoken_cluster_code":     "CLAUDE",
			"anytoken_relay_auth_epoch": float64(1),
			"anytoken_relay_cache_ver":  float64(2),
			"anytoken_relay_auth_hold":  map[string]any{"event_id": "evt-1"},
		},
	}
	recoveredNew := service.Account{
		ID: 42, Name: "relay-recovered", Platform: service.PlatformAnthropic, Type: service.AccountTypeAPIKey,
		Status: service.StatusActive, Schedulable: true, UpdatedAt: t3,
		Extra: map[string]any{
			"anytoken_relay_node_code":  "jp-1",
			"anytoken_cluster_code":     "CLAUDE",
			"anytoken_relay_auth_epoch": float64(2),
			"anytoken_relay_cache_ver":  float64(3),
		},
	}

	// 1. Newer hold published first; stale active snapshot rebuild & SetAccount must NOT roll it back.
	require.NoError(t, cache.SetAccount(ctx, &heldMid))
	require.NoError(t, cache.SetAccount(ctx, &activeOld))
	got, err := cache.GetAccount(ctx, 42)
	require.NoError(t, err)
	require.NotNil(t, got, "skipping a stale SetAccount must not delete the newer cached account")
	require.False(t, got.IsSchedulable())
	require.Equal(t, int64(2), got.RelayCacheVersion())

	bucket := service.SchedulerBucket{GroupID: 10, Platform: service.PlatformAnthropic, Mode: service.SchedulerModeSingle}
	token, err := cache.CaptureBucketWriteToken(ctx, bucket)
	require.NoError(t, err)
	require.NoError(t, cache.SetSnapshot(ctx, bucket, token, []service.Account{activeOld}))
	gotAfterSnap, err := cache.GetAccount(ctx, 42)
	require.NoError(t, err)
	require.NotNil(t, gotAfterSnap)
	require.False(t, gotAfterSnap.IsSchedulable(), "stale SetSnapshot must not overwrite newer held account")
	metaList, _, err := cache.GetSnapshot(ctx, bucket)
	require.NoError(t, err)
	require.Len(t, metaList, 1)
	require.False(t, metaList[0].IsSchedulable(), "stale SetSnapshot must not overwrite newer held metadata")

	// 2. Partial Redis eviction: evicting either sched:acc:<id> OR sched:meta:<id> alone
	// while sched:acc:ver:<id> survives must still reject stale V1 writes so neither
	// payload can roll back to an older schedulable/held state.
	mr.Del(schedulerAccountKey("42"))
	require.NoError(t, cache.SetAccount(ctx, &activeOld))
	require.False(t, mr.Exists(schedulerAccountKey("42")), "stale V1 must not repopulate evicted full account key while V2 version token survives")
	metaAfterFullEvict, _, err := cache.GetSnapshot(ctx, bucket)
	require.NoError(t, err)
	require.Len(t, metaAfterFullEvict, 1)
	require.False(t, metaAfterFullEvict[0].IsSchedulable(), "surviving metadata must stay at V2 held state")

	// Newer recovery V3 succeeds and repopulates both full and metadata keys cleanly.
	require.NoError(t, cache.SetAccount(ctx, &recoveredNew))
	require.True(t, mr.Exists(schedulerAccountKey("42")))
	require.True(t, mr.Exists(schedulerAccountMetaKey("42")))

	// Now evict metadata key alone while full key and V3 version token survive.
	mr.Del(schedulerAccountMetaKey("42"))
	require.NoError(t, cache.SetAccount(ctx, &heldMid))
	require.False(t, mr.Exists(schedulerAccountMetaKey("42")), "stale V2 must not repopulate evicted metadata key while V3 version token survives")
	gotRecovered, err := cache.GetAccount(ctx, 42)
	require.NoError(t, err)
	require.NotNil(t, gotRecovered)
	require.True(t, gotRecovered.IsSchedulable())
	require.Equal(t, int64(2), gotRecovered.RelayAuthEpoch())
	require.Equal(t, int64(3), gotRecovered.RelayCacheVersion())

	// Restore full V3 state, then evict ONLY sched:acc:ver:42 (the version key itself).
	require.NoError(t, cache.SetAccount(ctx, &recoveredNew))
	mr.Del(schedulerAccountVerKey("42"))
	require.NoError(t, cache.SetAccount(ctx, &heldMid))
	gotAfterVerEvict, err := cache.GetAccount(ctx, 42)
	require.NoError(t, err)
	require.NotNil(t, gotAfterVerEvict)
	require.True(t, gotAfterVerEvict.IsSchedulable(), "evicting sched:acc:ver alone must not let stale V2 overwrite surviving V3 payloads")
	require.Equal(t, int64(3), gotAfterVerEvict.RelayCacheVersion())
	require.True(t, mr.Exists(schedulerAccountVerKey("42")), "surviving payload version must self-heal evicted sched:acc:ver key")

	// Evict BOTH sched:acc:ver:42 and sched:meta:42 -> surviving full V3 payload still blocks V2 rollback.
	mr.Del(schedulerAccountVerKey("42"))
	mr.Del(schedulerAccountMetaKey("42"))
	require.NoError(t, cache.SetAccount(ctx, &heldMid))
	require.False(t, mr.Exists(schedulerAccountMetaKey("42")), "stale V2 must still be rejected when only V3 full payload survives")

	// Restore V3, then evict BOTH sched:acc:ver:42 and sched:acc:42 -> surviving meta V3 payload still blocks V2 rollback.
	require.NoError(t, cache.SetAccount(ctx, &recoveredNew))
	mr.Del(schedulerAccountVerKey("42"))
	mr.Del(schedulerAccountKey("42"))
	require.NoError(t, cache.SetAccount(ctx, &heldMid))
	require.False(t, mr.Exists(schedulerAccountKey("42")), "stale V2 must still be rejected when only V3 meta payload survives")

	// Deletion wins over delayed refreshes, including legacy unversioned writes.
	require.NoError(t, cache.DeleteAccount(ctx, 42))
	require.NoError(t, cache.SetAccount(ctx, &recoveredNew))
	require.NoError(t, cache.SetAccount(ctx, &service.Account{ID: 42}))
	gone, err := cache.GetAccount(ctx, 42)
	require.NoError(t, err)
	require.Nil(t, gone)
	require.False(t, mr.Exists(schedulerAccountMetaKey("42")))
}

func TestSchedulerCacheStaleBucketSnapshotCannotEraseRecovery(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	cache := NewSchedulerCache(rdb).(*schedulerCache)
	ctx := context.Background()

	now := time.Now().UTC().Truncate(time.Microsecond)
	acctA := service.Account{
		ID: 101, Name: "relay-A", Platform: service.PlatformAnthropic, Type: service.AccountTypeAPIKey,
		Status: service.StatusActive, Schedulable: true, UpdatedAt: now,
		Extra: map[string]any{"anytoken_relay_cache_ver": float64(3)},
	}
	acctB := service.Account{
		ID: 102, Name: "relay-B", Platform: service.PlatformAnthropic, Type: service.AccountTypeAPIKey,
		Status: service.StatusActive, Schedulable: true, UpdatedAt: now,
		Extra: map[string]any{"anytoken_relay_cache_ver": float64(1)},
	}

	t.Run("fallback_SetSnapshot_fenced_after_recovery_publish", func(t *testing.T) {
		bucket := service.SchedulerBucket{GroupID: 20, Platform: service.PlatformAnthropic, Mode: service.SchedulerModeSingle}
		staleToken, err := cache.CaptureBucketWriteToken(ctx, bucket)
		require.NoError(t, err)

		// Recovery outbox captures a newer token and publishes [A, B].
		freshToken, err := cache.CaptureBucketWriteToken(ctx, bucket)
		require.NoError(t, err)
		require.Greater(t, freshToken.Version, staleToken.Version)
		require.NoError(t, cache.SetSnapshot(ctx, bucket, freshToken, []service.Account{acctA, acctB}))

		// Delayed fallback writer holding stale [B] must be rejected.
		err = cache.SetSnapshot(ctx, bucket, staleToken, []service.Account{acctB})
		require.ErrorIs(t, err, service.ErrSchedulerBucketWriteFenced)

		got, hit, err := cache.GetSnapshot(ctx, bucket)
		require.NoError(t, err)
		require.True(t, hit)
		require.Len(t, got, 2, "stale fallback snapshot omitting recovered relay A must not overwrite [A, B]")
		require.Equal(t, []int64{101, 102}, []int64{got[0].ID, got[1].ID})
	})

	t.Run("shared_query_rebuild_SetSnapshotAndReturnAccountIDs_and_ByAccountIDs_fenced", func(t *testing.T) {
		single := service.SchedulerBucket{GroupID: 21, Platform: service.PlatformAnthropic, Mode: service.SchedulerModeSingle}
		mixed := service.SchedulerBucket{GroupID: 21, Platform: service.PlatformAnthropic, Mode: service.SchedulerModeMixed}

		staleSingle, err := cache.CaptureBucketWriteToken(ctx, single)
		require.NoError(t, err)
		staleMixed, err := cache.CaptureBucketWriteToken(ctx, mixed)
		require.NoError(t, err)

		// Recovery rebuild publishes [A, B] to both buckets.
		freshSingle, err := cache.CaptureBucketWriteToken(ctx, single)
		require.NoError(t, err)
		ids, err := cache.SetSnapshotAndReturnAccountIDs(ctx, single, freshSingle, []service.Account{acctA, acctB})
		require.NoError(t, err)
		require.Equal(t, []int64{101, 102}, ids)

		freshMixed, err := cache.CaptureBucketWriteToken(ctx, mixed)
		require.NoError(t, err)
		require.NoError(t, cache.SetSnapshotByAccountIDs(ctx, mixed, freshMixed, ids))

		// Delayed shared-query writer with stale [B] must be fenced on both paths.
		_, err = cache.SetSnapshotAndReturnAccountIDs(ctx, single, staleSingle, []service.Account{acctB})
		require.ErrorIs(t, err, service.ErrSchedulerBucketWriteFenced)
		err = cache.SetSnapshotByAccountIDs(ctx, mixed, staleMixed, []int64{acctB.ID})
		require.ErrorIs(t, err, service.ErrSchedulerBucketWriteFenced)

		for _, b := range []service.SchedulerBucket{single, mixed} {
			got, hit, err := cache.GetSnapshot(ctx, b)
			require.NoError(t, err)
			require.True(t, hit)
			require.Len(t, got, 2)
			require.Equal(t, []int64{101, 102}, []int64{got[0].ID, got[1].ID})
		}
	})

	t.Run("reopen_reserved_version_and_evicted_version_counter_clamp", func(t *testing.T) {
		bucket := service.SchedulerBucket{GroupID: 22, Platform: service.PlatformAnthropic, Mode: service.SchedulerModeSingle}
		require.NoError(t, cache.RetireBucket(ctx, bucket))
		reopened, err := cache.ReopenBucket(ctx, bucket)
		require.NoError(t, err)
		staleReserved, err := cache.ReserveBucketWriteVersion(ctx, bucket, reopened)
		require.NoError(t, err)

		freshToken, err := cache.CaptureBucketWriteToken(ctx, bucket)
		require.NoError(t, err)
		require.NoError(t, cache.SetSnapshot(ctx, bucket, freshToken, []service.Account{acctA, acctB}))

		err = cache.SetSnapshot(ctx, bucket, staleReserved, []service.Account{acctB})
		require.ErrorIs(t, err, service.ErrSchedulerBucketWriteFenced)

		// Counter eviction with multiple outstanding reservations (V10 active -> V11 & V12 reserved ->
		// sched:ver evicted -> recovery captures new epoch and publishes [A, B] -> both V11 and V12
		// are fenced on validate and activate, with completely disjoint snapshot keys).
		evictBucket := service.SchedulerBucket{GroupID: 23, Platform: service.PlatformAnthropic, Mode: service.SchedulerModeSingle}
		baseTok, err := cache.CaptureBucketWriteToken(ctx, evictBucket)
		require.NoError(t, err)
		require.NoError(t, cache.SetSnapshot(ctx, evictBucket, baseTok, []service.Account{acctB}))

		// Reserve two outstanding writers in epoch 1 (simulating V11 & V12).
		writer1Tok, err := cache.CaptureBucketWriteToken(ctx, evictBucket)
		require.NoError(t, err)
		writer2Tok, err := cache.CaptureBucketWriteToken(ctx, evictBucket)
		require.NoError(t, err)
		require.Equal(t, baseTok.Epoch, writer1Tok.Epoch)
		require.Greater(t, writer2Tok.Version, writer1Tok.Version)

		// Writer 1 even passes allocateSnapshotVersion and writes its ZSET BEFORE eviction.
		writer1VerStr, err := cache.allocateSnapshotVersion(ctx, evictBucket, writer1Tok)
		require.NoError(t, err)
		_, err = cache.writeSnapshotVersionAndReturnAccountIDs(ctx, evictBucket, writer1VerStr, []service.Account{acctB})
		require.NoError(t, err)

		// Redis evicts sched:ver:<bucket>.
		mr.Del(schedulerBucketKey(schedulerVersionPrefix, evictBucket))

		// Recovery captures a new token: epoch MUST advance, giving a disjoint snapshot key and fencing epoch 1.
		recTok, err := cache.CaptureBucketWriteToken(ctx, evictBucket)
		require.NoError(t, err)
		require.Greater(t, recTok.Epoch, writer2Tok.Epoch, "evicting sched:ver must advance bucket epoch to fence outstanding reservations")
		require.NoError(t, cache.SetSnapshot(ctx, evictBucket, recTok, []service.Account{acctA, acctB}))

		// Writer 2 (higher numeric version from evicted epoch 1) MUST be fenced.
		require.ErrorIs(t, cache.SetSnapshot(ctx, evictBucket, writer2Tok, []service.Account{acctB}), service.ErrSchedulerBucketWriteFenced)
		// Writer 1 (already passed validation before eviction) MUST be fenced on activation without touching recovery's snapshot.
		require.ErrorIs(t, cache.activateSnapshotVersion(ctx, evictBucket, writer1Tok, writer1VerStr), service.ErrSchedulerBucketWriteFenced)

		gotEvict, hit, err := cache.GetSnapshot(ctx, evictBucket)
		require.NoError(t, err)
		require.True(t, hit)
		require.Len(t, gotEvict, 2, "stale epoch-1 reservations must never roll back recovery after sched:ver eviction")
		require.Equal(t, []int64{101, 102}, []int64{gotEvict[0].ID, gotEvict[1].ID})

		// Evicting sched:ver BEFORE any snapshot activates (active == nil):
		// ReserveBucketWriteVersion MUST reject stale reopened token, and a fresh ReopenBucket bumps epoch & recovers cleanly.
		noActiveBucket := service.SchedulerBucket{GroupID: 24, Platform: service.PlatformAnthropic, Mode: service.SchedulerModeSingle}
		reopen1, err := cache.ReopenBucket(ctx, noActiveBucket)
		require.NoError(t, err)
		staleCap, err := cache.CaptureBucketWriteToken(ctx, noActiveBucket)
		require.NoError(t, err)
		mr.Del(schedulerBucketKey(schedulerVersionPrefix, noActiveBucket))
		_, err = cache.ReserveBucketWriteVersion(ctx, noActiveBucket, reopen1)
		require.ErrorIs(t, err, service.ErrSchedulerBucketWriteFenced, "missing sched:ver must fence ReserveBucketWriteVersion even before first active snapshot")
		reopen2, err := cache.ReopenBucket(ctx, noActiveBucket)
		require.NoError(t, err)
		require.Greater(t, reopen2.Epoch, reopen1.Epoch)
		reopen2Res, err := cache.ReserveBucketWriteVersion(ctx, noActiveBucket, reopen2)
		require.NoError(t, err)
		require.NoError(t, cache.SetSnapshot(ctx, noActiveBucket, reopen2Res, []service.Account{acctA, acctB}))
		require.ErrorIs(t, cache.SetSnapshot(ctx, noActiveBucket, staleCap, []service.Account{acctB}), service.ErrSchedulerBucketWriteFenced)

		// Evicting sched:epoch while sched:ver survives and active == nil:
		// CaptureBucketWriteToken keeps sched:ver strictly monotonic so prior in-flight tokens from any epoch are fenced.
		epochEvictBucket := service.SchedulerBucket{GroupID: 25, Platform: service.PlatformAnthropic, Mode: service.SchedulerModeSingle}
		_, err = cache.ReopenBucket(ctx, epochEvictBucket)
		require.NoError(t, err)
		require.NoError(t, cache.RetireBucket(ctx, epochEvictBucket))
		_, err = cache.ReopenBucket(ctx, epochEvictBucket)
		require.NoError(t, err)
		priorTok, err := cache.CaptureBucketWriteToken(ctx, epochEvictBucket)
		require.NoError(t, err)
		require.Equal(t, int64(2), priorTok.Epoch)
		mr.Del(schedulerBucketKey(schedulerEpochPrefix, epochEvictBucket))
		afterEpochEvict, err := cache.CaptureBucketWriteToken(ctx, epochEvictBucket)
		require.NoError(t, err)
		require.Greater(t, afterEpochEvict.Version, priorTok.Version)
		require.NoError(t, cache.SetSnapshot(ctx, epochEvictBucket, afterEpochEvict, []service.Account{acctA, acctB}))
		require.ErrorIs(t, cache.SetSnapshot(ctx, epochEvictBucket, priorTok, []service.Account{acctB}), service.ErrSchedulerBucketWriteFenced)
	})
}

// Verifies two concurrent PostgreSQL sessions racing single-account PUT (with
// group replacement) against standalone BindGroups on a relay account do not
// trigger 40P01 deadlocks when the AFTER DELETE/INSERT account_groups trigger
// updates the parent accounts row.
func TestRelayGroupMutationLockOrderConcurrencyPostgres(t *testing.T) {
	dsn := os.Getenv("TEST_RELAY_AUTH_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set TEST_RELAY_AUTH_POSTGRES_DSN for the PostgreSQL lock-order regression")
	}
	ctx := context.Background()
	schemaName := "relay_lock_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	adminDB, err := sql.Open("postgres", dsn)
	require.NoError(t, err)
	defer adminDB.Close()
	_, err = adminDB.ExecContext(ctx, "CREATE SCHEMA "+pq.QuoteIdentifier(schemaName))
	require.NoError(t, err)
	defer func() {
		_, _ = adminDB.ExecContext(context.Background(), "DROP SCHEMA IF EXISTS "+pq.QuoteIdentifier(schemaName)+" CASCADE")
	}()

	schemaDB := openRelayTestSchema(t, ctx, dsn, schemaName)
	defer schemaDB.Close()
	schemaDB.SetMaxOpenConns(8)

	_, err = schemaDB.ExecContext(ctx, `
		CREATE TABLE groups(id bigint PRIMARY KEY, deleted_at timestamptz);
		CREATE TABLE accounts(
			id bigint PRIMARY KEY,
			status text NOT NULL,
			schedulable boolean NOT NULL,
			error_message text NOT NULL DEFAULT '',
			deleted_at timestamptz,
			platform text NOT NULL,
			type text NOT NULL,
			credentials jsonb NOT NULL DEFAULT '{}'::jsonb,
			extra jsonb NOT NULL DEFAULT '{}'::jsonb,
			proxy_id bigint,
			updated_at timestamptz NOT NULL DEFAULT now()
		);
		CREATE TABLE account_groups(
			account_id bigint NOT NULL REFERENCES accounts(id),
			group_id bigint NOT NULL REFERENCES groups(id),
			priority int NOT NULL DEFAULT 1,
			created_at timestamptz NOT NULL DEFAULT now(),
			PRIMARY KEY (account_id, group_id)
		);
		CREATE TABLE scheduler_outbox(
			id bigserial PRIMARY KEY,
			event_type text NOT NULL,
			account_id bigint,
			group_id bigint,
			payload jsonb,
			created_at timestamptz NOT NULL DEFAULT now()
		);
	`)
	require.NoError(t, err)

	m258, err := migrations.FS.ReadFile("258_relay_auth_hold.sql")
	require.NoError(t, err)
	m259, err := migrations.FS.ReadFile("259_relay_auth_hold_epoch_and_key_fp.sql")
	require.NoError(t, err)
	_, err = schemaDB.ExecContext(ctx, string(m258))
	require.NoError(t, err)
	_, err = schemaDB.ExecContext(ctx, string(m259))
	require.NoError(t, err)

	_, err = schemaDB.ExecContext(ctx, `
		INSERT INTO groups(id) VALUES (101), (102), (103);
		INSERT INTO accounts(id, status, schedulable, platform, type, credentials, extra)
		VALUES (42, 'active', true, 'anthropic', 'apikey', '{"base_url":"https://region","api_key":"saved"}',
		        '{"anytoken_relay_node_code":"N","anytoken_cluster_code":"P"}');
		INSERT INTO account_groups(account_id, group_id, priority) VALUES (42, 101, 1);
	`)
	require.NoError(t, err)

	entClient := dbent.NewClient(dbent.Driver(entsql.OpenDB(dialect.Postgres, schemaDB)))
	repo := newAccountRepositoryWithSQL(entClient, schemaDB, nil)

	const iterations = 40
	errCh := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(2)

	// Session A: simulates single-account PUT lock order: groups -> accounts FOR NO KEY UPDATE -> bindGroupsInTx.
	go func() {
		defer wg.Done()
		for i := 0; i < iterations; i++ {
			targetGroups := []int64{101, 102}
			if i%2 == 1 {
				targetGroups = []int64{102, 103}
			}
			tx, txErr := entClient.Tx(ctx)
			if txErr != nil {
				errCh <- txErr
				return
			}
			txClient := tx.Client()
			if err := lockLiveGroups(ctx, txClient, targetGroups); err != nil {
				_ = tx.Rollback()
				errCh <- err
				return
			}
			if err := lockAccountsForGroupMutation(ctx, txClient, []int64{42}); err != nil {
				_ = tx.Rollback()
				errCh <- err
				return
			}
			if _, err := txClient.ExecContext(ctx, "UPDATE accounts SET updated_at = clock_timestamp() WHERE id = 42"); err != nil {
				_ = tx.Rollback()
				errCh <- err
				return
			}
			if err := repo.bindGroupsInTx(ctx, txClient, 42, targetGroups); err != nil {
				_ = tx.Rollback()
				errCh <- err
				return
			}
			if err := tx.Commit(); err != nil {
				errCh <- err
				return
			}
		}
	}()

	// Session B: exercises real repository BindGroups concurrently on the same account and overlapping groups.
	go func() {
		defer wg.Done()
		for i := 0; i < iterations; i++ {
			targetGroups := []int64{101, 103}
			if i%2 == 1 {
				targetGroups = []int64{101}
			}
			if err := repo.BindGroups(ctx, 42, targetGroups); err != nil {
				errCh <- err
				return
			}
		}
	}()

	wg.Wait()
	close(errCh)
	for err := range errCh {
		require.NoError(t, err, "concurrent single-account PUT and standalone BindGroups must never deadlock (40P01)")
	}
}

// Verifies the three-session PostgreSQL READ COMMITTED scenario where bulk group
// clear (DeleteAccountGroupsByGroupID), concurrent AddToGroup, bulk account bind
// (BindAccountsToGroup), and source-group copy (CreateFromSource) race on the
// same group and relay accounts without triggering 40P01 deadlocks.
func TestRelayBulkGroupClearThreeSessionLockOrderPostgres(t *testing.T) {
	dsn := os.Getenv("TEST_RELAY_AUTH_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set TEST_RELAY_AUTH_POSTGRES_DSN for the PostgreSQL bulk group lock-order regression")
	}
	ctx := context.Background()
	schemaName := "relay_bulk_lock_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	adminDB, err := sql.Open("postgres", dsn)
	require.NoError(t, err)
	defer adminDB.Close()
	_, err = adminDB.ExecContext(ctx, "CREATE SCHEMA "+pq.QuoteIdentifier(schemaName))
	require.NoError(t, err)
	defer func() {
		_, _ = adminDB.ExecContext(context.Background(), "DROP SCHEMA IF EXISTS "+pq.QuoteIdentifier(schemaName)+" CASCADE")
	}()

	schemaDB := openRelayTestSchema(t, ctx, dsn, schemaName)
	defer schemaDB.Close()
	schemaDB.SetMaxOpenConns(12)

	entClient := dbent.NewClient(dbent.Driver(entsql.OpenDB(dialect.Postgres, schemaDB)))
	require.NoError(t, entClient.Schema.Create(ctx))
	_, err = schemaDB.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS scheduler_outbox(
			id bigserial PRIMARY KEY,
			event_type text NOT NULL,
			account_id bigint,
			group_id bigint,
			payload jsonb,
			dedup_key text,
			created_at timestamptz NOT NULL DEFAULT now()
		);
		CREATE UNIQUE INDEX IF NOT EXISTS idx_scheduler_outbox_pending_dedup_key
			ON scheduler_outbox (dedup_key)
			WHERE dedup_key IS NOT NULL;
	`)
	require.NoError(t, err)

	m258, err := migrations.FS.ReadFile("258_relay_auth_hold.sql")
	require.NoError(t, err)
	m259, err := migrations.FS.ReadFile("259_relay_auth_hold_epoch_and_key_fp.sql")
	require.NoError(t, err)
	_, err = schemaDB.ExecContext(ctx, string(m258))
	require.NoError(t, err)
	_, err = schemaDB.ExecContext(ctx, string(m259))
	require.NoError(t, err)

	accRepo := newAccountRepositoryWithSQL(entClient, schemaDB, nil)
	grpRepo := NewGroupRepository(entClient, schemaDB).(*groupRepository)

	g101 := &service.Group{
		Name:             "g101",
		Platform:         service.PlatformAnthropic,
		RateMultiplier:   1,
		Status:           service.StatusActive,
		SubscriptionType: service.SubscriptionTypeStandard,
	}
	require.NoError(t, grpRepo.Create(ctx, g101))
	groupID := g101.ID

	acc10 := &service.Account{
		Name:        "r10",
		Platform:    service.PlatformAnthropic,
		Type:        service.AccountTypeAPIKey,
		Status:      service.StatusActive,
		Schedulable: true,
		Concurrency: 1,
		Priority:    1,
		Credentials: map[string]any{"base_url": "https://region", "api_key": "k10"},
		Extra:       map[string]any{"anytoken_relay_node_code": "N1", "anytoken_cluster_code": "P1"},
	}
	require.NoError(t, accRepo.Create(ctx, acc10))
	acc20 := &service.Account{
		Name:        "r20",
		Platform:    service.PlatformAnthropic,
		Type:        service.AccountTypeAPIKey,
		Status:      service.StatusActive,
		Schedulable: true,
		Concurrency: 1,
		Priority:    1,
		Credentials: map[string]any{"base_url": "https://region", "api_key": "k20"},
		Extra:       map[string]any{"anytoken_relay_node_code": "N2", "anytoken_cluster_code": "P2"},
	}
	require.NoError(t, accRepo.Create(ctx, acc20))
	require.NoError(t, accRepo.AddToGroup(ctx, acc20.ID, groupID, 1))

	const iterations = 40
	errCh := make(chan error, 4)
	var wg sync.WaitGroup
	wg.Add(4)

	// Session 1: bulk clear group.
	go func() {
		defer wg.Done()
		for i := 0; i < iterations; i++ {
			if _, err := grpRepo.DeleteAccountGroupsByGroupID(ctx, groupID); err != nil {
				errCh <- err
				return
			}
		}
	}()

	// Session 2: concurrent single-account AddToGroup on acc10 (ignores PK duplicate when already bound).
	go func() {
		defer wg.Done()
		for i := 0; i < iterations; i++ {
			err := accRepo.AddToGroup(ctx, acc10.ID, groupID, 1)
			if err != nil && !strings.Contains(err.Error(), "duplicate key") && !dbent.IsConstraintError(err) {
				errCh <- err
				return
			}
		}
	}()

	// Session 3: bulk bind accounts [acc10, acc20] into group.
	go func() {
		defer wg.Done()
		for i := 0; i < iterations; i++ {
			if err := grpRepo.BindAccountsToGroup(ctx, groupID, []int64{acc10.ID, acc20.ID}); err != nil {
				errCh <- err
				return
			}
		}
	}()

	// Session 4: source-group account copy from group.
	go func() {
		defer wg.Done()
		for i := 0; i < iterations; i++ {
			g := &service.Group{
				Name:             "copy-" + uuid.NewString(),
				Platform:         service.PlatformAnthropic,
				RateMultiplier:   1,
				Status:           service.StatusActive,
				SubscriptionType: service.SubscriptionTypeStandard,
			}
			if err := grpRepo.CreateFromSource(ctx, g, groupID); err != nil {
				errCh <- err
				return
			}
		}
	}()

	wg.Wait()
	close(errCh)
	for err := range errCh {
		require.NoError(t, err, "concurrent bulk clear, AddToGroup, BindAccountsToGroup, and CreateFromSource must never deadlock (40P01)")
	}
}

// Verifies the real restricted-admin ScopedAdminWrite transaction path racing
// group updates (including retaining an existing group) against concurrent bulk
// DeleteAccountGroupsByGroupID and BindAccountsToGroup without 40P01 deadlocks.
func TestRelayScopedAdminWriteGroupLockOrderConcurrencyPostgres(t *testing.T) {
	dsn := os.Getenv("TEST_RELAY_AUTH_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set TEST_RELAY_AUTH_POSTGRES_DSN for the PostgreSQL restricted-admin lock-order regression")
	}
	ctx := context.Background()
	schemaName := "relay_scoped_lock_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	adminDB, err := sql.Open("postgres", dsn)
	require.NoError(t, err)
	defer adminDB.Close()
	_, err = adminDB.ExecContext(ctx, "CREATE SCHEMA "+pq.QuoteIdentifier(schemaName))
	require.NoError(t, err)
	defer func() {
		_, _ = adminDB.ExecContext(context.Background(), "DROP SCHEMA IF EXISTS "+pq.QuoteIdentifier(schemaName)+" CASCADE")
	}()

	schemaDB := openRelayTestSchema(t, ctx, dsn, schemaName)
	defer schemaDB.Close()
	schemaDB.SetMaxOpenConns(12)

	entClient := dbent.NewClient(dbent.Driver(entsql.OpenDB(dialect.Postgres, schemaDB)))
	require.NoError(t, entClient.Schema.Create(ctx))
	_, err = schemaDB.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS scheduler_outbox(
			id bigserial PRIMARY KEY,
			event_type text NOT NULL,
			account_id bigint,
			group_id bigint,
			payload jsonb,
			dedup_key text,
			created_at timestamptz NOT NULL DEFAULT now()
		);
		CREATE UNIQUE INDEX IF NOT EXISTS idx_scheduler_outbox_pending_dedup_key
			ON scheduler_outbox (dedup_key)
			WHERE dedup_key IS NOT NULL;
	`)
	require.NoError(t, err)

	m258, err := migrations.FS.ReadFile("258_relay_auth_hold.sql")
	require.NoError(t, err)
	m259, err := migrations.FS.ReadFile("259_relay_auth_hold_epoch_and_key_fp.sql")
	require.NoError(t, err)
	_, err = schemaDB.ExecContext(ctx, string(m258))
	require.NoError(t, err)
	_, err = schemaDB.ExecContext(ctx, string(m259))
	require.NoError(t, err)

	accRepo := NewAdminAccountRepository(entClient, schemaDB, nil)
	grpRepo := NewAdminGroupRepository(entClient, schemaDB)
	adminSvc := service.NewAdminService(nil, nil, grpRepo, accRepo, nil, nil, nil, nil, nil, nil, nil, nil, nil, entClient, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil)
	scoped := adminSvc.(service.ScopedAdminAccounts)

	gAuth := &service.Group{Name: "auth-1", Platform: service.PlatformAnthropic, RateMultiplier: 1, Status: service.StatusActive, SubscriptionType: service.SubscriptionTypeStandard}
	gOther := &service.Group{Name: "auth-2", Platform: service.PlatformAnthropic, RateMultiplier: 1, Status: service.StatusActive, SubscriptionType: service.SubscriptionTypeStandard}
	gHidden := &service.Group{Name: "hidden", Platform: service.PlatformAnthropic, RateMultiplier: 1, Status: service.StatusActive, SubscriptionType: service.SubscriptionTypeStandard}
	require.NoError(t, grpRepo.Create(ctx, gAuth))
	require.NoError(t, grpRepo.Create(ctx, gOther))
	require.NoError(t, grpRepo.Create(ctx, gHidden))

	acc := &service.Account{
		Name: "relay-scoped", Platform: service.PlatformAnthropic, Type: service.AccountTypeAPIKey,
		Status: service.StatusActive, Schedulable: true, Concurrency: 1, Priority: 1,
		Credentials: map[string]any{"base_url": "https://region", "api_key": "k-scoped"},
		Extra:       map[string]any{"anytoken_relay_node_code": "N1", "anytoken_cluster_code": "P1"},
	}
	require.NoError(t, accRepo.Create(ctx, acc))
	require.NoError(t, accRepo.BindGroups(ctx, acc.ID, []int64{gAuth.ID, gOther.ID, gHidden.ID}))

	principal := &adminaccess.Principal{Policy: adminaccess.Policy{Rules: []adminaccess.Rule{{
		Permissions:  []string{"accounts.groups", "accounts.update"},
		GroupIDs:     []int64{gAuth.ID, gOther.ID},
		AccountTypes: []string{service.AccountTypeAPIKey},
	}}}}
	scopedCtx := adminaccess.WithPrincipal(ctx, principal)

	const iterations = 40
	errCh := make(chan error, 3)
	var wg sync.WaitGroup
	wg.Add(3)

	// Session 1: restricted-admin ScopedAdminWrite retaining gAuth and toggling gOther (plus keeping gHidden).
	go func() {
		defer wg.Done()
		for i := 0; i < iterations; i++ {
			target := []int64{gAuth.ID, gOther.ID}
			if i%3 == 2 {
				target = []int64{}
			} else if i%2 == 1 {
				target = []int64{gAuth.ID}
			}
			raw, _ := json.Marshal(target)
			_, err := scoped.ScopedAdminWrite(scopedCtx, acc.ID, "", map[string]json.RawMessage{"group_ids": raw}, nil)
			if err != nil {
				// If Session 2 temporarily cleared gAuth leaving only gHidden, restricted admin
				// may observe out-of-scope 404 until gAuth/gOther is rebound; never a 40P01 deadlock.
				if strings.Contains(err.Error(), "SCOPED_ACCOUNT_NOT_FOUND") || strings.Contains(err.Error(), "账户不存在") {
					continue
				}
				errCh <- err
				return
			}
		}
	}()

	// Session 2: concurrent bulk clear of gAuth (FOR UPDATE on gAuth -> FOR NO KEY UPDATE on accounts).
	go func() {
		defer wg.Done()
		for i := 0; i < iterations; i++ {
			gid := gAuth.ID
			if i%2 == 1 {
				gid = gHidden.ID
			}
			if _, err := grpRepo.DeleteAccountGroupsByGroupID(ctx, gid); err != nil {
				errCh <- err
				return
			}
		}
	}()

	// Session 3: concurrent bulk bind on gAuth + gOther so gAuth repeatedly becomes populated again.
	go func() {
		defer wg.Done()
		for i := 0; i < iterations; i++ {
			if err := grpRepo.BindAccountsToGroup(ctx, gAuth.ID, []int64{acc.ID}); err != nil {
				errCh <- err
				return
			}
		}
	}()

	wg.Wait()
	close(errCh)
	for err := range errCh {
		require.NoError(t, err, "concurrent ScopedAdminWrite and bulk DeleteAccountGroupsByGroupID must never deadlock (40P01)")
	}

	// After the concurrent clear, removing visible groups must preserve the hidden one.
	require.NoError(t, accRepo.BindGroups(ctx, acc.ID, []int64{gAuth.ID, gHidden.ID}))
	_, err = scoped.ScopedAdminWrite(scopedCtx, acc.ID, "", map[string]json.RawMessage{"group_ids": json.RawMessage("[]")}, nil)
	require.NoError(t, err)
	stored, err := accRepo.GetByID(ctx, acc.ID)
	require.NoError(t, err)
	require.Contains(t, stored.GroupIDs, gHidden.ID)
}

func TestSchedulerRecoveryFencesAcrossEviction(t *testing.T) {
	ctx := context.Background()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	cache := NewSchedulerCache(rdb).(*schedulerCache)
	b := service.SchedulerBucket{GroupID: 84, Platform: service.PlatformOpenAI, Mode: service.SchedulerModeSingle}
	capture := func() service.SchedulerBucketWriteToken {
		tok, err := cache.CaptureBucketWriteToken(ctx, b)
		require.NoError(t, err)
		return tok
	}
	first, second := capture(), capture()
	stage, err := cache.allocateSnapshotVersion(ctx, b, first)
	require.NoError(t, err)
	mr.Del(schedulerBucketKey(schedulerEpochPrefix, b))
	mr.Del(schedulerBucketKey(schedulerVersionPrefix, b))
	fresh := capture()
	require.NotEqual(t, first.Nonce, fresh.Nonce)
	require.NoError(t, cache.SetSnapshotByAccountIDs(ctx, b, fresh, []int64{1, 2}))
	require.NoError(t, cache.writeSnapshotAccountIDs(ctx, b, stage, []int64{3}))
	require.ErrorIs(t, cache.activateSnapshotVersion(ctx, b, first, stage), service.ErrSchedulerBucketFenceLost)
	require.ErrorIs(t, cache.SetSnapshotByAccountIDs(ctx, b, second, []int64{3}), service.ErrSchedulerBucketFenceLost)
	active := rdb.Get(ctx, schedulerBucketKey(schedulerActivePrefix, b)).Val()
	require.Equal(t, []string{"1", "2"}, rdb.ZRange(ctx, schedulerSnapshotKey(b, active), 0, -1).Val())

	delayed, other := capture(), capture()
	stage, err = cache.allocateSnapshotVersion(ctx, b, delayed)
	require.NoError(t, err)
	require.NoError(t, cache.writeSnapshotAccountIDs(ctx, b, stage, []int64{2}))
	require.NoError(t, cache.SetSnapshotByAccountIDs(ctx, b, capture(), []int64{1, 2}))
	mr.Del(schedulerBucketKey(schedulerActivePrefix, b))
	require.ErrorIs(t, cache.activateSnapshotVersion(ctx, b, delayed, stage), service.ErrSchedulerBucketWriteFenced)
	require.ErrorIs(t, cache.SetSnapshotByAccountIDs(ctx, b, other, []int64{2}), service.ErrSchedulerBucketWriteFenced)
	require.False(t, mr.Exists(schedulerBucketKey(schedulerActivePrefix, b)))
	for _, prefix := range []string{schedulerEpochPrefix, schedulerVersionPrefix, schedulerFencePrefix} {
		token := capture()
		mr.Del(schedulerBucketKey(prefix, b))
		require.ErrorIs(t, cache.SetSnapshotByAccountIDs(ctx, b, token, []int64{1, 2}), service.ErrSchedulerBucketFenceLost)
		require.NoError(t, cache.SetSnapshotByAccountIDs(ctx, b, capture(), []int64{1, 2}))
	}
}

func TestRelayOutboxLateCommitPostgres(t *testing.T) {
	dsn := os.Getenv("TEST_RELAY_AUTH_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set TEST_RELAY_AUTH_POSTGRES_DSN")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	admin, err := sql.Open("postgres", dsn)
	require.NoError(t, err)
	defer admin.Close()
	schema := "outbox_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	_, err = admin.ExecContext(ctx, "CREATE SCHEMA "+schema)
	require.NoError(t, err)
	defer admin.Exec("DROP SCHEMA " + schema + " CASCADE")
	db := openRelayTestSchema(t, ctx, dsn, schema)
	defer db.Close()
	_, err = db.ExecContext(ctx, `CREATE TABLE scheduler_outbox (id bigserial PRIMARY KEY, event_type text NOT NULL,account_id bigint,group_id bigint,payload jsonb,dedup_key text,created_at timestamptz DEFAULT now()-interval '1 minute')`)
	require.NoError(t, err)
	migration, err := migrations.FS.ReadFile("260_scheduler_outbox_consumption.sql")
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, string(migration))
	require.NoError(t, err)
	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer tx.Rollback()
	const insert = "INSERT INTO scheduler_outbox(event_type,dedup_key) VALUES ('account_changed',$1)"
	_, err = tx.ExecContext(ctx, insert, "earlier")
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, insert, "later")
	require.NoError(t, err)
	repo := &schedulerOutboxRepository{db: db}
	events, err := repo.ListAfterAndReleaseDedup(ctx, 0, 10)
	require.NoError(t, err)
	require.Len(t, events, 1)
	require.Equal(t, int64(2), events[0].ID)
	require.NoError(t, repo.MarkConsumed(ctx, []int64{2}))
	require.NoError(t, tx.Commit())
	deleted, err := repo.DeleteConsumedUpTo(ctx, 2, 100)
	require.NoError(t, err)
	require.EqualValues(t, 1, deleted)
	for i := 0; i < 2; i++ {
		events, err = repo.ListAfterAndReleaseDedup(ctx, 2, 10)
		require.NoError(t, err)
		require.Len(t, events, 1)
		require.Equal(t, int64(1), events[0].ID)
	}
	require.NoError(t, repo.MarkConsumed(ctx, []int64{1}))
	events, err = repo.ListAfterAndReleaseDedup(ctx, 2, 10)
	require.NoError(t, err)
	require.Empty(t, events)
}
