package repository

import (
	"context"
	"crypto/sha256"
	"log/slog"
	"strings"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/google/uuid"
)

// Only capture a running relay or supersede another owned event within the same
// activation epoch. A delayed 401 from a pre-recovery request or an old credential
// must not re-hold or lock its replacement as manual_only.
const holdRelaySQL = `
WITH changed AS (
    UPDATE accounts SET status='error', schedulable=false, error_message=$2,
        relay_auth_hold=jsonb_build_object('event_id',$3::text,'failed_at',now(),
            'reason','relay_401','was_schedulable',true,
            'manual_only',coalesce((relay_auth_hold->>'manual_only')::boolean,false)
                OR coalesce(relay_auth_recovered_at > now()-interval '30 minutes',false),
            'key_fp',encode(sha256(convert_to($12::text || $3::text || ':' || btrim(coalesce(credentials->>'api_key','')),'UTF8')),'hex')),
        updated_at=clock_timestamp()
    WHERE id=$1 AND deleted_at IS NULL AND type='apikey' AND platform=$4
        AND extra->>'anytoken_relay_node_code'=$5 AND extra->>'anytoken_cluster_code'=$6
        AND credentials->>'base_url'=$7 AND sha256(convert_to(btrim(coalesce(credentials->>'api_key','')),'UTF8'))=$8
        AND proxy_id IS NOT DISTINCT FROM $9
        AND relay_auth_epoch=$11
        AND ((status='active' AND schedulable AND coalesce(error_message,'')='')
             OR (status='error' AND NOT schedulable AND relay_auth_hold IS NOT NULL))
    RETURNING id
)
INSERT INTO scheduler_outbox(event_type,account_id) SELECT $10,id FROM changed`

func (r *accountRepository) HoldRelayAuth(ctx context.Context, a *service.Account, event string) (bool, error) {
	digest := sha256.Sum256([]byte(strings.TrimSpace(a.GetCredential("api_key"))))
	return r.changeRelayAuth(ctx, a.ID, holdRelaySQL, service.RelayAuthError, event, a.Platform,
		a.GetExtraString("anytoken_relay_node_code"), a.GetExtraString("anytoken_cluster_code"),
		a.GetCredential("base_url"), digest[:], a.ProxyID, service.SchedulerOutboxEventAccountChanged,
		a.RelayAuthEpoch(), service.RelayKeyFingerprintPrefix)
}

// The same row serves as the cross-replica fence. A failed check removes
// earlier evidence. Rapid repeats neither advance nor postpone the first
// sample. The proof is private and never projected into the account DTO.
const recordRelayProbeSQL = `
UPDATE accounts SET updated_at=clock_timestamp(), relay_auth_hold =
    (relay_auth_hold - 'probe') || jsonb_build_object('observed_ms',$7::bigint) || CASE
        WHEN NOT $4::boolean THEN '{}'::jsonb
        WHEN relay_auth_hold->'probe'->>'scope'=$5
            AND (relay_auth_hold->'probe'->>'first_at')::timestamptz >= now()-interval '120 seconds'
        THEN jsonb_build_object('probe',jsonb_build_object(
            'scope',$5::text,'first_at',relay_auth_hold->'probe'->>'first_at',
            'window_id',coalesce(relay_auth_hold->'probe'->>'window_id',relay_auth_hold->'probe'->>'first_at'),
            'at',now(),
            'id',CASE WHEN (relay_auth_hold->'probe'->>'first_at')::timestamptz <= now()-interval '30 seconds' THEN $6::text END))
        ELSE jsonb_build_object('probe',jsonb_build_object('scope',$5::text,'first_at',now(),'window_id',$8::text))
    END
WHERE id=$1 AND (updated_at=$2 OR NOT $4::boolean) AND relay_auth_hold->>'event_id'=$3
    AND coalesce((relay_auth_hold->>'observed_ms')::bigint,0) < $7::bigint
    AND status='error' AND NOT schedulable AND deleted_at IS NULL
    AND relay_auth_hold->>'manual_only'='false'
RETURNING coalesce(relay_auth_hold->'probe'->>'id',''),
          coalesce(relay_auth_hold->'probe'->>'window_id','')`

func (r *accountRepository) RecordRelayProbe(ctx context.Context, a *service.Account, q service.RelayAuthCheck, passed bool) (string, string, bool, error) {
	rows, err := r.sql.QueryContext(ctx, recordRelayProbeSQL, a.ID, a.UpdatedAt, q.EventID, passed, q.Scope(), uuid.NewString(), q.ObservedMS, uuid.NewString())
	if err != nil {
		return "", "", false, err
	}
	defer rows.Close()
	if !rows.Next() {
		return "", "", false, rows.Err()
	}
	var proof, windowID string
	if err := rows.Scan(&proof, &windowID); err != nil {
		return "", "", false, err
	}
	return proof, windowID, true, rows.Err()
}

const recoverRelaySQL = `
WITH changed AS (
    UPDATE accounts SET status='active',schedulable=true,error_message='',
        relay_auth_hold=NULL,relay_auth_recovered_at=now(),
        relay_auth_epoch=relay_auth_epoch+1,updated_at=clock_timestamp()
    WHERE id=$1 AND updated_at=$2 AND deleted_at IS NULL AND type='apikey'
        AND status='error' AND NOT schedulable AND error_message=$3
        AND relay_auth_hold->>'event_id'=$4 AND relay_auth_hold->>'manual_only'='false'
        AND relay_auth_hold->>'was_schedulable'='true'
        AND relay_auth_hold->'probe'->>'scope'=$5 AND relay_auth_hold->'probe'->>'id'=$6
        AND (relay_auth_hold->>'observed_ms')::bigint=$7::bigint
        AND (relay_auth_hold->'probe'->>'at')::timestamptz >= now()-interval '15 seconds'
        AND to_timestamp($7::double precision / 1000) BETWEEN now()-interval '15 seconds' AND now()+interval '2 seconds'
        AND (temp_unschedulable_until IS NULL OR temp_unschedulable_until<=now())
        AND (overload_until IS NULL OR overload_until<=now())
        AND (rate_limit_reset_at IS NULL OR rate_limit_reset_at<=now())
        AND (auto_pause_on_expired IS NOT TRUE OR expires_at IS NULL OR expires_at>now())
    RETURNING id
)
INSERT INTO scheduler_outbox(event_type,account_id) SELECT $8,id FROM changed`

func (r *accountRepository) RecoverRelayAuth(ctx context.Context, a *service.Account, q service.RelayAuthCheck) (bool, error) {
	applied, err := r.changeRelayAuth(ctx, a.ID, recoverRelaySQL, a.UpdatedAt, service.RelayAuthError, q.EventID, q.Scope(),
		q.ProbeID, q.ObservedMS, service.SchedulerOutboxEventAccountChanged)
	if applied && r.schedulerCache != nil {
		// The transaction has already committed. If the cache lags, the
		// outbox repairs it. Never issue another unconditional state change.
		verify, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		cached, readErr := r.schedulerCache.GetAccount(verify, a.ID)
		if readErr != nil || cached == nil || !cached.IsSchedulable() || cached.ErrorMessage != "" ||
			cached.RelayAuthEpoch() <= a.RelayAuthEpoch() ||
			cached.GetExtraString("anytoken_relay_node_code") != q.Node || cached.GetExtraString("anytoken_cluster_code") != q.Pool {
			slog.Warn("relay_auth_snapshot_unconfirmed", "relay", a.ID, "event", q.EventID)
		}
	}
	return applied, err
}

func (r *accountRepository) changeRelayAuth(ctx context.Context, id int64, query string, args ...any) (bool, error) {
	result, err := r.sql.ExecContext(ctx, query, append([]any{id}, args...)...)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	if err != nil || count == 0 {
		return false, err
	}
	r.syncSchedulerAccountSnapshotDetached(ctx, id)
	return true, nil
}
