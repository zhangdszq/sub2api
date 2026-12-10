package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/service"
)

// The row version is returned by the same statement that applied the penalty.
// Only an active, schedulable account without an existing hold can grant a
// recovery receipt. Repeated failures invalidate the prior receipt without
// granting either request ownership of a shared penalty.
func (r *accountRepository) ApplyForbiddenPenalty(ctx context.Context, p service.ForbiddenPenalty) (time.Time, error) {
	const ctes = `prior AS (
			SELECT id, status, schedulable, error_message, temp_unschedulable_until
			FROM accounts WHERE id = $1 AND deleted_at IS NULL FOR UPDATE
		), changed AS (
			UPDATE accounts a
			SET status = CASE WHEN $3::timestamptz IS NULL THEN 'error' ELSE a.status END,
			    schedulable = ($3::timestamptz IS NOT NULL),
			    error_message = CASE WHEN $3::timestamptz IS NULL AND prior.status = 'active'
			                         THEN $2 ELSE a.error_message END,
			    temp_unschedulable_until = GREATEST(a.temp_unschedulable_until, $3::timestamptz),
			    temp_unschedulable_reason = CASE WHEN $3::timestamptz IS NOT NULL AND
			          (a.temp_unschedulable_until IS NULL OR a.temp_unschedulable_until <= $3)
			          THEN $2 ELSE a.temp_unschedulable_reason END,
			    updated_at = clock_timestamp()
			FROM prior WHERE a.id = prior.id AND (
				(prior.status = 'active' AND prior.schedulable) OR
				($3::timestamptz IS NULL AND prior.status = 'error' AND NOT prior.schedulable
				 AND prior.error_message LIKE 'Access forbidden (403):%'))
			RETURNING a.id, CASE WHEN prior.status = 'active' AND prior.schedulable
				AND COALESCE(prior.error_message, '') = ''
				AND (prior.temp_unschedulable_until IS NULL OR prior.temp_unschedulable_until <= NOW())
				THEN a.updated_at END AS effective_time
		)`
	return r.gatewayAccountChangeTime(ctx, p.AccountID, ctes, p.AccountID, p.Reason, p.Until)
}

func (r *accountRepository) RevertForbiddenPenalty(ctx context.Context, p service.ForbiddenPenalty) (bool, error) {
	const ctes = `changed AS (
			UPDATE accounts
			SET status = 'active', schedulable = true,
			    error_message = CASE WHEN $3::timestamptz IS NULL THEN NULL ELSE error_message END,
			    temp_unschedulable_until = CASE WHEN $3::timestamptz IS NULL THEN temp_unschedulable_until ELSE NULL END,
			    temp_unschedulable_reason = CASE WHEN $3::timestamptz IS NULL THEN temp_unschedulable_reason ELSE NULL END,
			    updated_at = clock_timestamp()
			WHERE id = $1 AND deleted_at IS NULL AND updated_at = $4
			  AND (($3::timestamptz IS NULL AND status = 'error' AND NOT schedulable AND error_message = $2)
			    OR ($3::timestamptz IS NOT NULL AND status = 'active' AND schedulable
			        AND temp_unschedulable_reason = $2 AND temp_unschedulable_until = $3))
			RETURNING id, updated_at AS effective_time
		)`
	stamp, err := r.gatewayAccountChangeTime(ctx, p.AccountID, ctes, p.AccountID, p.Reason, p.Until, p.Version)
	return !stamp.IsZero(), err
}

// GREATEST is evaluated under PostgreSQL's row lock. An out-of-order failure,
// a restarting worker, or a Redis outage cannot shorten another worker's hold.
func (r *accountRepository) ExtendOverloadDeadline(ctx context.Context, id int64, scope string, until time.Time) (time.Time, error) {
	until = until.UTC().Truncate(time.Microsecond)
	var effective time.Time
	var err error
	if scope == "" {
		const ctes = `changed AS (
			UPDATE accounts SET overload_until = GREATEST(overload_until, $2::timestamptz),
				updated_at = clock_timestamp() WHERE id = $1 AND deleted_at IS NULL
				RETURNING id, overload_until AS effective_time
		)`
		effective, err = r.gatewayAccountChangeTime(ctx, id, ctes, id, until)
	} else {
		const ctes = `prior AS (
			SELECT id,
				CASE WHEN jsonb_typeof(extra) = 'object' THEN extra ELSE '{}'::jsonb END AS base_extra,
				CASE WHEN jsonb_typeof(extra->'model_rate_limits') = 'object' THEN extra->'model_rate_limits' ELSE '{}'::jsonb END AS base_limits,
				CASE WHEN jsonb_typeof(extra->'model_rate_limits'->$2::text) = 'object'
				     THEN NULLIF(BTRIM(extra #>> ARRAY['model_rate_limits',$2::text,'rate_limit_reset_at']), '')::timestamptz
				     END AS existing_reset,
				CASE WHEN jsonb_typeof(extra->'model_rate_limits'->$2::text) = 'object'
				     THEN extra->'model_rate_limits'->$2::text
				     END AS existing_entry
			FROM accounts WHERE id = $1 AND deleted_at IS NULL FOR UPDATE
		), changed AS (
			UPDATE accounts a SET extra = jsonb_set(
				jsonb_set(prior.base_extra, '{model_rate_limits}', prior.base_limits, true),
				ARRAY['model_rate_limits',$2::text],
				CASE WHEN prior.existing_reset IS NOT NULL AND prior.existing_reset >= $3::timestamptz
				     THEN prior.existing_entry
				     ELSE jsonb_build_object(
						'rate_limited_at', to_jsonb(to_char(clock_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')),
						'reason', 'anthropic_529_overload',
						'rate_limit_reset_at', to_jsonb(to_char($3::timestamptz AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')))
				END, true),
				updated_at = clock_timestamp()
			FROM prior WHERE a.id = prior.id
			RETURNING a.id, GREATEST(prior.existing_reset, $3::timestamptz) AS effective_time
		)`
		effective, err = r.gatewayAccountChangeTime(ctx, id, ctes, id, scope, until)
	}
	if err == nil && effective.IsZero() {
		return time.Time{}, service.ErrAccountNotFound
	}
	return effective, err
}

// ExtendModelRateLimitDeadlines applies independent observations from one
// response in one statement. Refreshing the generation even for an equal or
// shorter deadline prevents an older recovery from releasing this observation.
func (r *accountRepository) ExtendModelRateLimitDeadlines(ctx context.Context, id int64, deadlines []service.ModelRateLimitDeadline) error {
	if len(deadlines) == 0 {
		return nil
	}
	payload, err := json.Marshal(deadlines)
	if err != nil {
		return err
	}
	const ctes = `prior AS (
		SELECT id, CASE WHEN jsonb_typeof(extra)='object' THEN extra ELSE '{}'::jsonb END AS base,
			CASE WHEN jsonb_typeof(extra->'model_rate_limits')='object' THEN extra->'model_rate_limits' ELSE '{}'::jsonb END AS limits
		FROM accounts WHERE id=$1 AND deleted_at IS NULL FOR UPDATE
	), observations AS (
		SELECT d.scope, d.until, d.reason, prior.limits->d.scope AS existing,
			NULLIF(prior.limits->d.scope->>'rate_limit_reset_at', '')::timestamptz AS previous_until
		FROM prior CROSS JOIN jsonb_to_recordset($2::jsonb) AS d(scope text, until timestamptz, reason text)
	), merged AS (
		SELECT jsonb_object_agg(scope, jsonb_build_object(
			'rate_limited_at', clock_timestamp(), 'generation', gen_random_uuid(),
			'rate_limit_reset_at', GREATEST(previous_until, until),
			'reason', CASE WHEN previous_until > until THEN existing->>'reason' ELSE reason END)) AS entries
		FROM observations
	), changed AS (
		UPDATE accounts a SET extra=jsonb_set(prior.base, '{model_rate_limits}', prior.limits || merged.entries, true),
			updated_at=clock_timestamp()
		FROM prior, merged WHERE a.id=prior.id RETURNING a.id, a.updated_at AS effective_time
	)`
	stamp, err := r.gatewayAccountChangeTime(ctx, id, ctes, id, string(payload))
	if err == nil && stamp.IsZero() {
		return service.ErrAccountNotFound
	}
	return err
}

// ClearModelRateLimitIfObserved removes only the exact entry checked by the
// caller. Full JSON equality also handles legacy entries without a generation.
func (r *accountRepository) ClearModelRateLimitIfObserved(ctx context.Context, id int64, scope string, observed map[string]any) (bool, error) {
	if len(observed) == 0 || scope == "" {
		return false, nil
	}
	payload, err := json.Marshal(observed)
	if err != nil {
		return false, err
	}
	const ctes = `changed AS (
		UPDATE accounts SET extra=extra #- ARRAY['model_rate_limits',$2::text], updated_at=clock_timestamp()
		WHERE id=$1 AND deleted_at IS NULL AND extra #> ARRAY['model_rate_limits',$2::text] = $3::jsonb
		RETURNING id, updated_at AS effective_time
	)`
	stamp, err := r.gatewayAccountChangeTime(ctx, id, ctes, id, scope, string(payload))
	return !stamp.IsZero(), err
}

// Enqueue the scheduler update in the same statement as the account change.
// An unmatched compare-and-set returns zero time and emits no invalidation.
func (r *accountRepository) gatewayAccountChangeTime(ctx context.Context, id int64, ctes string, args ...any) (time.Time, error) {
	if r == nil || r.sql == nil {
		return time.Time{}, errors.New("account repository sql unavailable")
	}
	const notify = `, queued AS (
		INSERT INTO scheduler_outbox(event_type, account_id)
		SELECT 'account_changed', id FROM changed
	) SELECT effective_time FROM changed`
	rows, err := r.sql.QueryContext(ctx, "WITH "+ctes+notify, args...)
	if err != nil {
		return time.Time{}, err
	}
	defer rows.Close()
	if !rows.Next() {
		return time.Time{}, rows.Err()
	}
	var stamp sql.NullTime
	if err := rows.Scan(&stamp); err != nil {
		return time.Time{}, err
	}
	if err := rows.Close(); err != nil {
		return time.Time{}, err
	}
	r.syncSchedulerAccountSnapshotDetached(ctx, id)
	return stamp.Time, nil
}
