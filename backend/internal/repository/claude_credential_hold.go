package repository

import (
	"context"

	"github.com/Wei-Shaw/sub2api/internal/service"
)

var _ service.ClaudeCredentialHoldRepository = (*accountRepository)(nil)

func (r *accountRepository) SetClaudeCredentialVerdict(ctx context.Context, id int64, digest []byte, accepted bool) error {
	result, err := r.sql.ExecContext(ctx, `
		WITH current_account AS (
		    SELECT id, coalesce(temp_unschedulable_reason LIKE 'OAuth 401:%'
		        OR temp_unschedulable_reason = 'Authentication failed (401): invalid or expired credentials'
		        OR temp_unschedulable_reason LIKE 'token refresh retry exhausted:%', false) AS auth_cooldown
		    FROM accounts WHERE id = $1 AND deleted_at IS NULL AND platform = 'anthropic' AND type = 'oauth'
		      AND sha256(convert_to(credentials->>'access_token', 'UTF8')) = $2
		    FOR UPDATE
		), changed AS (
		    UPDATE accounts a SET claude_rejected_token_hash = CASE WHEN $3 THEN NULL ELSE $2::bytea END,
		        temp_unschedulable_until = CASE WHEN $3 AND c.auth_cooldown THEN NULL ELSE a.temp_unschedulable_until END,
		        temp_unschedulable_reason = CASE WHEN $3 AND c.auth_cooldown THEN NULL ELSE a.temp_unschedulable_reason END,
		        updated_at = NOW()
		    FROM current_account c WHERE a.id = c.id
		      AND claude_rejected_token_hash IS DISTINCT FROM $2
		      AND (NOT $3 OR claude_rejected_token_hash IS NOT NULL OR c.auth_cooldown)
		    RETURNING a.id
		)
		INSERT INTO scheduler_outbox (event_type, account_id)
		SELECT $4, id FROM changed`, id, digest, accepted, service.SchedulerOutboxEventAccountChanged)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err == nil && n > 0 {
		r.syncSchedulerAccountSnapshotDetached(ctx, id)
	}
	return err
}

// Resolve the durable credential before dispatch, even when a worker still has
// the old scheduler snapshot or an old token in its local cache.
func (r *accountRepository) ClaudeDispatchToken(ctx context.Context, id int64) (string, error) {
	rows, err := r.sql.QueryContext(ctx, `
		SELECT coalesce(credentials->>'access_token', ''), coalesce(credentials->>'expires_at', '') FROM accounts
		WHERE id = $1 AND deleted_at IS NULL AND platform = 'anthropic' AND type = 'oauth'
		  AND status = 'active' AND schedulable AND claude_rejected_token_hash IS NULL
		  AND (temp_unschedulable_until IS NULL OR temp_unschedulable_until <= NOW())
		  AND (overload_until IS NULL OR overload_until <= NOW())
		  AND (rate_limit_reset_at IS NULL OR rate_limit_reset_at <= NOW())
		  AND (auto_pause_on_expired IS NOT TRUE OR expires_at IS NULL OR expires_at > NOW())`, id)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	if !rows.Next() {
		return "", rows.Err()
	}
	var token, expiry string
	if err := rows.Scan(&token, &expiry); err != nil {
		return "", err
	}
	account := service.Account{Platform: service.PlatformAnthropic, Type: service.AccountTypeOAuth,
		Credentials: map[string]any{"expires_at": expiry}}
	if account.ClaudeCredentialExpired() {
		return "", nil
	}
	return token, nil
}
