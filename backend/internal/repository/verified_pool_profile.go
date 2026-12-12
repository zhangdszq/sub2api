package repository

import (
	"context"
	"database/sql"

	"github.com/Wei-Shaw/sub2api/internal/service"
)

// Keep operator inventory outside accounts.extra, which also configures request forwarding.
func (r *accountRepository) RecordPoolProfile(ctx context.Context, a *service.Account, p service.PoolProfileFields) error {
	result, err := r.sql.ExecContext(ctx, `
WITH bound AS (
    SELECT id,name,proxy_id FROM accounts WHERE id=$1 AND name=$2 AND deleted_at IS NULL
    AND platform='anthropic' AND type IN ('oauth','setup-token') AND status='active'
    AND proxy_id IS NOT DISTINCT FROM $3::bigint
    AND extra->>'anytoken_account_code'=name AND lower(extra->>'anytoken_email')=lower($7)
    AND coalesce(extra->>'anytoken_account_id','')=$8
    AND encode(sha256(convert_to(credentials->>'access_token','UTF8')),'hex')=$4
    FOR UPDATE
)
INSERT INTO anytoken_verified_oauth_profiles AS inventory
(account_id,account_code,source_proxy_id,credential_revision,account_uuid,org_uuid,email_address)
SELECT id,name,proxy_id,$4,$5::uuid,$6::uuid,$7 FROM bound
ON CONFLICT (account_id) DO UPDATE SET
account_code=EXCLUDED.account_code,source_proxy_id=EXCLUDED.source_proxy_id,
credential_revision=EXCLUDED.credential_revision,email_address=EXCLUDED.email_address,
verified_at=CURRENT_TIMESTAMP
WHERE inventory.account_uuid=EXCLUDED.account_uuid AND inventory.org_uuid=EXCLUDED.org_uuid`,
		a.ID, a.Name, a.ProxyID, service.PoolProfileRevision(a.GetCredential("access_token")), p.Subject, p.Organization, p.Email, a.PoolProfileBindingID())
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return service.ErrPoolProfileConflict
	}
	return nil
}

// Expired attestations stay in the audit table, but are never presented as a current binding.
func (r *accountRepository) ReadPoolProfile(ctx context.Context, id int64) (*service.VerifiedPoolProfile, error) {
	rows, err := r.sql.QueryContext(ctx, `
SELECT a.id,i.account_code,i.account_uuid::text,i.org_uuid::text,i.email_address,i.verified_at,
       coalesce(a.extra->>'anytoken_account_id','')
FROM accounts a JOIN anytoken_verified_oauth_profiles i ON i.account_id=a.id
WHERE a.id=$1 AND a.deleted_at IS NULL AND a.platform='anthropic' AND a.type IN ('oauth','setup-token')
AND a.status='active' AND a.name=i.account_code AND a.extra->>'anytoken_account_code'=i.account_code
AND lower(a.extra->>'anytoken_email')=lower(i.email_address)
AND a.proxy_id IS NOT DISTINCT FROM i.source_proxy_id
AND i.credential_revision=encode(sha256(convert_to(a.credentials->>'access_token','UTF8')),'hex')`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		if e := rows.Err(); e != nil {
			return nil, e
		}
		return nil, sql.ErrNoRows
	}
	var p service.VerifiedPoolProfile
	if err := rows.Scan(&p.AccountID, &p.AccountCode, &p.Fields.Subject, &p.Fields.Organization, &p.Fields.Email, &p.VerifiedAt, &p.PoolID); err != nil {
		return nil, err
	}
	return &p, rows.Err()
}
