CREATE TABLE IF NOT EXISTS anytoken_verified_oauth_profiles (
    account_id BIGINT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    account_code TEXT NOT NULL,
    source_proxy_id BIGINT,
    credential_revision TEXT NOT NULL,
    account_uuid UUID NOT NULL,
    org_uuid UUID NOT NULL,
    email_address TEXT NOT NULL,
    verified_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
