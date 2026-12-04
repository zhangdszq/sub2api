-- The rejected credential stays blocked until a different credential is confirmed.
-- Keep this state outside administrator-owned scheduling and JSON settings.
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS claude_rejected_token_hash bytea;

CREATE OR REPLACE FUNCTION project_claude_credential_hold() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.claude_rejected_token_hash IS NOT NULL THEN
        NEW.extra := coalesce(NEW.extra, '{}'::jsonb) || '{"claude_oauth_refresh_required":true}'::jsonb;
    ELSIF NEW.extra ? 'claude_oauth_refresh_required' THEN
        NEW.extra := NEW.extra - 'claude_oauth_refresh_required';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS project_claude_credential_hold ON accounts;
CREATE TRIGGER project_claude_credential_hold
BEFORE INSERT OR UPDATE OF extra, claude_rejected_token_hash ON accounts
FOR EACH ROW EXECUTE FUNCTION project_claude_credential_hold();

UPDATE accounts
SET claude_rejected_token_hash = sha256(convert_to(credentials->>'access_token', 'UTF8'))
WHERE platform = 'anthropic' AND type = 'oauth' AND deleted_at IS NULL
  AND status = 'active' AND coalesce(credentials->>'access_token', '') <> ''
  AND (temp_unschedulable_reason LIKE 'OAuth 401:%'
       OR temp_unschedulable_reason = 'Authentication failed (401): invalid or expired credentials');
