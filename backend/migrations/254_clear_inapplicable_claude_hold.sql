-- Credential holds belong to Anthropic OAuth accounts. Retain unrelated cooldowns.
CREATE OR REPLACE FUNCTION clear_inapplicable_claude_hold() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.claude_rejected_token_hash IS NOT NULL AND
       (NEW.platform <> 'anthropic' OR NEW.type <> 'oauth') THEN
        -- Changing only the label must not re-enable a rejected bearer credential.
        IF NEW.platform = 'anthropic' AND NEW.type = 'setup-token' AND
           (coalesce(NEW.credentials->>'access_token', '') = '' OR
            sha256(convert_to(NEW.credentials->>'access_token', 'UTF8')) = NEW.claude_rejected_token_hash) THEN
            RETURN NEW;
        END IF;
        NEW.claude_rejected_token_hash := NULL;
        NEW.extra := NEW.extra - 'claude_oauth_refresh_required';
        IF NEW.temp_unschedulable_reason LIKE 'OAuth 401:%'
           OR NEW.temp_unschedulable_reason = 'Authentication failed (401): invalid or expired credentials'
           OR NEW.temp_unschedulable_reason LIKE 'token refresh retry exhausted:%' THEN
            NEW.temp_unschedulable_until := NULL;
            NEW.temp_unschedulable_reason := NULL;
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS clear_inapplicable_claude_hold ON accounts;
CREATE TRIGGER clear_inapplicable_claude_hold
BEFORE UPDATE OF platform, type, credentials ON accounts
FOR EACH ROW EXECUTE FUNCTION clear_inapplicable_claude_hold();

WITH repaired AS (
    UPDATE accounts SET type = type, updated_at = NOW()
    WHERE claude_rejected_token_hash IS NOT NULL
      AND deleted_at IS NULL
      AND (platform <> 'anthropic' OR type <> 'oauth')
      AND NOT (
          platform = 'anthropic' AND type = 'setup-token' AND
          (coalesce(credentials->>'access_token', '') = '' OR
           sha256(convert_to(credentials->>'access_token', 'UTF8')) = claude_rejected_token_hash)
      )
    RETURNING id, claude_rejected_token_hash
)
INSERT INTO scheduler_outbox (event_type, account_id)
SELECT 'account_changed', id FROM repaired WHERE claude_rejected_token_hash IS NULL;
