-- Only gateway-owned events are recoverable. No backfill from historical errors.
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS relay_auth_hold jsonb;
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS relay_auth_recovered_at timestamptz;
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS relay_auth_epoch bigint NOT NULL DEFAULT 0;

-- A scheduling write (even another explicit OFF), rebind or admin replacement
-- supersedes the incident. Never allow an ordinary extra PUT to mint an event.
CREATE OR REPLACE FUNCTION invalidate_relay_auth_hold() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.relay_auth_hold IS NOT NULL AND NEW.relay_auth_hold = OLD.relay_auth_hold THEN
        NEW.relay_auth_hold := NULL;
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS invalidate_relay_auth_hold ON accounts;
CREATE TRIGGER invalidate_relay_auth_hold
BEFORE UPDATE OF schedulable, status, error_message, platform, type, credentials, proxy_id, deleted_at ON accounts
FOR EACH ROW WHEN (OLD.relay_auth_hold IS NOT NULL)
EXECUTE FUNCTION invalidate_relay_auth_hold();

CREATE OR REPLACE FUNCTION project_relay_auth_hold() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND OLD.relay_auth_hold IS NOT NULL AND (
        (NEW.extra->>'anytoken_relay_node_code') IS DISTINCT FROM (OLD.extra->>'anytoken_relay_node_code')
        OR (NEW.extra->>'anytoken_cluster_code') IS DISTINCT FROM (OLD.extra->>'anytoken_cluster_code')
    ) THEN
        NEW.relay_auth_hold := NULL;
    END IF;
    -- Advance the auth epoch whenever an account transitions from stopped to
    -- active+schedulable, fencing pre-recovery in-flight 401s without relying
    -- on updated_at (which live traffic mutates via last_used_at/extra).
    IF TG_OP = 'UPDATE'
       AND NOT (OLD.status = 'active' AND OLD.schedulable)
       AND NEW.status = 'active' AND NEW.schedulable
       AND NEW.relay_auth_epoch = OLD.relay_auth_epoch THEN
        NEW.relay_auth_epoch := OLD.relay_auth_epoch + 1;
    END IF;
    IF NEW.relay_auth_hold IS NOT NULL THEN
        NEW.extra := coalesce(NEW.extra, '{}'::jsonb) || jsonb_build_object(
            'anytoken_relay_auth_hold', NEW.relay_auth_hold - 'probe' - 'observed_ms');
    ELSIF NEW.extra ? 'anytoken_relay_auth_hold' THEN
        NEW.extra := NEW.extra - 'anytoken_relay_auth_hold';
    END IF;
    IF NEW.relay_auth_epoch > 0 THEN
        NEW.extra := coalesce(NEW.extra, '{}'::jsonb) || jsonb_build_object(
            'anytoken_relay_auth_epoch', NEW.relay_auth_epoch);
    ELSIF NEW.extra ? 'anytoken_relay_auth_epoch' THEN
        NEW.extra := NEW.extra - 'anytoken_relay_auth_epoch';
    END IF;
    RETURN NEW;
END;
$$;

-- PostgreSQL runs same-kind triggers in name order. Project after invalidation.
DROP TRIGGER IF EXISTS project_relay_auth_hold ON accounts;
CREATE TRIGGER project_relay_auth_hold
BEFORE INSERT OR UPDATE OF extra, relay_auth_hold, relay_auth_epoch, schedulable, status, error_message, platform, type, credentials, proxy_id, deleted_at ON accounts
FOR EACH ROW EXECUTE FUNCTION project_relay_auth_hold();

-- Bulk or direct group rebinds do not always write the accounts row. Clear any
-- held relay auth incident atomically when group membership changes.
CREATE OR REPLACE FUNCTION invalidate_relay_auth_hold_on_group_change() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    target_account_id bigint;
BEGIN
    target_account_id := COALESCE(NEW.account_id, OLD.account_id);
    IF target_account_id IS NOT NULL THEN
        UPDATE accounts
        SET relay_auth_hold = NULL, updated_at = clock_timestamp()
        WHERE id = target_account_id AND deleted_at IS NULL AND relay_auth_hold IS NOT NULL;
    END IF;
    RETURN NULL;
END;
$$;

DO $$
BEGIN
    IF to_regclass('account_groups') IS NOT NULL THEN
        DROP TRIGGER IF EXISTS invalidate_relay_auth_hold_on_group_change ON account_groups;
        CREATE TRIGGER invalidate_relay_auth_hold_on_group_change
        AFTER INSERT OR DELETE OR UPDATE OF account_id, group_id ON account_groups
        FOR EACH ROW EXECUTE FUNCTION invalidate_relay_auth_hold_on_group_change();
    END IF;
END;
$$;
