-- Only gateway-owned events are recoverable. No backfill from historical errors.
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS relay_auth_hold jsonb;
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS relay_auth_recovered_at timestamptz;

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
    IF NEW.relay_auth_hold IS NOT NULL THEN
        NEW.extra := coalesce(NEW.extra, '{}'::jsonb) || jsonb_build_object(
            'anytoken_relay_auth_hold', NEW.relay_auth_hold - 'probe' - 'observed_ms');
    ELSIF NEW.extra ? 'anytoken_relay_auth_hold' THEN
        NEW.extra := NEW.extra - 'anytoken_relay_auth_hold';
    END IF;
    RETURN NEW;
END;
$$;

-- PostgreSQL runs same-kind triggers in name order. Project after invalidation.
DROP TRIGGER IF EXISTS project_relay_auth_hold ON accounts;
CREATE TRIGGER project_relay_auth_hold
BEFORE INSERT OR UPDATE OF extra, relay_auth_hold, schedulable, status, error_message, platform, type, credentials, proxy_id, deleted_at ON accounts
FOR EACH ROW EXECUTE FUNCTION project_relay_auth_hold();
