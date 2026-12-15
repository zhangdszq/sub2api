-- Follow-up to 258_relay_auth_hold.sql: keep 258 immutable for databases that
-- already applied it, add monotonic relay_auth_epoch and relay_cache_ver fencing,
-- backfill key_fp onto existing genuine holds, and invalidate holds on group reassignments.
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS relay_auth_epoch bigint NOT NULL DEFAULT 0;
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS relay_cache_ver bigint NOT NULL DEFAULT 0;

CREATE OR REPLACE FUNCTION project_relay_auth_hold() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        NEW.relay_cache_ver := 1;
    ELSIF TG_OP = 'UPDATE' THEN
        IF OLD.relay_auth_hold IS NOT NULL AND (
            (NEW.extra->>'anytoken_relay_node_code') IS DISTINCT FROM (OLD.extra->>'anytoken_relay_node_code')
            OR (NEW.extra->>'anytoken_cluster_code') IS DISTINCT FROM (OLD.extra->>'anytoken_cluster_code')
        ) THEN
            NEW.relay_auth_hold := NULL;
        END IF;
        -- Advance the auth epoch whenever an account transitions from stopped to
        -- active+schedulable, fencing pre-recovery in-flight 401s without relying
        -- on updated_at (which live traffic mutates via last_used_at/extra).
        IF NOT (OLD.status = 'active' AND OLD.schedulable)
           AND NEW.status = 'active' AND NEW.schedulable
           AND NEW.relay_auth_epoch = OLD.relay_auth_epoch THEN
            NEW.relay_auth_epoch := OLD.relay_auth_epoch + 1;
        END IF;
        -- Advance the monotonic cache publication version on every scheduling,
        -- rate-limit, auth, or metadata mutation (skipping hot last_used_at-only
        -- touches) so lagging scheduler cache writers cannot roll back newer
        -- holds, recoveries, cooldowns, or group changes.
        IF (
            (to_jsonb(NEW) - 'last_used_at' - 'updated_at' - 'relay_cache_ver' - 'extra')
                IS DISTINCT FROM (to_jsonb(OLD) - 'last_used_at' - 'updated_at' - 'relay_cache_ver' - 'extra')
            OR (coalesce(NEW.extra, '{}'::jsonb) - 'anytoken_relay_cache_ver')
                IS DISTINCT FROM (coalesce(OLD.extra, '{}'::jsonb) - 'anytoken_relay_cache_ver')
        ) AND NEW.relay_cache_ver <= OLD.relay_cache_ver THEN
            NEW.relay_cache_ver := OLD.relay_cache_ver + 1;
        END IF;
    END IF;
    IF NEW.relay_auth_hold IS NOT NULL THEN
        NEW.extra := coalesce(NEW.extra, '{}'::jsonb) || jsonb_build_object(
            'anytoken_relay_auth_hold', NEW.relay_auth_hold - 'probe' - 'observed_ms');
    ELSIF NEW.extra ? 'anytoken_relay_auth_hold' THEN
        NEW.extra := NEW.extra - 'anytoken_relay_auth_hold';
    END IF;
    IF NEW.relay_auth_epoch > 0 THEN
        IF (NEW.extra->>'anytoken_relay_auth_epoch') IS DISTINCT FROM NEW.relay_auth_epoch::text THEN
            NEW.extra := coalesce(NEW.extra, '{}'::jsonb) || jsonb_build_object(
                'anytoken_relay_auth_epoch', NEW.relay_auth_epoch);
        END IF;
    ELSIF NEW.extra ? 'anytoken_relay_auth_epoch' THEN
        NEW.extra := NEW.extra - 'anytoken_relay_auth_epoch';
    END IF;
    IF NEW.relay_cache_ver > 0 THEN
        IF (NEW.extra->>'anytoken_relay_cache_ver') IS DISTINCT FROM NEW.relay_cache_ver::text THEN
            NEW.extra := coalesce(NEW.extra, '{}'::jsonb) || jsonb_build_object(
                'anytoken_relay_cache_ver', NEW.relay_cache_ver);
        END IF;
    ELSIF NEW.extra ? 'anytoken_relay_cache_ver' THEN
        NEW.extra := NEW.extra - 'anytoken_relay_cache_ver';
    END IF;
    RETURN NEW;
END;
$$;

-- PostgreSQL runs same-kind triggers in name order. Project after invalidation.
DROP TRIGGER IF EXISTS project_relay_auth_hold ON accounts;
CREATE TRIGGER project_relay_auth_hold
BEFORE INSERT OR UPDATE ON accounts
FOR EACH ROW EXECUTE FUNCTION project_relay_auth_hold();

-- Initialize cache publication version on existing rows (idempotent).
UPDATE accounts
SET relay_cache_ver = 1
WHERE relay_cache_ver = 0;

-- Backfill domain-separated key_fp onto genuine holds created before 259 so
-- same-ID regional key rotation can detect drift on already-held relays.
UPDATE accounts
SET relay_auth_hold = relay_auth_hold || jsonb_build_object(
    'key_fp',
    encode(sha256(convert_to('relay-key-fp:' || (relay_auth_hold->>'event_id') || ':' || btrim(coalesce(credentials->>'api_key','')), 'UTF8')), 'hex')
)
WHERE deleted_at IS NULL
  AND relay_auth_hold IS NOT NULL
  AND coalesce(relay_auth_hold->>'event_id', '') <> ''
  AND coalesce(relay_auth_hold->>'key_fp', '') = '';

-- Bulk or direct group rebinds (including reassigning account_id from A to B)
-- do not always touch the accounts row. Clear any held relay auth incident and
-- advance relay_auth_epoch/relay_cache_ver on every affected account so stale
-- in-flight 401s or stale cache snapshots from the previous group binding
-- cannot recreate a hold or roll back the change.
CREATE OR REPLACE FUNCTION invalidate_relay_auth_hold_on_group_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP IN ('DELETE', 'UPDATE') AND OLD.account_id IS NOT NULL THEN
        UPDATE accounts
        SET relay_auth_hold = NULL,
            relay_auth_epoch = relay_auth_epoch + 1,
            relay_cache_ver = relay_cache_ver + 1,
            updated_at = clock_timestamp()
        WHERE id = OLD.account_id
          AND deleted_at IS NULL
          AND (relay_auth_hold IS NOT NULL OR coalesce(extra->>'anytoken_relay_node_code', '') <> '');
    END IF;
    IF TG_OP IN ('INSERT', 'UPDATE') AND NEW.account_id IS NOT NULL
       AND (TG_OP <> 'UPDATE' OR NEW.account_id IS DISTINCT FROM OLD.account_id) THEN
        UPDATE accounts
        SET relay_auth_hold = NULL,
            relay_auth_epoch = relay_auth_epoch + 1,
            relay_cache_ver = relay_cache_ver + 1,
            updated_at = clock_timestamp()
        WHERE id = NEW.account_id
          AND deleted_at IS NULL
          AND (relay_auth_hold IS NOT NULL OR coalesce(extra->>'anytoken_relay_node_code', '') <> '');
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
