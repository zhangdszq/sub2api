-- Optional strict tier restriction; empty preserves existing scheduling.
-- Bound the wait for the table lock without changing the connection's later settings.
SET LOCAL lock_timeout = '3s';
ALTER TABLE groups ADD COLUMN IF NOT EXISTS model_tier_restrictions JSONB NOT NULL DEFAULT '{}'::jsonb;
