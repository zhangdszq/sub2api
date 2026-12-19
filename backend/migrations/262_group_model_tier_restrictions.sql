-- Optional strict tier restriction; empty preserves existing scheduling.
ALTER TABLE groups ADD COLUMN IF NOT EXISTS model_tier_restrictions JSONB NOT NULL DEFAULT '{}'::jsonb;
