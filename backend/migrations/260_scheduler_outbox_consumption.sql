-- IDs are allocated before commit. A high watermark alone misses late commits.
ALTER TABLE scheduler_outbox ADD COLUMN IF NOT EXISTS consumed_at TIMESTAMPTZ;
CREATE INDEX IF NOT EXISTS idx_scheduler_outbox_unconsumed_id
    ON scheduler_outbox (id) WHERE consumed_at IS NULL;
