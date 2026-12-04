ALTER TABLE groups
    ADD COLUMN IF NOT EXISTS prompt_passthrough BOOLEAN NOT NULL DEFAULT FALSE;

COMMENT ON COLUMN groups.prompt_passthrough IS
    'When true, skips Claude Code OAuth mimicry and system prompt injection for requests routed through this group (pure prompt passthrough).';
