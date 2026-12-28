-- Only structured, redacted local rejections. No request or response bodies.
ALTER TABLE gateway_access_events ADD COLUMN IF NOT EXISTS local_rejection JSONB;
