CREATE TABLE IF NOT EXISTS gateway_access_events (
    id BIGSERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL,
    client_ip INET NOT NULL,
    status INTEGER NOT NULL,
    upstream INTEGER NOT NULL,
    platform TEXT NOT NULL,
    category TEXT NOT NULL,
    model TEXT NOT NULL,
    route TEXT NOT NULL,
    request_id TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_gateway_access_events_time ON gateway_access_events (occurred_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_gateway_access_events_ip ON gateway_access_events (client_ip, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_gateway_access_events_category ON gateway_access_events (category, occurred_at DESC, id DESC);
CREATE TABLE IF NOT EXISTS gateway_blocked_ips (
    client_ip INET PRIMARY KEY,
    blocked_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
