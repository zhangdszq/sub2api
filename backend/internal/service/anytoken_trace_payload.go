package service

// AnyTokenTracePayload is the normalized end-to-end call trace pushed from Sub2API
// to AnyToken Control Plane (POST /api/internal/traces/ingest).
type AnyTokenTracePayload struct {
	TraceID                    string   `json:"trace_id"`
	UpstreamRequestID          string   `json:"upstream_request_id,omitempty"`
	SessionID                  string   `json:"session_id,omitempty"`
	Sub2ApiUsageID             int64    `json:"sub2api_usage_id"`
	Sub2ApiUserID              int64    `json:"sub2api_user_id"`
	Sub2ApiAPIKeyID            int64    `json:"sub2api_api_key_id"`
	APIKeyName                 string   `json:"api_key_name"`
	APIKeyPrefix               string   `json:"api_key_prefix"`
	Sub2ApiGroupID             *int64   `json:"sub2api_group_id,omitempty"`
	ClusterCode                string   `json:"cluster_code"`
	Sub2ApiAccountID           int64    `json:"sub2api_account_id"`
	SourceAccountID            *int64   `json:"source_account_id,omitempty"`
	SourceAccountCode          string   `json:"source_account_code"`
	SourceAccountEmail         string   `json:"source_account_email"`
	SourceAccountPlan          string   `json:"source_account_plan"`
	SourceEgressIP             string   `json:"source_egress_ip"`
	SourceRegion               string   `json:"source_region"`
	Model                      string   `json:"model"`
	UpstreamModel              string   `json:"upstream_model,omitempty"`
	UpstreamResponseModel      string   `json:"upstream_response_model,omitempty"`
	UpstreamMessageID          string   `json:"upstream_message_id,omitempty"`
	UpstreamCfRay              string   `json:"upstream_cf_ray,omitempty"`
	UpstreamOrgID              string   `json:"upstream_org_id,omitempty"`
	UpstreamQuota5hPct         *float64 `json:"upstream_quota_5h_pct,omitempty"`
	UpstreamQuota5hReset       string   `json:"upstream_quota_5h_reset,omitempty"`
	UpstreamQuota7dPct         *float64 `json:"upstream_quota_7d_pct,omitempty"`
	UpstreamQuota7dReset       string   `json:"upstream_quota_7d_reset,omitempty"`
	InputTokens                int      `json:"input_tokens"`
	OutputTokens               int      `json:"output_tokens"`
	CacheReadTokens            int      `json:"cache_read_tokens"`
	CacheCreationTokens        int      `json:"cache_creation_tokens"`
	TotalTokens                int      `json:"total_tokens"`
	CostUSD                    float64  `json:"cost_usd"`
	OriginalCostUSD            float64  `json:"original_cost_usd"`
	TtftMs                     int      `json:"ttft_ms"`
	TotalLatencyMs             int      `json:"total_latency_ms"`
	CacheHitPct                float64  `json:"cache_hit_pct"`
	ClientIP                   string   `json:"client_ip,omitempty"`
	StatusCode                 int      `json:"status_code"`
	StatusText                 string   `json:"status_text"`
	PoolTier                   string   `json:"pool_tier,omitempty"`
	IsOverflow                 bool     `json:"is_overflow,omitempty"`
	IsOpusDedicated            bool     `json:"is_opus_dedicated,omitempty"`
	FailoverCount              int      `json:"failover_count,omitempty"`
	BackupRestricted           *bool    `json:"backup_tier_restricted,omitempty"`
	RiskGateBlocked            bool     `json:"risk_gate_blocked,omitempty"`
	BlockReason                string   `json:"block_reason,omitempty"`
	StickyBoundAccountID       *int64   `json:"sticky_bound_account_id,omitempty"`
	StickyBoundSourceAccountID *int64   `json:"sticky_bound_source_account_id,omitempty"`
	StickyHonored              *bool    `json:"sticky_honored,omitempty"`
	CalledAt                   string   `json:"called_at"`

	GatewayValidationRejected bool   `json:"gateway_validation_rejected,omitempty"`
	RequestKind               string `json:"request_kind,omitempty"`

	// ClientTraceID equals the X-AnyToken-Trace-Id response header returned to the client.
	ClientTraceID string `json:"client_trace_id,omitempty"`
	// IsStream is nil only when the stream flag was never resolved (pre-parse rejection).
	IsStream           *bool `json:"is_stream,omitempty"`
	StreamInterrupted  bool  `json:"stream_interrupted,omitempty"`
	ClientDisconnected bool  `json:"client_disconnected,omitempty"`
	BillingFailed      bool  `json:"billing_failed,omitempty"`
	// RateMultiplier is the effective per-request rate (peak factor included); usage traces only.
	RateMultiplier        *float64 `json:"rate_multiplier,omitempty"`
	CacheCreation5mTokens int      `json:"cache_creation_5m_tokens"`
	CacheCreation1hTokens int      `json:"cache_creation_1h_tokens"`
	UpstreamRateLimitTier string   `json:"upstream_rate_limit_tier,omitempty"`
	// RelayHop marks a trace reported by the regional hop of an AnyToken relay; the control
	// plane drops it because the primary gateway reports the same request.
	RelayHop bool `json:"relay_hop,omitempty"`

	// CrossPoolOverflow 表示服务账号来自 Key 的溢出分组（OverflowGroupID），见 applyCrossPoolOverflow。
	CrossPoolOverflow bool  `json:"cross_pool_overflow"`
	OverflowGroupID   int64 `json:"overflow_group_id,omitempty"`
}
