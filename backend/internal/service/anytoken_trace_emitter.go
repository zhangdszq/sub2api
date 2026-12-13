package service

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

const (
	anyTokenBridgeURLEnv          = "ANYTOKEN_BRIDGE_URL"
	anyTokenBridgeTokenEnv        = "ANYTOKEN_BRIDGE_TOKEN"
	anyTokenBridgeHeader          = "X-AnyToken-Bridge-Token"
	AnyTokenRelaySourceMetaHeader = "X-AnyToken-Source-Meta"
	AnyTokenTraceIDHeader         = "X-AnyToken-Trace-Id"
	AnyTokenAccountCodeHeader     = "X-AnyToken-Account-Code"
	AnyTokenUpstreamCfRayHeader   = "X-Upstream-Cf-Ray"
	AnyTokenRelayRL5hUtilHeader   = "X-AnyToken-Source-Rl-5h-Util"
	AnyTokenRelayRL5hResetHeader  = "X-AnyToken-Source-Rl-5h-Reset"
	AnyTokenRelayRL7dUtilHeader   = "X-AnyToken-Source-Rl-7d-Util"
	AnyTokenRelayRL7dResetHeader  = "X-AnyToken-Source-Rl-7d-Reset"
	AnyTokenRequestMessages       = "messages"
	AnyTokenRequestCountTokens    = "count_tokens"
	anyTokenIngressTraceKey       = "anytoken_ingress_trace"
	anyTokenRelaySourceGinKey     = "anytoken_relay_source_meta"
	anyTokenStickyTraceGinKey     = "anytoken_sticky_trace_meta"
	anyTokenQueueSize             = 16384
	anyTokenWorkerCount           = 8
	maxAnyTokenUpstreamID         = 128
	maxAnyTokenRelaySourceHeader  = 4096
)

type anyTokenTraceUpstreamReqIDContextKey struct{}
type anyTokenTraceRelaySourceContextKey struct{}
type anyTokenTraceUpstreamProofContextKey struct{}

// AnyTokenUpstreamProof carries immutable Anthropic/Cloudflare response provenance
// observed directly from the upstream response (never containing prompt/completion body)
// so enterprise customers can cross-verify traces against client-side HTTP responses.
type AnyTokenUpstreamProof struct {
	UpstreamMessageID     string
	UpstreamResponseModel string
	UpstreamCfRay         string
	UpstreamOrgID         string
	UpstreamQuota5hPct    *float64
	UpstreamQuota5hReset  string
	UpstreamQuota7dPct    *float64
	UpstreamQuota7dReset  string
}

// AnyTokenRelaySourceMeta carries the actual underlying upstream pool account attribution
// returned by a verified internal worker hop (e.g. US Worker -> SG Primary Gateway) so
// control-plane traces identify the exact underlying Claude account while never exposing
// internal headers to external clients.
type AnyTokenRelaySourceMeta struct {
	AccountID                  *int64 `json:"account_id,omitempty"`
	AccountCode                string `json:"account_code,omitempty"`
	AccountEmail               string `json:"account_email,omitempty"`
	AccountPlan                string `json:"account_plan,omitempty"`
	EgressIP                   string `json:"egress_ip,omitempty"`
	Region                     string `json:"region,omitempty"`
	PoolTier                   string `json:"pool_tier,omitempty"`
	Sub2ApiAccountID           int64  `json:"sub2api_account_id,omitempty"`
	StickyBoundSourceAccountID *int64 `json:"sticky_bound_source_account_id,omitempty"`
	StickyHonored              *bool  `json:"sticky_honored,omitempty"`
}

type anyTokenStickyTraceMeta struct {
	boundAccountID int64
	honored        *bool
}

func buildAnyTokenRelaySourceMeta(account *Account) *AnyTokenRelaySourceMeta {
	if account == nil {
		return nil
	}
	meta := &AnyTokenRelaySourceMeta{
		AccountCode:      strings.TrimSpace(account.Name),
		AccountEmail:     strings.TrimSpace(account.Name),
		PoolTier:         account.GetPoolTier(),
		Sub2ApiAccountID: account.ID,
	}
	if account.Proxy != nil {
		meta.EgressIP = strings.TrimSpace(account.Proxy.Host)
	}
	if account.Extra != nil {
		if id, ok := anyTokenExtraInt64(account.Extra, "anytoken_account_id"); ok {
			meta.AccountID = &id
		}
		if v := anyTokenExtraStr(account.Extra, "anytoken_account_code"); v != "" {
			meta.AccountCode = v
		}
		if v := anyTokenExtraStr(account.Extra, "anytoken_email"); v != "" {
			meta.AccountEmail = v
		}
		if v := anyTokenExtraStr(account.Extra, "anytoken_plan"); v != "" {
			meta.AccountPlan = v
		}
		if v := anyTokenExtraStr(account.Extra, "anytoken_egress_ip"); v != "" {
			meta.EgressIP = v
		}
		if v := anyTokenExtraStr(account.Extra, "anytoken_region"); v != "" {
			meta.Region = v
		}
	}
	if meta.AccountID == nil && meta.AccountCode == "" {
		return nil
	}
	return meta
}

// StripAnyTokenRelaySourceHeaders removes internal hop-to-hop source attribution headers.
func StripAnyTokenRelaySourceHeaders(headers http.Header) {
	if headers == nil {
		return
	}
	deleteHeaderAllForms(headers, AnyTokenRelaySourceMetaHeader)
	deleteHeaderAllForms(headers, AnyTokenRelayRL5hUtilHeader)
	deleteHeaderAllForms(headers, AnyTokenRelayRL5hResetHeader)
	deleteHeaderAllForms(headers, AnyTokenRelayRL7dUtilHeader)
	deleteHeaderAllForms(headers, AnyTokenRelayRL7dResetHeader)
}

// WriteAnyTokenUpstreamProofHeaders handles two distinct responsibilities once upstream headers arrive:
//  1. On verified internal AnyToken relay hops (e.g. US Worker -> SG Gateway), it forwards live
//     Anthropic unified rate-limit headers via internal X-AnyToken-Source-Rl-* headers (which
//     responseheaders.FilterHeaders unconditionally strips from public responses).
//  2. On public client responses, it strips internal relay headers and writes X-AnyToken-Account-Code
//     when an AnyToken pool account code (e.g. ACC-POOL-202) is resolved so callers can cross-check
//     HTTP response headers against the enterprise traceability console.
func WriteAnyTokenUpstreamProofHeaders(ctx context.Context, c *gin.Context, account *Account, upstreamHeaders http.Header) {
	if c == nil || c.Writer == nil {
		return
	}
	dst := c.Writer.Header()
	deleteHeaderAllForms(dst, AnyTokenRelayRL5hUtilHeader)
	deleteHeaderAllForms(dst, AnyTokenRelayRL5hResetHeader)
	deleteHeaderAllForms(dst, AnyTokenRelayRL7dUtilHeader)
	deleteHeaderAllForms(dst, AnyTokenRelayRL7dResetHeader)

	if _, verifiedRelay := TrustedClaudeInjectionModeFromContext(ctx); verifiedRelay {
		dst.Del(AnyTokenAccountCodeHeader)
		if len(upstreamHeaders) == 0 {
			return
		}
		if v := firstNonEmpty(strings.TrimSpace(upstreamHeaders.Get(AnyTokenRelayRL5hUtilHeader)), strings.TrimSpace(upstreamHeaders.Get("anthropic-ratelimit-unified-5h-utilization"))); v != "" {
			dst.Set(AnyTokenRelayRL5hUtilHeader, v)
		}
		if v := firstNonEmpty(strings.TrimSpace(upstreamHeaders.Get(AnyTokenRelayRL5hResetHeader)), strings.TrimSpace(upstreamHeaders.Get("anthropic-ratelimit-unified-5h-reset"))); v != "" {
			dst.Set(AnyTokenRelayRL5hResetHeader, v)
		}
		if v := firstNonEmpty(strings.TrimSpace(upstreamHeaders.Get(AnyTokenRelayRL7dUtilHeader)), strings.TrimSpace(upstreamHeaders.Get("anthropic-ratelimit-unified-7d-utilization"))); v != "" {
			dst.Set(AnyTokenRelayRL7dUtilHeader, v)
		}
		if v := firstNonEmpty(strings.TrimSpace(upstreamHeaders.Get(AnyTokenRelayRL7dResetHeader)), strings.TrimSpace(upstreamHeaders.Get("anthropic-ratelimit-unified-7d-reset"))); v != "" {
			dst.Set(AnyTokenRelayRL7dResetHeader, v)
		}
		return
	}

	accountCode := ""
	if relayMeta := ExtractAnyTokenRelaySourceFromHeaders(account, upstreamHeaders); relayMeta != nil && relayMeta.AccountCode != "" {
		accountCode = relayMeta.AccountCode
	} else if account != nil && account.Extra != nil {
		accountCode = anyTokenExtraStr(account.Extra, "anytoken_account_code")
	}
	if accountCode != "" {
		dst.Set(AnyTokenAccountCodeHeader, accountCode)
	} else {
		dst.Del(AnyTokenAccountCodeHeader)
	}
}

// WriteAnyTokenRelaySourceHeaders emits internal source-account attribution headers ONLY
// on responses to HMAC-verified internal AnyToken relay requests (e.g. SG -> US Worker).
// For all non-relay requests it strips the header so nothing leaks to external callers.
func WriteAnyTokenRelaySourceHeaders(ctx context.Context, c *gin.Context, account *Account) {
	if c == nil || c.Writer == nil {
		return
	}
	StripAnyTokenRelaySourceHeaders(c.Writer.Header())
	if _, verifiedRelay := TrustedClaudeInjectionModeFromContext(ctx); !verifiedRelay || account == nil {
		return
	}
	meta := buildAnyTokenRelaySourceMeta(account)
	if meta == nil {
		return
	}
	if dualMeta, ok := DualPoolTraceMetaFromContext(ctx); ok && dualMeta.StickyHonored != nil {
		honored := *dualMeta.StickyHonored
		meta.StickyHonored = &honored
		if honored && meta.AccountID != nil && *meta.AccountID > 0 {
			srcBoundID := *meta.AccountID
			meta.StickyBoundSourceAccountID = &srcBoundID
		}
	}
	encodedJSON, err := json.Marshal(meta)
	if err != nil {
		return
	}
	encoded := base64.RawURLEncoding.EncodeToString(encodedJSON)
	if len(encoded) == 0 || len(encoded) > maxAnyTokenRelaySourceHeader {
		return
	}
	c.Writer.Header().Set(AnyTokenRelaySourceMetaHeader, encoded)
}

// ExtractAnyTokenRelaySourceFromHeaders parses internal source-account attribution headers
// ONLY when the upstream account is a trusted internal AnyToken relay account.
func ExtractAnyTokenRelaySourceFromHeaders(account *Account, headers http.Header) *AnyTokenRelaySourceMeta {
	if account == nil || account.Type != AccountTypeAPIKey || strings.TrimSpace(account.GetExtraString("anytoken_relay_node_code")) == "" {
		return nil
	}
	if len(headers) == 0 {
		return nil
	}
	raw := strings.TrimSpace(headers.Get(AnyTokenRelaySourceMetaHeader))
	if raw == "" || len(raw) > maxAnyTokenRelaySourceHeader {
		return nil
	}
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return nil
	}
	var meta AnyTokenRelaySourceMeta
	if err := json.Unmarshal(decoded, &meta); err != nil {
		return nil
	}
	meta.AccountCode = strings.TrimSpace(meta.AccountCode)
	meta.AccountEmail = strings.TrimSpace(meta.AccountEmail)
	meta.AccountPlan = strings.TrimSpace(meta.AccountPlan)
	meta.EgressIP = strings.TrimSpace(meta.EgressIP)
	meta.Region = strings.TrimSpace(meta.Region)
	meta.PoolTier = strings.TrimSpace(meta.PoolTier)
	if meta.AccountID == nil && meta.AccountCode == "" {
		return nil
	}
	return &meta
}

// WithAnyTokenTraceRelaySource attaches parsed downstream worker account metadata onto ctx.
func WithAnyTokenTraceRelaySource(ctx context.Context, account *Account, headers http.Header) context.Context {
	meta := ExtractAnyTokenRelaySourceFromHeaders(account, headers)
	if meta == nil {
		return ctx
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, anyTokenTraceRelaySourceContextKey{}, meta)
}

// AnyTokenTraceRelaySourceFromContext extracts downstream worker account metadata from ctx.
func AnyTokenTraceRelaySourceFromContext(ctx context.Context) *AnyTokenRelaySourceMeta {
	if ctx == nil {
		return nil
	}
	meta, _ := ctx.Value(anyTokenTraceRelaySourceContextKey{}).(*AnyTokenRelaySourceMeta)
	return meta
}

// RecordAnyTokenRelaySourceOnGinContext stores verified downstream worker account attribution
// on gin.Context during error handling before response headers are filtered.
func RecordAnyTokenRelaySourceOnGinContext(c *gin.Context, account *Account, headers http.Header) {
	if c == nil {
		return
	}
	if meta := ExtractAnyTokenRelaySourceFromHeaders(account, headers); meta != nil {
		c.Set(anyTokenRelaySourceGinKey, meta)
	}
}

// AnyTokenRelaySourceFromGinContext reads stored downstream worker account attribution from gin.Context.
func AnyTokenRelaySourceFromGinContext(c *gin.Context) *AnyTokenRelaySourceMeta {
	if c == nil {
		return nil
	}
	v, ok := c.Get(anyTokenRelaySourceGinKey)
	if !ok {
		return nil
	}
	meta, _ := v.(*AnyTokenRelaySourceMeta)
	return meta
}

// RecordAnyTokenStickyTraceOnGinContext stores the current attempt's sticky-session
// decision on gin.Context so error-trace emission paths (e.g. EmitAnyTokenForwardError)
// carry accurate sticky telemetry without widening every error-handler signature.
func RecordAnyTokenStickyTraceOnGinContext(c *gin.Context, boundAccountID int64, honored *bool) {
	if c == nil {
		return
	}
	if boundAccountID <= 0 && honored == nil {
		c.Set(anyTokenStickyTraceGinKey, anyTokenStickyTraceMeta{})
		return
	}
	var honoredCopy *bool
	if honored != nil {
		v := *honored
		honoredCopy = &v
	}
	c.Set(anyTokenStickyTraceGinKey, anyTokenStickyTraceMeta{
		boundAccountID: boundAccountID,
		honored:        honoredCopy,
	})
}

// AnyTokenStickyTraceFromGinContext reads stored sticky-session telemetry from gin.Context.
func AnyTokenStickyTraceFromGinContext(c *gin.Context) (int64, *bool) {
	if c == nil {
		return 0, nil
	}
	v, ok := c.Get(anyTokenStickyTraceGinKey)
	if !ok {
		return 0, nil
	}
	meta, _ := v.(anyTokenStickyTraceMeta)
	if meta.honored == nil {
		return meta.boundAccountID, nil
	}
	honoredCopy := *meta.honored
	return meta.boundAccountID, &honoredCopy
}

func applyRelaySourceToTracePayload(payload *AnyTokenTracePayload, src *AnyTokenRelaySourceMeta) {
	if payload == nil || src == nil {
		return
	}
	if src.AccountID != nil && *src.AccountID > 0 {
		id := *src.AccountID
		payload.SourceAccountID = &id
	}
	if src.AccountCode != "" {
		payload.SourceAccountCode = src.AccountCode
	}
	if src.AccountEmail != "" {
		payload.SourceAccountEmail = src.AccountEmail
	}
	if src.AccountPlan != "" {
		payload.SourceAccountPlan = src.AccountPlan
	}
	if src.EgressIP != "" {
		payload.SourceEgressIP = src.EgressIP
	}
	if src.Region != "" {
		payload.SourceRegion = src.Region
	}
	if src.PoolTier != "" {
		payload.PoolTier = src.PoolTier
	}
	if src.StickyHonored != nil {
		// Keep a gateway-level sticky miss (false) intact even if the new relay worker
		// happened to hit a local binding; otherwise adopt the worker's underlying
		// Claude account sticky outcome and clear gateway-local sub2api bound IDs so
		// control-plane resolvers never mix worker and gateway ID spaces.
		if payload.StickyHonored == nil || *payload.StickyHonored {
			honored := *src.StickyHonored
			payload.StickyHonored = &honored
			payload.StickyBoundAccountID = nil
			if src.StickyBoundSourceAccountID != nil && *src.StickyBoundSourceAccountID > 0 {
				id := *src.StickyBoundSourceAccountID
				payload.StickyBoundSourceAccountID = &id
			} else if honored && payload.SourceAccountID != nil && *payload.SourceAccountID > 0 {
				id := *payload.SourceAccountID
				payload.StickyBoundSourceAccountID = &id
			} else {
				payload.StickyBoundSourceAccountID = nil
			}
		}
	}
}

// WithAnyTokenTraceUpstreamRequestID attaches the observed upstream provider request-id
// (for example Anthropic's "req_...") onto ctx for enterprise trace correlation without
// changing UsageLog billing dedup keys or account-configured upstream_request_id_header behavior.
func WithAnyTokenTraceUpstreamRequestID(ctx context.Context, upstreamRequestID string) context.Context {
	id := truncateUTF8Bytes(strings.TrimSpace(upstreamRequestID), maxAnyTokenUpstreamID)
	if id == "" {
		return ctx
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, anyTokenTraceUpstreamReqIDContextKey{}, id)
}

// AnyTokenTraceUpstreamRequestIDFromContext extracts the upstream request-id attached via
// WithAnyTokenTraceUpstreamRequestID.
func AnyTokenTraceUpstreamRequestIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	id, _ := ctx.Value(anyTokenTraceUpstreamReqIDContextKey{}).(string)
	return strings.TrimSpace(id)
}

// WithAnyTokenTraceUpstreamProof extracts immutable Anthropic/Cloudflare provenance metadata
// from a completed ForwardResult and attaches it to ctx for enterprise trace emission.
func WithAnyTokenTraceUpstreamProof(ctx context.Context, result *ForwardResult) context.Context {
	if result == nil {
		return ctx
	}
	var h http.Header
	if result.UpstreamHeaders != nil {
		h = result.UpstreamHeaders
	}
	proof := &AnyTokenUpstreamProof{
		UpstreamMessageID:     truncateUTF8Bytes(strings.TrimSpace(result.UpstreamResponseMessageID), maxAnyTokenUpstreamID),
		UpstreamResponseModel: truncateUTF8Bytes(strings.TrimSpace(result.UpstreamResponseModel), 64),
	}
	if h != nil {
		proof.UpstreamCfRay = truncateUTF8Bytes(firstNonEmpty(
			strings.TrimSpace(h.Get(AnyTokenUpstreamCfRayHeader)),
			strings.TrimSpace(h.Get("cf-ray")),
		), 64)
		proof.UpstreamOrgID = truncateUTF8Bytes(strings.TrimSpace(h.Get("Anthropic-Organization-Id")), 128)
		proof.UpstreamQuota5hPct = parseAnthropicUtilizationPct(firstNonEmpty(
			strings.TrimSpace(h.Get(AnyTokenRelayRL5hUtilHeader)),
			strings.TrimSpace(h.Get("anthropic-ratelimit-unified-5h-utilization")),
		))
		proof.UpstreamQuota5hReset = normalizeAnthropicResetTimestamp(firstNonEmpty(
			strings.TrimSpace(h.Get(AnyTokenRelayRL5hResetHeader)),
			strings.TrimSpace(h.Get("anthropic-ratelimit-unified-5h-reset")),
		))
		proof.UpstreamQuota7dPct = parseAnthropicUtilizationPct(firstNonEmpty(
			strings.TrimSpace(h.Get(AnyTokenRelayRL7dUtilHeader)),
			strings.TrimSpace(h.Get("anthropic-ratelimit-unified-7d-utilization")),
		))
		proof.UpstreamQuota7dReset = normalizeAnthropicResetTimestamp(firstNonEmpty(
			strings.TrimSpace(h.Get(AnyTokenRelayRL7dResetHeader)),
			strings.TrimSpace(h.Get("anthropic-ratelimit-unified-7d-reset")),
		))
	}
	if proof.UpstreamMessageID == "" && proof.UpstreamResponseModel == "" && proof.UpstreamCfRay == "" &&
		proof.UpstreamOrgID == "" && proof.UpstreamQuota5hPct == nil && proof.UpstreamQuota7dPct == nil {
		return ctx
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, anyTokenTraceUpstreamProofContextKey{}, proof)
}

// AnyTokenTraceUpstreamProofFromContext extracts immutable upstream provenance metadata from ctx.
func AnyTokenTraceUpstreamProofFromContext(ctx context.Context) *AnyTokenUpstreamProof {
	if ctx == nil {
		return nil
	}
	proof, _ := ctx.Value(anyTokenTraceUpstreamProofContextKey{}).(*AnyTokenUpstreamProof)
	return proof
}

func parseAnthropicUtilizationPct(raw string) *float64 {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return nil
	}
	// Anthropic unified utilization header is always a 0..1 ratio (may slightly exceed 1.0 when saturated).
	pct := v * 100.0
	if pct > 100.0 {
		pct = 100.0
	}
	rounded := math.Round(pct*10.0) / 10.0
	return &rounded
}

func normalizeAnthropicResetTimestamp(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if ts, err := strconv.ParseInt(raw, 10, 64); err == nil && ts > 1_500_000_000 {
		if ts > 1e11 {
			ts = ts / 1000
		}
		return time.Unix(ts, 0).UTC().Format(time.RFC3339)
	}
	return truncateUTF8Bytes(raw, 64)
}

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

	// CrossPoolOverflow 表示服务账号来自 Key 的溢出分组（OverflowGroupID），见 applyCrossPoolOverflow。
	CrossPoolOverflow bool  `json:"cross_pool_overflow"`
	OverflowGroupID   int64 `json:"overflow_group_id,omitempty"`
}

type anyTokenTraceEmitter struct {
	endpoint    string
	token       string
	client      *http.Client
	rmqSink     anyTokenTraceSink
	ch          chan AnyTokenTracePayload
	stopCh      chan struct{}
	drainCtx    context.Context
	drainCancel context.CancelFunc
	stopOnce    sync.Once
	wg          sync.WaitGroup
}

var (
	anyTokenEmitterOnce     sync.Once
	anyTokenEmitterInst     *anyTokenTraceEmitter
	anyTokenEmitterShutdown bool
	anyTokenEmitterMu       sync.RWMutex
)

// InitAnyTokenTraceEmitter eagerly initializes the trace emitter (and RocketMQ SDK globals)
// during single-threaded server startup before HTTP or background workers begin emitting traces.
func InitAnyTokenTraceEmitter() {
	_ = getAnyTokenEmitter()
}

func getAnyTokenEmitter() *anyTokenTraceEmitter {
	anyTokenEmitterMu.RLock()
	if anyTokenEmitterShutdown {
		anyTokenEmitterMu.RUnlock()
		return nil
	}
	inst := anyTokenEmitterInst
	anyTokenEmitterMu.RUnlock()
	if inst != nil {
		return inst
	}

	anyTokenEmitterOnce.Do(func() {
		rmqCfg := loadRocketMQTraceConfigFromEnv()
		baseURL := strings.TrimRight(strings.TrimSpace(os.Getenv(anyTokenBridgeURLEnv)), "/")
		if rmqCfg == nil && baseURL == "" {
			return
		}
		var rmqSink anyTokenTraceSink
		if rmqCfg != nil {
			rmqSink = newRocketMQTraceSink(*rmqCfg)
		}
		httpEndpoint := ""
		if baseURL != "" {
			httpEndpoint = baseURL + "/api/internal/traces/ingest"
		}
		token := strings.TrimSpace(os.Getenv(anyTokenBridgeTokenEnv))
		e := newAnyTokenTraceEmitterWithSink(httpEndpoint, token, nil, rmqSink)
		anyTokenEmitterMu.Lock()
		if anyTokenEmitterShutdown {
			anyTokenEmitterMu.Unlock()
			stopCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			e.shutdown(stopCtx)
			return
		}
		anyTokenEmitterInst = e
		anyTokenEmitterMu.Unlock()
		slog.Info("anytoken trace emitter enabled",
			"rocketmq_enabled", rmqCfg != nil,
			"http_fallback_enabled", httpEndpoint != "",
			"workers", anyTokenWorkerCount,
			"queue_size", anyTokenQueueSize,
		)
	})

	anyTokenEmitterMu.RLock()
	defer anyTokenEmitterMu.RUnlock()
	if anyTokenEmitterShutdown {
		return nil
	}
	return anyTokenEmitterInst
}

// ShutdownAnyTokenTraceEmitter drains queued traces and gracefully closes any RocketMQ producer.
// Also prevents lazy initialization of a new emitter after shutdown has started.
func ShutdownAnyTokenTraceEmitter(ctx context.Context) {
	anyTokenEmitterMu.Lock()
	anyTokenEmitterShutdown = true
	e := anyTokenEmitterInst
	anyTokenEmitterMu.Unlock()
	if e != nil {
		e.shutdown(ctx)
	}
}

func newAnyTokenTraceEmitter(endpoint, token string, client *http.Client) *anyTokenTraceEmitter {
	return newAnyTokenTraceEmitterWithSink(endpoint, token, client, nil)
}

func newAnyTokenTraceEmitterWithSink(endpoint, token string, client *http.Client, rmqSink anyTokenTraceSink) *anyTokenTraceEmitter {
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	drainCtx, drainCancel := context.WithCancel(context.Background())
	e := &anyTokenTraceEmitter{
		endpoint:    endpoint,
		token:       token,
		client:      client,
		rmqSink:     rmqSink,
		ch:          make(chan AnyTokenTracePayload, anyTokenQueueSize),
		stopCh:      make(chan struct{}),
		drainCtx:    drainCtx,
		drainCancel: drainCancel,
	}
	for range anyTokenWorkerCount {
		e.wg.Add(1)
		go e.worker()
	}
	return e
}

// EmitAnyTokenTrace asynchronously pushes a completed UsageLog to AnyToken's
// end-to-end trace ingestion endpoint. No-op when ANYTOKEN_BRIDGE_URL is unset.
func EmitAnyTokenTrace(log *UsageLog) {
	EmitAnyTokenTraceWithContext(context.Background(), log)
}

// EmitAnyTokenTraceWithContext is like EmitAnyTokenTrace and enriches the
// payload with dual-pool scheduling telemetry from ctx when present.
func EmitAnyTokenTraceWithContext(ctx context.Context, log *UsageLog) {
	if log == nil {
		return
	}
	e := getAnyTokenEmitter()
	if e == nil {
		return
	}
	payload := buildAnyTokenTracePayloadWithContext(ctx, log)
	select {
	case e.ch <- payload:
	default:
		slog.Warn("anytoken trace queue full, dropping trace", "trace_id", payload.TraceID)
	}
}

// gatewayRequestValidationError identifies a request rejected before contacting an upstream.
type gatewayRequestValidationError struct{ error }

func (e *gatewayRequestValidationError) Unwrap() error { return e.error }

func IsGatewayRequestValidationError(err error) bool {
	var local *gatewayRequestValidationError
	return errors.As(err, &local)
}

type anyTokenIngressTrace struct {
	id        string
	startedAt time.Time
}

// BeginAnyTokenRequestTrace assigns the public correlation ID once, before authentication,
// body processing or any response write. Only the server's context may supply an ID.
func BeginAnyTokenRequestTrace(c *gin.Context) (string, time.Time) {
	if value, exists := c.Get(anyTokenIngressTraceKey); exists {
		trace := value.(anyTokenIngressTrace)
		return trace.id, trace.startedAt
	}
	startedAt := time.Now()
	var clientID string
	if c.Request != nil {
		clientID, _ = c.Request.Context().Value(ctxkey.ClientRequestID).(string)
	}
	id, err := uuid.Parse(clientID)
	if err != nil {
		id = uuid.New()
	}
	traceID := id.String()
	c.Set(anyTokenIngressTraceKey, anyTokenIngressTrace{id: traceID, startedAt: startedAt})
	c.Header(AnyTokenTraceIDHeader, traceID)
	return traceID, startedAt
}

// EmitAnyTokenLocalValidationError reports a request rejected locally at gateway
// ingress (e.g., unknown top-level field) before selecting any upstream account.
func EmitAnyTokenLocalValidationError(c *gin.Context, apiKey *APIKey, model, requestKind string) {
	emitAnyTokenLocalValidationError(c, apiKey, model, requestKind, 0)
}

func emitAnyTokenLocalValidationError(c *gin.Context, apiKey *APIKey, model, requestKind string, failoverCount int) {
	if c == nil || c.Request == nil || apiKey == nil {
		return
	}
	id, startedAt := BeginAnyTokenRequestTrace(c)
	latency := time.Since(startedAt)
	e := getAnyTokenEmitter()
	if e == nil {
		return
	}
	payload := AnyTokenTracePayload{
		TraceID:                   id,
		GatewayValidationRejected: true,
		RequestKind:               requestKind,
		SessionID:                 ResolveTraceSessionID(c, ""),
		Model:                     strings.TrimSpace(model),
		ClientIP:                  c.ClientIP(),
		FailoverCount:             failoverCount,
		StatusCode:                http.StatusBadRequest,
		StatusText:                "400 LOCAL_VALIDATION",
		TotalLatencyMs:            int(latency.Milliseconds()),
		CalledAt:                  startedAt.UTC().Format(time.RFC3339Nano),
	}
	payload.setErrorAPIKey(apiKey)
	e.enqueueErrorTrace(payload)
}

// EmitAnyTokenForwardError reports a terminal forwarding error with no billable result.
func EmitAnyTokenForwardError(c *gin.Context, apiKey *APIKey, account *Account, model string, failoverCount int, err error) {
	if IsGatewayRequestValidationError(err) {
		emitAnyTokenLocalValidationError(c, apiKey, model, AnyTokenRequestMessages, failoverCount)
		return
	}

	upstreamID := ExtractResponseUpstreamRequestID(c)
	if upstreamID != "" {
		status := c.Writer.Status()
		if status < http.StatusBadRequest {
			status = http.StatusBadGateway
		}
		stickyBoundID, stickyHonored := AnyTokenStickyTraceFromGinContext(c)
		EmitAnyTokenErrorTraceWithSticky(apiKey, account, AnyTokenRelaySourceFromGinContext(c), model, c.ClientIP(), status, upstreamID, ResolveTraceSessionID(c, ""), failoverCount, "", false, stickyBoundID, stickyHonored)
	}
}

// EmitAnyTokenBlockedTrace asynchronously reports a terminally blocked request
// prevented by the dual-pool risk/compliance gate.
func EmitAnyTokenBlockedTrace(apiKey *APIKey, account *Account, model string, clientIP string, statusCode int, failoverCount int, blockReason string) {
	EmitAnyTokenErrorTrace(apiKey, account, model, clientIP, statusCode, "", "", failoverCount, blockReason, true)
}

// EmitAnyTokenErrorTrace asynchronously reports a terminally failed or risk-gate-blocked
// upstream request to AnyToken Control Plane so operators and customers can correlate
// returned upstream request-id values against gateway logs even on non-200 responses.
func EmitAnyTokenErrorTrace(
	apiKey *APIKey,
	account *Account,
	model string,
	clientIP string,
	statusCode int,
	upstreamRequestID string,
	sessionID string,
	failoverCount int,
	blockReason string,
	riskGateBlocked bool,
) {
	EmitAnyTokenErrorTraceWithSource(apiKey, account, nil, model, clientIP, statusCode, upstreamRequestID, sessionID, failoverCount, blockReason, riskGateBlocked)
}

// EmitAnyTokenErrorTraceWithSource is like EmitAnyTokenErrorTrace and additionally overrides
// source account attribution with downstream worker metadata when relayed through a trusted worker.
func EmitAnyTokenErrorTraceWithSource(
	apiKey *APIKey,
	account *Account,
	relaySource *AnyTokenRelaySourceMeta,
	model string,
	clientIP string,
	statusCode int,
	upstreamRequestID string,
	sessionID string,
	failoverCount int,
	blockReason string,
	riskGateBlocked bool,
) {
	EmitAnyTokenErrorTraceWithSticky(apiKey, account, relaySource, model, clientIP, statusCode, upstreamRequestID, sessionID, failoverCount, blockReason, riskGateBlocked, 0, nil)
}

// EmitAnyTokenErrorTraceWithSticky is like EmitAnyTokenErrorTraceWithSource and additionally
// attaches sticky-session routing telemetry (sticky_bound_account_id / sticky_honored).
func EmitAnyTokenErrorTraceWithSticky(
	apiKey *APIKey,
	account *Account,
	relaySource *AnyTokenRelaySourceMeta,
	model string,
	clientIP string,
	statusCode int,
	upstreamRequestID string,
	sessionID string,
	failoverCount int,
	blockReason string,
	riskGateBlocked bool,
	stickyBoundAccountID int64,
	stickyHonored *bool,
) {
	e := getAnyTokenEmitter()
	if e == nil {
		return
	}
	upstreamRequestID = truncateUTF8Bytes(strings.TrimSpace(upstreamRequestID), maxAnyTokenUpstreamID)
	sessionID = sanitizeSessionID(sessionID)

	tracePrefix := "err"
	statusText := formatAnyTokenErrorStatusText(statusCode)
	poolTier := ""
	if riskGateBlocked {
		tracePrefix = "gate"
		statusText = fmt.Sprintf("%d RISK_GATE_BLOCKED", statusCode)
		poolTier = "PRO"
	}
	traceID := fmt.Sprintf("%s-%d-%d", tracePrefix, time.Now().UnixNano(), failoverCount)
	payload := AnyTokenTracePayload{
		TraceID:           traceID,
		UpstreamRequestID: upstreamRequestID,
		SessionID:         sessionID,
		Model:             strings.TrimSpace(model),
		ClientIP:          strings.TrimSpace(clientIP),
		StatusCode:        statusCode,
		StatusText:        statusText,
		PoolTier:          poolTier,
		FailoverCount:     failoverCount,
		RiskGateBlocked:   riskGateBlocked,
		BlockReason:       strings.TrimSpace(blockReason),
		CalledAt:          time.Now().UTC().Format(time.RFC3339),
	}
	payload.setErrorAPIKey(apiKey)
	if account != nil {
		payload.Sub2ApiAccountID = account.ID
		payload.SourceAccountCode = strings.TrimSpace(account.Name)
		payload.SourceAccountEmail = strings.TrimSpace(account.Name)
		if tier := account.GetPoolTier(); tier != "" {
			payload.PoolTier = tier
		}
		if account.Proxy != nil {
			payload.SourceEgressIP = strings.TrimSpace(account.Proxy.Host)
		}
		if account.Extra != nil {
			if id, ok := anyTokenExtraInt64(account.Extra, "anytoken_account_id"); ok {
				payload.SourceAccountID = &id
			}
			if v := anyTokenExtraStr(account.Extra, "anytoken_account_code"); v != "" {
				payload.SourceAccountCode = v
			}
			if v := anyTokenExtraStr(account.Extra, "anytoken_email"); v != "" {
				payload.SourceAccountEmail = v
			}
			if v := anyTokenExtraStr(account.Extra, "anytoken_plan"); v != "" {
				payload.SourceAccountPlan = v
			}
			if v := anyTokenExtraStr(account.Extra, "anytoken_egress_ip"); v != "" {
				payload.SourceEgressIP = v
			}
			if v := anyTokenExtraStr(account.Extra, "anytoken_region"); v != "" {
				payload.SourceRegion = v
			}
			if v := anyTokenExtraStr(account.Extra, "anytoken_cluster_code"); v != "" && payload.ClusterCode == "" {
				payload.ClusterCode = v
			}
		}
	}
	applyStickyTraceMetaToPayload(&payload, stickyBoundAccountID, stickyHonored)
	applyRelaySourceToTracePayload(&payload, relaySource)
	payload.applyCrossPoolOverflow(apiKey, account)
	e.enqueueErrorTrace(payload)
}

func applyStickyTraceMetaToPayload(payload *AnyTokenTracePayload, boundAccountID int64, honored *bool) {
	if payload == nil {
		return
	}
	if boundAccountID > 0 {
		id := boundAccountID
		payload.StickyBoundAccountID = &id
	}
	if honored != nil {
		v := *honored
		payload.StickyHonored = &v
		if v && payload.SourceAccountID != nil && *payload.SourceAccountID > 0 {
			srcID := *payload.SourceAccountID
			payload.StickyBoundSourceAccountID = &srcID
		}
	}
}

func (p *AnyTokenTracePayload) setErrorAPIKey(key *APIKey) {
	if key == nil {
		return
	}
	p.Sub2ApiAPIKeyID = key.ID
	p.Sub2ApiUserID = key.UserID
	p.APIKeyName = strings.TrimSpace(key.Name)
	p.APIKeyPrefix = maskAnyTokenAPIKey(key.Key)
	p.Sub2ApiGroupID = key.GroupID
	if key.Group != nil {
		p.ClusterCode = strings.TrimSpace(key.Group.Name)
	}
}

func (e *anyTokenTraceEmitter) enqueueErrorTrace(payload AnyTokenTracePayload) {
	select {
	case e.ch <- payload:
	default:
		slog.Warn("anytoken trace queue full, dropping error trace", "trace_id", payload.TraceID, "risk_gate_blocked", payload.RiskGateBlocked)
	}
}

func (e *anyTokenTraceEmitter) worker() {
	defer e.wg.Done()
	ctx := e.drainCtx
	if ctx == nil {
		ctx = context.Background()
	}
	for {
		select {
		case payload := <-e.ch:
			e.deliverWithRetry(ctx, payload)
		case <-e.stopCh:
			for {
				if ctx.Err() != nil {
					return
				}
				select {
				case payload := <-e.ch:
					e.deliverWithRetry(ctx, payload)
				default:
					return
				}
			}
		}
	}
}

func (e *anyTokenTraceEmitter) shutdown(ctx context.Context) {
	e.stopOnce.Do(func() {
		if e.stopCh != nil {
			close(e.stopCh)
		}
	})
	done := make(chan struct{})
	go func() {
		e.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		// Cancel in-flight worker sleeps/sends so they exit promptly before closing the sink.
		if e.drainCancel != nil {
			e.drainCancel()
		}
		select {
		case <-done:
		case <-time.After(500 * time.Millisecond):
		}
	}
	if e.drainCancel != nil {
		e.drainCancel()
	}
	if e.rmqSink != nil {
		closeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := e.rmqSink.Close(closeCtx); err != nil {
			slog.Warn("anytoken rocketmq trace sink close failed", "error", err)
		}
	}
}

func (e *anyTokenTraceEmitter) deliverWithRetry(ctx context.Context, payload AnyTokenTracePayload) {
	body, err := json.Marshal(payload)
	if err != nil {
		slog.Warn("anytoken trace marshal failed", "trace_id", payload.TraceID, "error", err)
		return
	}

	if e.rmqSink != nil {
		if err := e.deliverViaRocketMQ(ctx, payload, body); err == nil {
			return
		} else if e.endpoint == "" {
			slog.Warn("anytoken rocketmq trace delivery failed", "trace_id", payload.TraceID, "error", err)
			return
		} else {
			slog.Warn("anytoken rocketmq trace delivery failed, falling back to http bridge", "trace_id", payload.TraceID, "error", err)
		}
	}

	if e.endpoint == "" || ctx.Err() != nil {
		return
	}
	e.deliverViaHTTP(ctx, payload, body)
}

func (e *anyTokenTraceEmitter) deliverViaRocketMQ(ctx context.Context, payload AnyTokenTracePayload, body []byte) error {
	// Keep retry budget tight when HTTP fallback is configured so transient broker hiccups
	// never starve HTTP delivery throughput.
	backoffs := []time.Duration{0, 200 * time.Millisecond, 800 * time.Millisecond, 2000 * time.Millisecond}
	if e.endpoint != "" {
		backoffs = []time.Duration{0, 250 * time.Millisecond}
	}
	var lastErr error
	for _, wait := range backoffs {
		if wait > 0 && !anyTokenSleepWithContext(ctx, wait) {
			return ctx.Err()
		}
		if err := e.rmqSink.Send(ctx, payload, body); err == nil {
			return nil
		} else {
			lastErr = err
			// Fast-fail immediately if HTTP fallback is available and producer is still cold-starting;
			// in RocketMQ-only mode allow retries to ride out the brief startup handshake.
			if errors.Is(err, errRocketMQStarting) {
				if e.endpoint != "" {
					return err
				}
				continue
			}
			if isNonRetryableRocketMQError(err) {
				return err
			}
		}
	}
	return lastErr
}

func (e *anyTokenTraceEmitter) deliverViaHTTP(parentCtx context.Context, payload AnyTokenTracePayload, body []byte) {
	backoffs := []time.Duration{0, 300 * time.Millisecond, 1200 * time.Millisecond}
	var lastErr error
	for attempt, wait := range backoffs {
		if wait > 0 && !anyTokenSleepWithContext(parentCtx, wait) {
			return
		}
		ctx, cancel := context.WithTimeout(parentCtx, 5*time.Second)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.endpoint, bytes.NewReader(body))
		if err != nil {
			cancel()
			slog.Warn("anytoken trace request build failed", "trace_id", payload.TraceID, "error", err)
			return
		}
		req.Header.Set("Content-Type", "application/json")
		if e.token != "" {
			req.Header.Set(anyTokenBridgeHeader, e.token)
		}

		resp, err := e.client.Do(req)
		if err != nil {
			cancel()
			lastErr = err
			if parentCtx.Err() != nil {
				return
			}
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		cancel()

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return
		}
		lastErr = fmt.Errorf("status %d on attempt %d", resp.StatusCode, attempt+1)
		if resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests {
			break
		}
	}
	slog.Warn("anytoken trace delivery failed", "trace_id", payload.TraceID, "error", lastErr)
}

func anyTokenSleepWithContext(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

func buildAnyTokenTracePayload(u *UsageLog) AnyTokenTracePayload {
	return buildAnyTokenTracePayloadWithContext(context.Background(), u)
}

func buildAnyTokenTracePayloadWithContext(ctx context.Context, u *UsageLog) AnyTokenTracePayload {
	traceID := strings.TrimSpace(u.RequestID)
	if traceID == "" {
		if u.ID > 0 {
			traceID = fmt.Sprintf("trc_usage_%d", u.ID)
		} else {
			traceID = fmt.Sprintf("trc_%d_%d", u.ID, time.Now().UnixNano())
		}
	}

	model := strings.TrimSpace(u.RequestedModel)
	if model == "" {
		model = strings.TrimSpace(u.Model)
	}
	upstreamModel := ""
	if u.UpstreamModel != nil {
		upstreamModel = strings.TrimSpace(*u.UpstreamModel)
	}
	upstreamResponseModel := ""
	if u.UpstreamResponseModel != nil {
		upstreamResponseModel = strings.TrimSpace(*u.UpstreamResponseModel)
	}
	proof := AnyTokenTraceUpstreamProofFromContext(ctx)
	upstreamMessageID := ""
	upstreamCfRay := ""
	upstreamOrgID := ""
	var upstreamQuota5hPct *float64
	upstreamQuota5hReset := ""
	var upstreamQuota7dPct *float64
	upstreamQuota7dReset := ""
	if proof != nil {
		upstreamMessageID = proof.UpstreamMessageID
		if upstreamResponseModel == "" {
			upstreamResponseModel = proof.UpstreamResponseModel
		}
		upstreamCfRay = proof.UpstreamCfRay
		upstreamOrgID = proof.UpstreamOrgID
		upstreamQuota5hPct = proof.UpstreamQuota5hPct
		upstreamQuota5hReset = proof.UpstreamQuota5hReset
		upstreamQuota7dPct = proof.UpstreamQuota7dPct
		upstreamQuota7dReset = proof.UpstreamQuota7dReset
	}

	ttftMs := 0
	if u.FirstTokenMs != nil && *u.FirstTokenMs > 0 {
		ttftMs = *u.FirstTokenMs
	}
	durationMs := 0
	if u.DurationMs != nil && *u.DurationMs > 0 {
		durationMs = *u.DurationMs
	}

	totalTokens := u.TotalTokens()
	cacheDenom := u.InputTokens + u.CacheReadTokens + u.CacheCreationTokens
	cacheHitPct := 0.0
	if cacheDenom > 0 && u.CacheReadTokens > 0 {
		cacheHitPct = math.Round((float64(u.CacheReadTokens)/float64(cacheDenom))*1000.0) / 10.0
	}

	apiKeyName := ""
	apiKeyPrefix := ""
	if u.APIKey != nil {
		apiKeyName = strings.TrimSpace(u.APIKey.Name)
		apiKeyPrefix = maskAnyTokenAPIKey(u.APIKey.Key)
	}

	clusterCode := ""
	if u.Group != nil {
		clusterCode = strings.TrimSpace(u.Group.Name)
	} else if u.APIKey != nil && u.APIKey.Group != nil {
		clusterCode = strings.TrimSpace(u.APIKey.Group.Name)
	}

	var sourceAccountID *int64
	sourceCode := ""
	sourceEmail := ""
	sourcePlan := "Claude Max 20x"
	sourceEgressIP := ""
	sourceRegion := ""

	if u.Account != nil {
		sourceCode = strings.TrimSpace(u.Account.Name)
		sourceEmail = strings.TrimSpace(u.Account.Name)
		if u.Account.Proxy != nil {
			sourceEgressIP = strings.TrimSpace(u.Account.Proxy.Host)
		}
		if u.Account.Extra != nil {
			if id, ok := anyTokenExtraInt64(u.Account.Extra, "anytoken_account_id"); ok {
				sourceAccountID = &id
			}
			if v := anyTokenExtraStr(u.Account.Extra, "anytoken_account_code"); v != "" {
				sourceCode = v
			}
			if v := anyTokenExtraStr(u.Account.Extra, "anytoken_email"); v != "" {
				sourceEmail = v
			}
			if v := anyTokenExtraStr(u.Account.Extra, "anytoken_plan"); v != "" {
				sourcePlan = v
			}
			if v := anyTokenExtraStr(u.Account.Extra, "anytoken_egress_ip"); v != "" {
				sourceEgressIP = v
			}
			if v := anyTokenExtraStr(u.Account.Extra, "anytoken_region"); v != "" {
				sourceRegion = v
			}
			if v := anyTokenExtraStr(u.Account.Extra, "anytoken_cluster_code"); v != "" && clusterCode == "" {
				clusterCode = v
			}
		}
	}
	if sourceCode == "" && u.AccountID > 0 {
		sourceCode = fmt.Sprintf("SUB2API-ACC-%d", u.AccountID)
	}

	clientIP := ""
	if u.IPAddress != nil {
		clientIP = strings.TrimSpace(*u.IPAddress)
	}

	calledAt := u.CreatedAt
	if calledAt.IsZero() {
		calledAt = time.Now()
	}

	poolTier := ""
	if u.Account != nil {
		poolTier = u.Account.GetPoolTier()
	}
	if poolTier == "" {
		if strings.Contains(strings.ToLower(sourcePlan), "pro") {
			poolTier = "PRO"
		} else {
			poolTier = "MAX"
		}
	}

	meta, hasMeta := DualPoolTraceMetaFromContext(ctx)
	isDualPool := u.Account != nil && u.Account.IsDualPoolEnabled()
	isDedicated := meta.IsOpusDedicated
	isOverflow := meta.IsOverflow
	var backupRestricted *bool
	if hasMeta {
		backupRestricted = &meta.BackupTierRestricted
	} else if isDualPool && poolTier == "MAX" {
		isDedicated = u.Account.IsModelDedicatedLane(model)
	}

	upstreamRequestID := resolveAnyTokenTraceUpstreamRequestID(ctx, u)
	sessionID := ""
	if u.SessionID != nil {
		sessionID = sanitizeSessionID(*u.SessionID)
	}

	payload := AnyTokenTracePayload{
		TraceID:               traceID,
		UpstreamRequestID:     upstreamRequestID,
		SessionID:             sessionID,
		Sub2ApiUsageID:        u.ID,
		Sub2ApiUserID:         u.UserID,
		Sub2ApiAPIKeyID:       u.APIKeyID,
		APIKeyName:            apiKeyName,
		APIKeyPrefix:          apiKeyPrefix,
		Sub2ApiGroupID:        u.GroupID,
		ClusterCode:           clusterCode,
		Sub2ApiAccountID:      u.AccountID,
		SourceAccountID:       sourceAccountID,
		SourceAccountCode:     sourceCode,
		SourceAccountEmail:    sourceEmail,
		SourceAccountPlan:     sourcePlan,
		SourceEgressIP:        sourceEgressIP,
		SourceRegion:          sourceRegion,
		Model:                 model,
		UpstreamModel:         upstreamModel,
		UpstreamResponseModel: upstreamResponseModel,
		UpstreamMessageID:     upstreamMessageID,
		UpstreamCfRay:         upstreamCfRay,
		UpstreamOrgID:         upstreamOrgID,
		UpstreamQuota5hPct:    upstreamQuota5hPct,
		UpstreamQuota5hReset:  upstreamQuota5hReset,
		UpstreamQuota7dPct:    upstreamQuota7dPct,
		UpstreamQuota7dReset:  upstreamQuota7dReset,
		InputTokens:           u.InputTokens,
		OutputTokens:          u.OutputTokens,
		CacheReadTokens:       u.CacheReadTokens,
		CacheCreationTokens:   u.CacheCreationTokens,
		TotalTokens:           totalTokens,
		CostUSD:               u.ActualCost,
		OriginalCostUSD:       u.TotalCost,
		TtftMs:                ttftMs,
		TotalLatencyMs:        durationMs,
		CacheHitPct:           cacheHitPct,
		ClientIP:              clientIP,
		StatusCode:            200,
		StatusText:            "200 OK",
		PoolTier:              poolTier,
		IsOverflow:            isOverflow,
		IsOpusDedicated:       isDedicated,
		FailoverCount:         meta.FailoverCount,
		RiskGateBlocked:       false,
		BackupRestricted:      backupRestricted,
		BlockReason:           "",
		CalledAt:              calledAt.UTC().Format(time.RFC3339),
	}
	if hasMeta {
		applyStickyTraceMetaToPayload(&payload, meta.StickyBoundAccountID, meta.StickyHonored)
	}
	applyRelaySourceToTracePayload(&payload, AnyTokenTraceRelaySourceFromContext(ctx))
	payload.applyCrossPoolOverflow(u.APIKey, u.Account)
	return payload
}

func maskAnyTokenAPIKey(raw string) string {
	k := strings.TrimSpace(raw)
	if k == "" {
		return ""
	}
	if len(k) <= 14 {
		return k
	}
	return k[:12] + "..." + k[len(k)-4:]
}

func anyTokenExtraStr(extra map[string]any, key string) string {
	v, ok := extra[key]
	if !ok || v == nil {
		return ""
	}
	return strings.TrimSpace(fmt.Sprint(v))
}

func anyTokenExtraInt64(extra map[string]any, key string) (int64, bool) {
	v, ok := extra[key]
	if !ok || v == nil {
		return 0, false
	}
	switch n := v.(type) {
	case int64:
		return n, n > 0
	case int:
		return int64(n), n > 0
	case float64:
		return int64(n), n > 0
	case json.Number:
		parsed, err := n.Int64()
		return parsed, err == nil && parsed > 0
	case string:
		parsed, err := strconv.ParseInt(strings.TrimSpace(n), 10, 64)
		return parsed, err == nil && parsed > 0
	default:
		return 0, false
	}
}

func resolveAnyTokenTraceUpstreamRequestID(ctx context.Context, u *UsageLog) string {
	if u != nil && u.UpstreamRequestID != nil {
		if id := truncateUTF8Bytes(strings.TrimSpace(*u.UpstreamRequestID), maxAnyTokenUpstreamID); id != "" {
			return id
		}
	}
	if id := truncateUTF8Bytes(AnyTokenTraceUpstreamRequestIDFromContext(ctx), maxAnyTokenUpstreamID); id != "" {
		return id
	}
	if u != nil {
		rid := strings.TrimSpace(u.RequestID)
		if rid != "" && !isSyntheticAnyTokenRequestID(rid) {
			return truncateUTF8Bytes(rid, maxAnyTokenUpstreamID)
		}
	}
	return ""
}

func isSyntheticAnyTokenRequestID(requestID string) bool {
	id := strings.TrimSpace(requestID)
	if id == "" {
		return true
	}
	return strings.HasPrefix(id, "client:") ||
		strings.HasPrefix(id, "local:") ||
		strings.HasPrefix(id, "generated:") ||
		isForcedUsageBillingRequestID(id)
}

func formatAnyTokenErrorStatusText(statusCode int) string {
	if statusCode == 529 {
		return "529 OVERLOADED"
	}
	if text := strings.TrimSpace(http.StatusText(statusCode)); text != "" {
		return fmt.Sprintf("%d %s", statusCode, strings.ToUpper(strings.ReplaceAll(text, " ", "_")))
	}
	return fmt.Sprintf("%d UPSTREAM_ERROR", statusCode)
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	i := maxBytes
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i]
}
