package service

import (
	"bytes"
	"context"
	"encoding/json"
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
)

const (
	anyTokenBridgeURLEnv   = "ANYTOKEN_BRIDGE_URL"
	anyTokenBridgeTokenEnv = "ANYTOKEN_BRIDGE_TOKEN"
	anyTokenBridgeHeader   = "X-AnyToken-Bridge-Token"
	anyTokenQueueSize      = 4096
	anyTokenWorkerCount    = 4
)

// AnyTokenTracePayload is the normalized end-to-end call trace pushed from Sub2API
// to AnyToken Control Plane (POST /api/internal/traces/ingest).
type AnyTokenTracePayload struct {
	TraceID             string  `json:"trace_id"`
	Sub2ApiUsageID      int64   `json:"sub2api_usage_id"`
	Sub2ApiUserID       int64   `json:"sub2api_user_id"`
	Sub2ApiAPIKeyID     int64   `json:"sub2api_api_key_id"`
	APIKeyName          string  `json:"api_key_name"`
	APIKeyPrefix        string  `json:"api_key_prefix"`
	Sub2ApiGroupID      *int64  `json:"sub2api_group_id,omitempty"`
	ClusterCode         string  `json:"cluster_code"`
	Sub2ApiAccountID    int64   `json:"sub2api_account_id"`
	SourceAccountID     *int64  `json:"source_account_id,omitempty"`
	SourceAccountCode   string  `json:"source_account_code"`
	SourceAccountEmail  string  `json:"source_account_email"`
	SourceAccountPlan   string  `json:"source_account_plan"`
	SourceEgressIP      string  `json:"source_egress_ip"`
	SourceRegion        string  `json:"source_region"`
	Model               string  `json:"model"`
	UpstreamModel       string  `json:"upstream_model,omitempty"`
	InputTokens         int     `json:"input_tokens"`
	OutputTokens        int     `json:"output_tokens"`
	CacheReadTokens     int     `json:"cache_read_tokens"`
	CacheCreationTokens int     `json:"cache_creation_tokens"`
	TotalTokens         int     `json:"total_tokens"`
	CostUSD             float64 `json:"cost_usd"`
	OriginalCostUSD     float64 `json:"original_cost_usd"`
	TtftMs              int     `json:"ttft_ms"`
	TotalLatencyMs      int     `json:"total_latency_ms"`
	CacheHitPct         float64 `json:"cache_hit_pct"`
	ClientIP            string  `json:"client_ip,omitempty"`
	StatusCode          int     `json:"status_code"`
	StatusText          string  `json:"status_text"`
	PoolTier            string  `json:"pool_tier,omitempty"`
	IsOverflow          bool    `json:"is_overflow,omitempty"`
	IsOpusDedicated     bool    `json:"is_opus_dedicated,omitempty"`
	FailoverCount       int     `json:"failover_count,omitempty"`
	BackupRestricted    *bool   `json:"backup_tier_restricted,omitempty"`
	RiskGateBlocked     bool    `json:"risk_gate_blocked,omitempty"`
	BlockReason         string  `json:"block_reason,omitempty"`
	CalledAt            string  `json:"called_at"`
}

type anyTokenTraceEmitter struct {
	endpoint string
	token    string
	client   *http.Client
	ch       chan AnyTokenTracePayload
}

var (
	anyTokenEmitterOnce sync.Once
	anyTokenEmitterInst *anyTokenTraceEmitter
	anyTokenEmitterMu   sync.RWMutex
)

func getAnyTokenEmitter() *anyTokenTraceEmitter {
	anyTokenEmitterMu.RLock()
	inst := anyTokenEmitterInst
	anyTokenEmitterMu.RUnlock()
	if inst != nil {
		return inst
	}

	anyTokenEmitterOnce.Do(func() {
		baseURL := strings.TrimRight(strings.TrimSpace(os.Getenv(anyTokenBridgeURLEnv)), "/")
		if baseURL == "" {
			return
		}
		token := strings.TrimSpace(os.Getenv(anyTokenBridgeTokenEnv))
		e := newAnyTokenTraceEmitter(baseURL+"/api/internal/traces/ingest", token, nil)
		anyTokenEmitterMu.Lock()
		anyTokenEmitterInst = e
		anyTokenEmitterMu.Unlock()
		slog.Info("anytoken trace emitter enabled", "endpoint", e.endpoint, "workers", anyTokenWorkerCount)
	})

	anyTokenEmitterMu.RLock()
	defer anyTokenEmitterMu.RUnlock()
	return anyTokenEmitterInst
}

func newAnyTokenTraceEmitter(endpoint, token string, client *http.Client) *anyTokenTraceEmitter {
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	e := &anyTokenTraceEmitter{
		endpoint: endpoint,
		token:    token,
		client:   client,
		ch:       make(chan AnyTokenTracePayload, anyTokenQueueSize),
	}
	for range anyTokenWorkerCount {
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

// EmitAnyTokenBlockedTrace asynchronously reports a terminally blocked request
// prevented by the dual-pool risk/compliance gate.
func EmitAnyTokenBlockedTrace(apiKey *APIKey, account *Account, model string, clientIP string, statusCode int, failoverCount int, blockReason string) {
	e := getAnyTokenEmitter()
	if e == nil {
		return
	}
	traceID := fmt.Sprintf("gate-%d-%d", time.Now().UnixNano(), failoverCount)
	payload := AnyTokenTracePayload{
		TraceID:         traceID,
		Model:           strings.TrimSpace(model),
		ClientIP:        strings.TrimSpace(clientIP),
		StatusCode:      statusCode,
		StatusText:      fmt.Sprintf("%d RISK_GATE_BLOCKED", statusCode),
		PoolTier:        "PRO",
		FailoverCount:   failoverCount,
		RiskGateBlocked: true,
		BlockReason:     strings.TrimSpace(blockReason),
		CalledAt:        time.Now().UTC().Format(time.RFC3339),
	}
	if apiKey != nil {
		payload.Sub2ApiAPIKeyID = apiKey.ID
		payload.Sub2ApiUserID = apiKey.UserID
		payload.APIKeyName = strings.TrimSpace(apiKey.Name)
		payload.APIKeyPrefix = maskAnyTokenAPIKey(apiKey.Key)
		payload.Sub2ApiGroupID = apiKey.GroupID
		if apiKey.Group != nil {
			payload.ClusterCode = strings.TrimSpace(apiKey.Group.Name)
		}
	}
	if account != nil {
		payload.Sub2ApiAccountID = account.ID
		payload.SourceAccountCode = strings.TrimSpace(account.Name)
		payload.SourceAccountEmail = strings.TrimSpace(account.Name)
		if tier := account.GetPoolTier(); tier != "" {
			payload.PoolTier = tier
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
	select {
	case e.ch <- payload:
	default:
		slog.Warn("anytoken trace queue full, dropping risk-gate trace", "trace_id", payload.TraceID)
	}
}

func (e *anyTokenTraceEmitter) worker() {
	for payload := range e.ch {
		e.deliverWithRetry(payload)
	}
}

func (e *anyTokenTraceEmitter) deliverWithRetry(payload AnyTokenTracePayload) {
	body, err := json.Marshal(payload)
	if err != nil {
		slog.Warn("anytoken trace marshal failed", "trace_id", payload.TraceID, "error", err)
		return
	}

	backoffs := []time.Duration{0, 300 * time.Millisecond, 1200 * time.Millisecond}
	var lastErr error
	for attempt, wait := range backoffs {
		if wait > 0 {
			time.Sleep(wait)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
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
		cancel()
		if err != nil {
			lastErr = err
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()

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

	return AnyTokenTracePayload{
		TraceID:             traceID,
		Sub2ApiUsageID:      u.ID,
		Sub2ApiUserID:       u.UserID,
		Sub2ApiAPIKeyID:     u.APIKeyID,
		APIKeyName:          apiKeyName,
		APIKeyPrefix:        apiKeyPrefix,
		Sub2ApiGroupID:      u.GroupID,
		ClusterCode:         clusterCode,
		Sub2ApiAccountID:    u.AccountID,
		SourceAccountID:     sourceAccountID,
		SourceAccountCode:   sourceCode,
		SourceAccountEmail:  sourceEmail,
		SourceAccountPlan:   sourcePlan,
		SourceEgressIP:      sourceEgressIP,
		SourceRegion:        sourceRegion,
		Model:               model,
		UpstreamModel:       upstreamModel,
		InputTokens:         u.InputTokens,
		OutputTokens:        u.OutputTokens,
		CacheReadTokens:     u.CacheReadTokens,
		CacheCreationTokens: u.CacheCreationTokens,
		TotalTokens:         totalTokens,
		CostUSD:             u.ActualCost,
		OriginalCostUSD:     u.TotalCost,
		TtftMs:              ttftMs,
		TotalLatencyMs:      durationMs,
		CacheHitPct:         cacheHitPct,
		ClientIP:            clientIP,
		StatusCode:          200,
		StatusText:          "200 OK",
		PoolTier:            poolTier,
		IsOverflow:          isOverflow,
		IsOpusDedicated:     isDedicated,
		FailoverCount:       meta.FailoverCount,
		RiskGateBlocked:     false,
		BackupRestricted:    backupRestricted,
		BlockReason:         "",
		CalledAt:            calledAt.UTC().Format(time.RFC3339),
	}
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
