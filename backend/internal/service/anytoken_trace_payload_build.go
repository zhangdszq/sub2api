package service

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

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

func buildAnyTokenTracePayload(u *UsageLog) AnyTokenTracePayload {
	return buildAnyTokenTracePayloadWithContext(context.Background(), u)
}

func buildAnyTokenTracePayloadWithContext(ctx context.Context, u *UsageLog) AnyTokenTracePayload {
	payload := newAnyTokenTraceBasePayload(u)
	payload.UpstreamRequestID = resolveAnyTokenTraceUpstreamRequestID(ctx, u)
	if u.SessionID != nil {
		payload.SessionID = sanitizeSessionID(*u.SessionID)
	}
	applyUpstreamProofToPayload(&payload, AnyTokenTraceUpstreamProofFromContext(ctx))
	applyUsageSourceToPayload(&payload, u)
	payload.PoolTier = resolveAnyTokenTracePoolTier(u, payload.SourceAccountPlan)

	meta, hasMeta := DualPoolTraceMetaFromContext(ctx)
	isDualPool := u.Account != nil && u.Account.IsDualPoolEnabled()
	payload.IsOverflow = meta.IsOverflow
	payload.IsOpusDedicated = meta.IsOpusDedicated
	payload.FailoverCount = meta.FailoverCount
	if hasMeta {
		payload.BackupRestricted = &meta.BackupTierRestricted
	} else if isDualPool && payload.PoolTier == "MAX" {
		payload.IsOpusDedicated = u.Account.IsModelDedicatedLane(payload.Model)
	}

	if hasMeta {
		applyStickyTraceMetaToPayload(&payload, meta.StickyBoundAccountID, meta.StickyHonored)
	}
	applyRelaySourceToTracePayload(&payload, AnyTokenTraceRelaySourceFromContext(ctx))
	payload.applyCrossPoolOverflow(u.APIKey, u.Account)
	applyAnyTokenUsageOutcome(ctx, &payload, u)
	return payload
}

// newAnyTokenTraceBasePayload fills the fields derived purely from the UsageLog itself
// (identity, model, tokens, latency, cache hit ratio, api key, client IP and timestamp).
func newAnyTokenTraceBasePayload(u *UsageLog) AnyTokenTracePayload {
	apiKeyName := ""
	apiKeyPrefix := ""
	if u.APIKey != nil {
		apiKeyName = strings.TrimSpace(u.APIKey.Name)
		apiKeyPrefix = maskAnyTokenAPIKey(u.APIKey.Key)
	}

	clientIP := ""
	if u.IPAddress != nil {
		clientIP = strings.TrimSpace(*u.IPAddress)
	}

	calledAt := u.CreatedAt
	if calledAt.IsZero() {
		calledAt = time.Now()
	}

	return AnyTokenTracePayload{
		TraceID:               resolveAnyTokenTraceID(u),
		Sub2ApiUsageID:        u.ID,
		Sub2ApiUserID:         u.UserID,
		Sub2ApiAPIKeyID:       u.APIKeyID,
		APIKeyName:            apiKeyName,
		APIKeyPrefix:          apiKeyPrefix,
		Sub2ApiGroupID:        u.GroupID,
		Sub2ApiAccountID:      u.AccountID,
		Model:                 resolveAnyTokenTraceModel(u),
		UpstreamModel:         trimmedStringOrEmpty(u.UpstreamModel),
		UpstreamResponseModel: trimmedStringOrEmpty(u.UpstreamResponseModel),
		InputTokens:           u.InputTokens,
		OutputTokens:          u.OutputTokens,
		CacheReadTokens:       u.CacheReadTokens,
		CacheCreationTokens:   u.CacheCreationTokens,
		TotalTokens:           u.TotalTokens(),
		CostUSD:               u.ActualCost,
		OriginalCostUSD:       u.TotalCost,
		TtftMs:                positiveIntOrZero(u.FirstTokenMs),
		TotalLatencyMs:        positiveIntOrZero(u.DurationMs),
		CacheHitPct:           anyTokenCacheHitPct(u),
		ClientIP:              clientIP,
		StatusCode:            200,
		StatusText:            "200 OK",
		RiskGateBlocked:       false,
		BlockReason:           "",
		CalledAt:              calledAt.UTC().Format(time.RFC3339Nano),
	}
}

// resolveAnyTokenTraceID uses the request id, falling back to a usage-id or time based id.
func resolveAnyTokenTraceID(u *UsageLog) string {
	traceID := strings.TrimSpace(u.RequestID)
	if traceID == "" {
		if u.ID > 0 {
			traceID = fmt.Sprintf("trc_usage_%d", u.ID)
		} else {
			traceID = fmt.Sprintf("trc_%d_%d", u.ID, time.Now().UnixNano())
		}
	}
	return traceID
}

// resolveAnyTokenTraceModel prefers the client-requested model over the billed model.
func resolveAnyTokenTraceModel(u *UsageLog) string {
	model := strings.TrimSpace(u.RequestedModel)
	if model == "" {
		model = strings.TrimSpace(u.Model)
	}
	return model
}

// trimmedStringOrEmpty returns the trimmed value of v, or "" when v is nil.
func trimmedStringOrEmpty(v *string) string {
	if v == nil {
		return ""
	}
	return strings.TrimSpace(*v)
}

// positiveIntOrZero dereferences v when it is set and positive, otherwise returns 0.
func positiveIntOrZero(v *int) int {
	if v != nil && *v > 0 {
		return *v
	}
	return 0
}

// anyTokenCacheHitPct returns the cache read share of all input-side tokens, rounded to 0.1%.
func anyTokenCacheHitPct(u *UsageLog) float64 {
	cacheDenom := u.InputTokens + u.CacheReadTokens + u.CacheCreationTokens
	cacheHitPct := 0.0
	if cacheDenom > 0 && u.CacheReadTokens > 0 {
		cacheHitPct = math.Round((float64(u.CacheReadTokens)/float64(cacheDenom))*1000.0) / 10.0
	}
	return cacheHitPct
}

// applyUpstreamProofToPayload copies upstream response provenance into the payload; the
// usage log's own upstream response model wins over the proof's when both are present.
func applyUpstreamProofToPayload(payload *AnyTokenTracePayload, proof *AnyTokenUpstreamProof) {
	if proof == nil {
		return
	}
	payload.UpstreamMessageID = proof.UpstreamMessageID
	if payload.UpstreamResponseModel == "" {
		payload.UpstreamResponseModel = proof.UpstreamResponseModel
	}
	payload.UpstreamCfRay = proof.UpstreamCfRay
	payload.UpstreamOrgID = proof.UpstreamOrgID
	payload.UpstreamQuota5hPct = proof.UpstreamQuota5hPct
	payload.UpstreamQuota5hReset = proof.UpstreamQuota5hReset
	payload.UpstreamQuota7dPct = proof.UpstreamQuota7dPct
	payload.UpstreamQuota7dReset = proof.UpstreamQuota7dReset
}

// applyUsageSourceToPayload resolves cluster and source-account attribution from the usage
// log's group, api key and account (including anytoken_* account extras).
func applyUsageSourceToPayload(payload *AnyTokenTracePayload, u *UsageLog) {
	clusterCode := ""
	if u.Group != nil {
		clusterCode = strings.TrimSpace(u.Group.Name)
	} else if u.APIKey != nil && u.APIKey.Group != nil {
		clusterCode = strings.TrimSpace(u.APIKey.Group.Name)
	}
	payload.SourceAccountPlan = "Claude Max 20x"

	if u.Account != nil {
		payload.SourceAccountCode = strings.TrimSpace(u.Account.Name)
		payload.SourceAccountEmail = strings.TrimSpace(u.Account.Name)
		if u.Account.Proxy != nil {
			payload.SourceEgressIP = strings.TrimSpace(u.Account.Proxy.Host)
		}
		if extra := u.Account.Extra; extra != nil {
			if id, ok := anyTokenExtraInt64(extra, "anytoken_account_id"); ok {
				payload.SourceAccountID = &id
			}
			overrideIfSet(&payload.SourceAccountCode, anyTokenExtraStr(extra, "anytoken_account_code"))
			overrideIfSet(&payload.SourceAccountEmail, anyTokenExtraStr(extra, "anytoken_email"))
			overrideIfSet(&payload.SourceAccountPlan, anyTokenExtraStr(extra, "anytoken_plan"))
			overrideIfSet(&payload.SourceEgressIP, anyTokenExtraStr(extra, "anytoken_egress_ip"))
			overrideIfSet(&payload.SourceRegion, anyTokenExtraStr(extra, "anytoken_region"))
			if clusterCode == "" {
				clusterCode = anyTokenExtraStr(extra, "anytoken_cluster_code")
			}
		}
	}
	if payload.SourceAccountCode == "" && u.AccountID > 0 {
		payload.SourceAccountCode = fmt.Sprintf("SUB2API-ACC-%d", u.AccountID)
	}
	payload.ClusterCode = clusterCode
}

// overrideIfSet replaces *dst with v when v is non-empty.
func overrideIfSet(dst *string, v string) {
	if v != "" {
		*dst = v
	}
}

// resolveAnyTokenTracePoolTier prefers the account's configured pool tier and otherwise
// infers PRO/MAX from the source plan name.
func resolveAnyTokenTracePoolTier(u *UsageLog, sourcePlan string) string {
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
	return poolTier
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
