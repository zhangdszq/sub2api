package service

import (
	"context"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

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
