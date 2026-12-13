package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

type anyTokenTraceUpstreamReqIDContextKey struct{}
type anyTokenTraceRelaySourceContextKey struct{}
type anyTokenTraceUpstreamProofContextKey struct{}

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
	// IsOverflow reports a regional Pro->Max overflow; FailoverCount the regional account switches.
	IsOverflow    bool `json:"is_overflow,omitempty"`
	FailoverCount int  `json:"failover_count,omitempty"`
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

// WriteAnyTokenRelaySourceHeaders emits internal source-account attribution headers ONLY
// on responses to verified internal AnyToken relay requests (e.g. SG -> US Worker): an
// HMAC-verified relay envelope or a control-plane relay key, for every protocol.
// For all non-relay requests it strips the header so nothing leaks to external callers.
func WriteAnyTokenRelaySourceHeaders(ctx context.Context, c *gin.Context, account *Account) {
	if c == nil || c.Writer == nil {
		return
	}
	StripAnyTokenRelaySourceHeaders(c.Writer.Header())
	if account == nil || !resolveAnyTokenRelayHop(ctx, anyTokenAPIKeyFromGin(c)) {
		return
	}
	meta := buildAnyTokenRelaySourceMeta(account)
	if meta == nil {
		return
	}
	if dualMeta, ok := DualPoolTraceMetaFromContext(ctx); ok {
		meta.IsOverflow = dualMeta.IsOverflow
		meta.FailoverCount = dualMeta.FailoverCount
		if dualMeta.StickyHonored != nil {
			honored := *dualMeta.StickyHonored
			meta.StickyHonored = &honored
			if honored && meta.AccountID != nil && *meta.AccountID > 0 {
				srcBoundID := *meta.AccountID
				meta.StickyBoundSourceAccountID = &srcBoundID
			}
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
	// A regional overflow is an overflow of this request even when the gateway's relay
	// account itself was a first choice; failovers add up across both hops.
	payload.IsOverflow = payload.IsOverflow || src.IsOverflow
	if src.FailoverCount > 0 {
		payload.FailoverCount += src.FailoverCount
	}
	applyRelaySourceStickyToPayload(payload, src)
}

func applyRelaySourceStickyToPayload(payload *AnyTokenTracePayload, src *AnyTokenRelaySourceMeta) {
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
