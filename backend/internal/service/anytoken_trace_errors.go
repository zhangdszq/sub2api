package service

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

// AnyTokenErrorTrace describes the terminal, non-billable outcome of one gateway request.
type AnyTokenErrorTrace struct {
	APIKey  *APIKey
	Account *Account
	// AccountID attributes the trace when only the selected account id is known.
	AccountID            int64
	RelaySource          *AnyTokenRelaySourceMeta
	Model                string
	StatusCode           int
	UpstreamRequestID    string
	SessionID            string
	FailoverCount        int
	BlockReason          string
	RiskGateBlocked      bool
	StickyBoundAccountID int64
	StickyHonored        *bool
}

// gatewayRequestValidationError identifies a request rejected before contacting an upstream.
type gatewayRequestValidationError struct{ error }

func (e *gatewayRequestValidationError) Unwrap() error { return e.error }

func IsGatewayRequestValidationError(err error) bool {
	var local *gatewayRequestValidationError
	// Beta policy is evaluated for the selected route, before any upstream
	// request. A provider's own HTTP 400 must not match this classification.
	var blocked *BetaBlockedError
	return errors.As(err, &local) || errors.As(err, &blocked)
}

// EmitAnyTokenRequestErrorTrace reports t as the terminal trace of the request bound to c.
// A request reports at most one terminal trace: calls after an error trace was emitted or
// a usage record was submitted for the same request are ignored.
func EmitAnyTokenRequestErrorTrace(c *gin.Context, t AnyTokenErrorTrace) {
	if c == nil || c.Request == nil {
		return
	}
	e := getAnyTokenEmitter()
	if e == nil {
		return
	}
	BeginAnyTokenRequestTrace(c)
	trace := anyTokenRequestTraceFromGin(c)
	if trace.reported.Swap(true) {
		slog.Debug("anytoken error trace skipped, request already reported", "client_trace_id", trace.id)
		return
	}
	payload := buildAnyTokenErrorTracePayload(t, c.ClientIP())
	applyAnyTokenRequestScope(c.Request.Context(), &payload, trace, t.APIKey)
	e.enqueueErrorTrace(payload)
}

// EmitAnyTokenLocalValidationError reports a request rejected locally at gateway
// ingress (e.g., unknown top-level field) before selecting any upstream account.
func EmitAnyTokenLocalValidationError(c *gin.Context, apiKey *APIKey, model, requestKind string) {
	emitAnyTokenLocalValidationError(c, apiKey, model, requestKind, 0)
}

// emitAnyTokenLocalValidationError reports a local rejection. Its trace id is the public
// trace id, so a repeated report of the same event updates the same control-plane record.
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
	trace := anyTokenRequestTraceFromGin(c)
	trace.reported.Store(true)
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
	applyAnyTokenRequestScope(c.Request.Context(), &payload, trace, apiKey)
	e.enqueueErrorTrace(payload)
}

// EmitAnyTokenForwardError reports a terminal forwarding error with no billable result,
// whether or not the upstream returned a request id.
func EmitAnyTokenForwardError(c *gin.Context, apiKey *APIKey, account *Account, model string, failoverCount int, err error) {
	if IsGatewayRequestValidationError(err) {
		emitAnyTokenLocalValidationError(c, apiKey, model, AnyTokenRequestMessages, failoverCount)
		return
	}
	if c == nil || c.Writer == nil {
		return
	}
	status := c.Writer.Status()
	if status < http.StatusBadRequest {
		status = http.StatusBadGateway
	}
	stickyBoundID, stickyHonored := AnyTokenStickyTraceFromGinContext(c)
	EmitAnyTokenRequestErrorTrace(c, AnyTokenErrorTrace{
		APIKey:               apiKey,
		Account:              account,
		RelaySource:          AnyTokenRelaySourceFromGinContext(c),
		Model:                model,
		StatusCode:           status,
		UpstreamRequestID:    ExtractResponseUpstreamRequestID(c),
		SessionID:            ResolveTraceSessionID(c, ""),
		FailoverCount:        failoverCount,
		StickyBoundAccountID: stickyBoundID,
		StickyHonored:        stickyHonored,
	})
}

// EmitAnyTokenBlockedTrace asynchronously reports a terminally blocked request
// prevented by the dual-pool risk/compliance gate.
func EmitAnyTokenBlockedTrace(apiKey *APIKey, account *Account, model string, clientIP string, statusCode int, failoverCount int, blockReason string) {
	EmitAnyTokenErrorTrace(apiKey, account, model, clientIP, statusCode, "", "", failoverCount, blockReason, true)
}

// EmitAnyTokenErrorTrace asynchronously reports a terminally failed or risk-gate-blocked
// upstream request outside any gin request scope. Gateway handlers use
// EmitAnyTokenRequestErrorTrace, which also deduplicates and carries the client trace id.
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
	e := getAnyTokenEmitter()
	if e == nil {
		return
	}
	e.enqueueErrorTrace(buildAnyTokenErrorTracePayload(AnyTokenErrorTrace{
		APIKey:            apiKey,
		Account:           account,
		Model:             model,
		StatusCode:        statusCode,
		UpstreamRequestID: upstreamRequestID,
		SessionID:         sessionID,
		FailoverCount:     failoverCount,
		BlockReason:       blockReason,
		RiskGateBlocked:   riskGateBlocked,
	}, clientIP))
}

func buildAnyTokenErrorTracePayload(t AnyTokenErrorTrace, clientIP string) AnyTokenTracePayload {
	tracePrefix := "err"
	statusText := formatAnyTokenErrorStatusText(t.StatusCode)
	poolTier := ""
	if t.RiskGateBlocked {
		tracePrefix = "gate"
		statusText = fmt.Sprintf("%d RISK_GATE_BLOCKED", t.StatusCode)
		poolTier = "PRO"
	}
	payload := AnyTokenTracePayload{
		TraceID:           fmt.Sprintf("%s-%d-%d", tracePrefix, time.Now().UnixNano(), t.FailoverCount),
		UpstreamRequestID: truncateUTF8Bytes(strings.TrimSpace(t.UpstreamRequestID), maxAnyTokenUpstreamID),
		SessionID:         sanitizeSessionID(t.SessionID),
		Model:             strings.TrimSpace(t.Model),
		ClientIP:          strings.TrimSpace(clientIP),
		StatusCode:        t.StatusCode,
		StatusText:        statusText,
		PoolTier:          poolTier,
		FailoverCount:     t.FailoverCount,
		RiskGateBlocked:   t.RiskGateBlocked,
		BlockReason:       strings.TrimSpace(t.BlockReason),
		CalledAt:          time.Now().UTC().Format(time.RFC3339Nano),
	}
	payload.setErrorAPIKey(t.APIKey)
	payload.Sub2ApiAccountID = t.AccountID
	if t.Account != nil {
		payload.setErrorAccount(t.Account)
	}
	applyStickyTraceMetaToPayload(&payload, t.StickyBoundAccountID, t.StickyHonored)
	applyRelaySourceToTracePayload(&payload, t.RelaySource)
	payload.applyCrossPoolOverflow(t.APIKey, t.Account)
	return payload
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

func (p *AnyTokenTracePayload) setErrorAccount(account *Account) {
	p.Sub2ApiAccountID = account.ID
	p.SourceAccountCode = strings.TrimSpace(account.Name)
	p.SourceAccountEmail = strings.TrimSpace(account.Name)
	p.UpstreamRateLimitTier = anyTokenUpstreamRateLimitTier(account)
	if tier := account.GetPoolTier(); tier != "" {
		p.PoolTier = tier
	}
	if account.Proxy != nil {
		p.SourceEgressIP = strings.TrimSpace(account.Proxy.Host)
	}
	if account.Extra == nil {
		return
	}
	if id, ok := anyTokenExtraInt64(account.Extra, "anytoken_account_id"); ok {
		p.SourceAccountID = &id
	}
	if v := anyTokenExtraStr(account.Extra, "anytoken_account_code"); v != "" {
		p.SourceAccountCode = v
	}
	if v := anyTokenExtraStr(account.Extra, "anytoken_email"); v != "" {
		p.SourceAccountEmail = v
	}
	if v := anyTokenExtraStr(account.Extra, "anytoken_plan"); v != "" {
		p.SourceAccountPlan = v
	}
	if v := anyTokenExtraStr(account.Extra, "anytoken_egress_ip"); v != "" {
		p.SourceEgressIP = v
	}
	if v := anyTokenExtraStr(account.Extra, "anytoken_region"); v != "" {
		p.SourceRegion = v
	}
	if v := anyTokenExtraStr(account.Extra, "anytoken_cluster_code"); v != "" && p.ClusterCode == "" {
		p.ClusterCode = v
	}
}

func (e *anyTokenTraceEmitter) enqueueErrorTrace(payload AnyTokenTracePayload) {
	select {
	case e.ch <- payload:
	default:
		slog.Warn("anytoken trace queue full, dropping error trace", "trace_id", payload.TraceID, "risk_gate_blocked", payload.RiskGateBlocked)
	}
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
