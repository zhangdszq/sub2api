package handler

import (
	"net/http"
	"strings"

	middleware2 "github.com/Wei-Shaw/sub2api/internal/server/middleware"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
)

// emitFailoverErrorTrace reports the terminal error trace of a request whose upstream
// attempts ended in failoverErr (nil when selection ran out before any upstream error).
// account is the account of the last attempt, nil when the request ended in selection;
// riskGate marks a request stopped by the dual-pool risk gate.
func emitFailoverErrorTrace(
	c *gin.Context,
	fs *FailoverState,
	apiKey *service.APIKey,
	account *service.Account,
	model string,
	sessionID string,
	failoverErr *service.UpstreamFailoverError,
	riskGate bool,
) {
	status := http.StatusBadGateway
	if riskGate {
		status = http.StatusForbidden
	}
	var upstreamReqID string
	var relaySource *service.AnyTokenRelaySourceMeta
	var lastAccountID int64
	if failoverErr != nil {
		if failoverErr.StatusCode > 0 {
			status = failoverErr.StatusCode
		}
		upstreamReqID = service.ExtractUpstreamRequestID(failoverErr.ResponseHeaders)
		relaySource = service.ExtractAnyTokenRelaySourceFromHeaders(account, failoverErr.ResponseHeaders)
		// Selection ran out after an upstream error: attribute it to the account that returned it.
		if value, ok := c.Get(opsAccountIDKey); ok && account == nil {
			lastAccountID, _ = value.(int64)
		}
	}
	blockReason := ""
	if riskGate {
		blockReason = fs.BlockReason
	}
	stickyBoundID, stickyHonored := fs.StickyTraceSnapshot(account)
	service.EmitAnyTokenRequestErrorTrace(c, service.AnyTokenErrorTrace{
		APIKey:               apiKey,
		Account:              account,
		AccountID:            lastAccountID,
		RelaySource:          relaySource,
		Model:                model,
		StatusCode:           status,
		UpstreamRequestID:    upstreamReqID,
		SessionID:            sessionID,
		FailoverCount:        fs.SwitchCount,
		BlockReason:          blockReason,
		RiskGateBlocked:      riskGate,
		StickyBoundAccountID: stickyBoundID,
		StickyHonored:        stickyHonored,
	})
}

// AnyTokenTraceGuardMiddleware reports one fallback error trace for an inference request
// that failed once routing began — no account was available, or it failed after an
// account was selected — when its handler reported no trace itself. It covers every
// protocol; successful, locally rejected and unauthenticated requests are never reported.
func AnyTokenTraceGuardMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Next()
		emitAnyTokenTraceGuard(c)
	}
}

func emitAnyTokenTraceGuard(c *gin.Context) {
	if !anyTokenTraceGuardApplies(c) {
		return
	}
	apiKey, _ := middleware2.GetAPIKeyFromContext(c)
	model, _ := c.Get(opsModelKey)
	modelName, _ := model.(string)
	accountID, _ := c.Get(opsAccountIDKey)
	selectedID, _ := accountID.(int64)
	stickyBoundID, stickyHonored := service.AnyTokenStickyTraceFromGinContext(c)
	service.EmitAnyTokenRequestErrorTrace(c, service.AnyTokenErrorTrace{
		APIKey:               apiKey,
		AccountID:            selectedID,
		RelaySource:          service.AnyTokenRelaySourceFromGinContext(c),
		Model:                modelName,
		StatusCode:           c.Writer.Status(),
		UpstreamRequestID:    service.ExtractResponseUpstreamRequestID(c),
		SessionID:            service.ResolveTraceSessionID(c, ""),
		StickyBoundAccountID: stickyBoundID,
		StickyHonored:        stickyHonored,
	})
}

func anyTokenTraceGuardApplies(c *gin.Context) bool {
	if c == nil || c.Request == nil || c.Request.Method != http.MethodPost {
		return false
	}
	if c.Writer.Status() < http.StatusBadRequest || isAnyTokenTokenCountPath(c.Request.URL.Path) {
		return false
	}
	if _, rejected := middleware2.GetIngressRejectReason(c); rejected || service.HasOpsClientBusinessLimited(c) {
		return false
	}
	if apiKey, ok := middleware2.GetAPIKeyFromContext(c); !ok || apiKey == nil {
		return false
	}
	_, accountSelected := c.Get(opsAccountIDKey)
	return accountSelected || isOpsRoutingCapacityLimited(c)
}

// isAnyTokenTokenCountPath matches token-count endpoints, which are never billed and so
// never reported, on any protocol.
func isAnyTokenTokenCountPath(path string) bool {
	lower := strings.ToLower(path)
	return strings.Contains(lower, "count_tokens") || strings.Contains(lower, "counttokens") ||
		strings.Contains(lower, "input_tokens")
}

// writeAnyTokenRelaySourceHeaders attributes a relayed request to the serving account on
// the response to the primary gateway. It is a no-op unless the request is a verified
// relay hop, and must run before the response headers are written.
func writeAnyTokenRelaySourceHeaders(c *gin.Context, account *service.Account, failoverCount int) {
	if c == nil || c.Request == nil || c.Writer.Written() {
		return
	}
	ctx := service.WithDualPoolTraceMeta(c.Request.Context(), service.DualPoolTraceMeta{FailoverCount: failoverCount})
	service.WriteAnyTokenRelaySourceHeaders(ctx, c, account)
}
