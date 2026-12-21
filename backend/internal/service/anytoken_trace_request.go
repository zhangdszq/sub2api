package service

import (
	"context"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// anyTokenRelayAPIKeyPrefix is the name prefix the control plane gives the per-cluster
// API keys it provisions on a regional node for the primary gateway's relay accounts
// ("relay-<clusterCode>", owned by the regional admin user).
const anyTokenRelayAPIKeyPrefix = "relay-"

// anyTokenRequestTrace is the per-request trace ledger. It is created once at gateway
// ingress and shared by pointer through the gin context and the request context, so
// every trace reported for the request — including the success trace built later on a
// usage worker — carries the same client-visible trace id and request-scoped flags.
type anyTokenRequestTrace struct {
	id        string
	startedAt time.Time

	// reported is set once a terminal trace (usage record or error) was reported.
	reported atomic.Bool
	// relayHop is set when ingress verified an AnyToken relay envelope.
	relayHop atomic.Bool

	streamKnown        atomic.Bool
	stream             atomic.Bool
	streamInterrupted  atomic.Bool
	clientDisconnected atomic.Bool
}

type anyTokenRequestTraceContextKey struct{}

// BeginAnyTokenRequestTrace assigns the public correlation ID once, before authentication,
// body processing or any response write. Only the server's context may supply an ID.
func BeginAnyTokenRequestTrace(c *gin.Context) (string, time.Time) {
	if trace := anyTokenRequestTraceFromGin(c); trace != nil {
		return trace.id, trace.startedAt
	}
	var clientID string
	if c.Request != nil {
		clientID, _ = c.Request.Context().Value(ctxkey.ClientRequestID).(string)
	}
	id, err := uuid.Parse(clientID)
	if err != nil {
		id = uuid.New()
	}
	trace := &anyTokenRequestTrace{id: id.String(), startedAt: time.Now()}
	c.Set(anyTokenIngressTraceKey, trace)
	if c.Request != nil {
		c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), anyTokenRequestTraceContextKey{}, trace))
	}
	c.Header(AnyTokenTraceIDHeader, trace.id)
	return trace.id, trace.startedAt
}

func anyTokenRequestTraceFromGin(c *gin.Context) *anyTokenRequestTrace {
	if c == nil {
		return nil
	}
	if value, exists := c.Get(anyTokenIngressTraceKey); exists {
		if trace, ok := value.(*anyTokenRequestTrace); ok {
			return trace
		}
	}
	if c.Request != nil {
		return anyTokenRequestTraceFromContext(c.Request.Context())
	}
	return nil
}

func anyTokenRequestTraceFromContext(ctx context.Context) *anyTokenRequestTrace {
	if ctx == nil {
		return nil
	}
	trace, _ := ctx.Value(anyTokenRequestTraceContextKey{}).(*anyTokenRequestTrace)
	return trace
}

// CarryAnyTokenRequestTrace copies the request trace ledger from src onto dst, so work
// detached from the request (usage workers) reports under the same client trace id.
func CarryAnyTokenRequestTrace(dst, src context.Context) context.Context {
	trace := anyTokenRequestTraceFromContext(src)
	if trace == nil {
		return dst
	}
	if dst == nil {
		dst = context.Background()
	}
	return context.WithValue(dst, anyTokenRequestTraceContextKey{}, trace)
}

// MarkAnyTokenRequestTraceReported records that the request's terminal outcome is being
// reported by a usage record, so no fallback error trace is emitted for it afterwards.
func MarkAnyTokenRequestTraceReported(ctx context.Context) {
	if trace := anyTokenRequestTraceFromContext(ctx); trace != nil {
		trace.reported.Store(true)
	}
}

// RecordAnyTokenRequestStream records whether the client asked for a streaming response.
func RecordAnyTokenRequestStream(c *gin.Context, stream bool) {
	if trace := anyTokenRequestTraceFromGin(c); trace != nil {
		trace.stream.Store(stream)
		trace.streamKnown.Store(true)
	}
}

// MarkAnyTokenRequestStreamInterrupted records that the response stream ended before
// its terminal event while a partial usage result is still billed. A request whose
// client is already gone is reported as a client disconnect.
func MarkAnyTokenRequestStreamInterrupted(c *gin.Context) {
	trace := anyTokenRequestTraceFromGin(c)
	if trace == nil {
		return
	}
	trace.streamInterrupted.Store(true)
	if c.Request != nil && c.Request.Context().Err() != nil {
		trace.clientDisconnected.Store(true)
	}
}

func markAnyTokenRelayHop(ctx context.Context) {
	if trace := anyTokenRequestTraceFromContext(ctx); trace != nil {
		trace.relayHop.Store(true)
	}
}

// isAnyTokenRelayAPIKey reports whether key is a control-plane provisioned relay key:
// it belongs to an admin user and follows the "relay-<clusterCode>" naming. Customers
// cannot create admin-owned keys, so the classification cannot be forged by them.
func isAnyTokenRelayAPIKey(key *APIKey) bool {
	if key == nil || key.User == nil || key.User.Role != RoleAdmin {
		return false
	}
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(key.Name)), anyTokenRelayAPIKeyPrefix)
}

// resolveAnyTokenRelayHop reports whether this gateway handled the request as the regional
// hop of an AnyToken relay: the inbound request carried a verified relay signature, or it
// was authenticated with a relay key. The control plane drops such traces because the
// primary gateway already reports the same request.
func resolveAnyTokenRelayHop(ctx context.Context, key *APIKey) bool {
	if _, verified := TrustedClaudeInjectionModeFromContext(ctx); verified {
		return true
	}
	if trace := anyTokenRequestTraceFromContext(ctx); trace != nil && trace.relayHop.Load() {
		return true
	}
	return isAnyTokenRelayAPIKey(key)
}

// IsAnyTokenRelayHopRequest reports whether this gateway serves c as the regional
// hop of an AnyToken relay rather than as the client's ingress gateway.
func IsAnyTokenRelayHopRequest(c *gin.Context) bool {
	if c == nil || c.Request == nil {
		return false
	}
	return resolveAnyTokenRelayHop(c.Request.Context(), anyTokenAPIKeyFromGin(c))
}

func anyTokenAPIKeyFromGin(c *gin.Context) *APIKey {
	if c == nil {
		return nil
	}
	value, exists := c.Get("api_key")
	if !exists {
		return nil
	}
	key, _ := value.(*APIKey)
	return key
}

// resolveAnyTokenClientTraceID returns the X-AnyToken-Trace-Id value of the request that
// produced a usage record. Without the ledger it applies the ingress derivation rule to
// the client request id, which BeginAnyTokenRequestTrace adopts when it is a UUID.
func resolveAnyTokenClientTraceID(ctx context.Context, usageRequestID string) string {
	if trace := anyTokenRequestTraceFromContext(ctx); trace != nil {
		return trace.id
	}
	if ctx != nil {
		if clientID, _ := ctx.Value(ctxkey.ClientRequestID).(string); clientID != "" {
			if id, err := uuid.Parse(clientID); err == nil {
				return id.String()
			}
		}
	}
	if raw, ok := strings.CutPrefix(strings.TrimSpace(usageRequestID), "client:"); ok {
		if id, err := uuid.Parse(raw); err == nil {
			return id.String()
		}
	}
	return ""
}

// anyTokenStreamOutcome is the stream/billing outcome of one billed usage record.
type anyTokenStreamOutcome struct {
	clientDisconnected bool
	billingFailed      bool
}

type anyTokenStreamOutcomeContextKey struct{}

// withAnyTokenClientDisconnect records that the forward result observed a client disconnect.
func withAnyTokenClientDisconnect(ctx context.Context, disconnected bool) context.Context {
	if !disconnected {
		return ctx
	}
	outcome := anyTokenStreamOutcomeFromContext(ctx)
	outcome.clientDisconnected = true
	return context.WithValue(ctx, anyTokenStreamOutcomeContextKey{}, outcome)
}

// withAnyTokenBillingFailed records that usage was logged but charging it failed.
func withAnyTokenBillingFailed(ctx context.Context) context.Context {
	outcome := anyTokenStreamOutcomeFromContext(ctx)
	outcome.billingFailed = true
	return context.WithValue(ctx, anyTokenStreamOutcomeContextKey{}, outcome)
}

func anyTokenStreamOutcomeFromContext(ctx context.Context) anyTokenStreamOutcome {
	if ctx == nil {
		return anyTokenStreamOutcome{}
	}
	outcome, _ := ctx.Value(anyTokenStreamOutcomeContextKey{}).(anyTokenStreamOutcome)
	return outcome
}

// applyAnyTokenUsageOutcome fills the request-scoped and outcome fields of a usage trace.
// A stream cut by the client is reported as 499, one cut upstream as 502; both keep the
// billed partial usage.
func applyAnyTokenUsageOutcome(ctx context.Context, payload *AnyTokenTracePayload, u *UsageLog) {
	payload.ClientTraceID = resolveAnyTokenClientTraceID(ctx, u.RequestID)
	payload.RelayHop = resolveAnyTokenRelayHop(ctx, u.APIKey)
	stream := u.Stream
	payload.IsStream = &stream
	rate := u.RateMultiplier
	payload.RateMultiplier = &rate
	payload.CacheCreation5mTokens = u.CacheCreation5mTokens
	payload.CacheCreation1hTokens = u.CacheCreation1hTokens
	payload.UpstreamRateLimitTier = anyTokenUpstreamRateLimitTier(u.Account)

	outcome := anyTokenStreamOutcomeFromContext(ctx)
	payload.BillingFailed = outcome.billingFailed
	disconnected := outcome.clientDisconnected
	interrupted := false
	if trace := anyTokenRequestTraceFromContext(ctx); trace != nil {
		disconnected = disconnected || trace.clientDisconnected.Load()
		interrupted = trace.streamInterrupted.Load()
	}
	switch {
	case disconnected:
		payload.StatusCode, payload.StatusText = 499, "499 Client Closed Request"
		payload.ClientDisconnected, payload.StreamInterrupted = true, true
	case interrupted:
		payload.StatusCode, payload.StatusText = 502, "502 Bad Gateway"
		payload.StreamInterrupted = true
	}
}

// applyAnyTokenRequestScope fills the request-scoped fields of an error trace.
func applyAnyTokenRequestScope(ctx context.Context, payload *AnyTokenTracePayload, trace *anyTokenRequestTrace, key *APIKey) {
	payload.RelayHop = resolveAnyTokenRelayHop(ctx, key)
	if trace == nil {
		return
	}
	payload.ClientTraceID = trace.id
	if trace.streamKnown.Load() {
		stream := trace.stream.Load()
		payload.IsStream = &stream
	}
}

// anyTokenUpstreamRateLimitTier returns the rate-limit tier the upstream declared for the
// account, when the gateway has recorded one: an explicit rate_limit_tier from the account
// credentials or extra, or the ChatGPT plan type that OpenAI OAuth responses report.
func anyTokenUpstreamRateLimitTier(account *Account) string {
	if account == nil {
		return ""
	}
	for _, key := range []string{"rate_limit_tier", "rateLimitTier"} {
		if v := strings.TrimSpace(account.GetCredential(key)); v != "" {
			return truncateUTF8Bytes(v, 64)
		}
		if v := anyTokenExtraStr(account.Extra, key); v != "" {
			return truncateUTF8Bytes(v, 64)
		}
	}
	if account.Platform == PlatformOpenAI && account.Type == AccountTypeOAuth {
		return truncateUTF8Bytes(strings.TrimSpace(account.GetCredential("plan_type")), 64)
	}
	return ""
}
