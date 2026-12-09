package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/claude"
	"github.com/Wei-Shaw/sub2api/internal/pkg/tlsfingerprint"
)

const (
	defaultAnthropicEgressCanaryURL = "https://api.anthropic.com/cdn-cgi/trace"
	egressCanaryDisableEnv          = "SUB2API_ANTHROPIC_EGRESS_CANARY_DISABLED"

	egressCanaryDispatchWait     = 1200 * time.Millisecond
	egressCanaryTimeout          = 2500 * time.Millisecond
	egressCanaryOKSoftTTL        = 20 * time.Second
	egressCanaryOKTTL            = 60 * time.Second
	egressCanaryBlockedTTL       = 30 * time.Second
	egressCanaryFailOpenTTL      = 30 * time.Second
	egressCanaryCircuitOpenTTL   = 5 * time.Minute
	egressCanaryCircuitThreshold = 3
	egressCanaryMaxBodyBytes     = 8192
	egressCanaryMaxEntries       = 4096
	egressCanaryAccountHoldTTL   = 60 * time.Second

	egressGeoBlockedReason = GatewayFailureReason("egress_geo_blocked")
)

// anthropicBlockedCountryCodes 列出 Anthropic 明确不支持或高危受限的出口地区码（含 Cloudflare
// Tor "T1" 与未知 "XX"）。仅在成功拿到真实 cdn-cgi/trace 且 loc 命中该集合时本地拦截；
// cdn-cgi/trace 本身超时/5xx/404/畸形一律 fail-open，绝不因探测端点抖动影响正常业务。
var anthropicBlockedCountryCodes = map[string]struct{}{
	"AF": {}, "BY": {}, "CD": {}, "CF": {}, "CN": {},
	"CU": {}, "ER": {}, "ET": {}, "HK": {}, "IQ": {},
	"IR": {}, "KP": {}, "LB": {}, "LY": {}, "MM": {},
	"MO": {}, "NI": {}, "RU": {}, "SD": {}, "SO": {},
	"SS": {}, "SY": {}, "T1": {}, "VE": {}, "XX": {},
	"YE": {}, "ZW": {},
}

// EgressGeoBlockedError 表示发往 Anthropic OAuth 之前的零凭据出口金丝雀检测到代理出口
// 漂移至受限地区，网关已在本地拦截该请求，未携带 OAuth Token 发包。
type EgressGeoBlockedError struct {
	ProxyHost string
	Country   string
	IP        string
	AccountID int64
}

func (e *EgressGeoBlockedError) Error() string {
	if e == nil {
		return "anthropic egress geo blocked"
	}
	return fmt.Sprintf("anthropic egress geo blocked before sending token (account=%d proxy=%s loc=%s ip=%s)",
		e.AccountID, e.ProxyHost, e.Country, e.IP)
}

type egressCanaryVerdict uint8

const (
	egressVerdictOK egressCanaryVerdict = iota + 1
	egressVerdictBlocked
	egressVerdictFailOpen
)

type egressCanaryEntry struct {
	verdict   egressCanaryVerdict
	ip        string
	loc       string
	refreshAt time.Time
	expiresAt time.Time
}

type egressCanaryCall struct {
	done chan struct{}
	err  error
}

type anthropicEgressCanary struct {
	mu                  sync.Mutex
	entries             map[string]*egressCanaryEntry
	lastGood            map[string]egressCanaryEntry
	inflight            map[string]*egressCanaryCall
	consecutiveDegraded int
	circuitOpenUntil    time.Time
	halfOpenProbing     bool

	now      func() time.Time
	traceURL string
}

func newAnthropicEgressCanary() *anthropicEgressCanary {
	return &anthropicEgressCanary{
		entries:  make(map[string]*egressCanaryEntry),
		lastGood: make(map[string]egressCanaryEntry),
		inflight: make(map[string]*egressCanaryCall),
		now:      time.Now,
		traceURL: defaultAnthropicEgressCanaryURL,
	}
}

var defaultAnthropicEgressCanary = newAnthropicEgressCanary()

func isAnthropicEgressCanaryDisabled() bool {
	v := strings.TrimSpace(os.Getenv(egressCanaryDisableEnv))
	return strings.EqualFold(v, "true") || v == "1" || strings.EqualFold(v, "yes")
}

func shouldRunAnthropicEgressCanary(req *http.Request, proxyURL string, account *Account) bool {
	if isAnthropicEgressCanaryDisabled() {
		return false
	}
	if account == nil || !account.IsAnthropicOAuthOrSetupToken() {
		return false
	}
	if strings.TrimSpace(proxyURL) == "" || req == nil || req.URL == nil {
		return false
	}
	return strings.EqualFold(req.URL.Hostname(), "api.anthropic.com")
}

func sanitizeProxyHostForLog(proxyURL string) string {
	u, err := url.Parse(strings.TrimSpace(proxyURL))
	if err != nil || u.Host == "" {
		return "proxy"
	}
	return u.Host
}

func isAnthropicBlockedCountry(loc string) bool {
	_, blocked := anthropicBlockedCountryCodes[strings.ToUpper(strings.TrimSpace(loc))]
	return blocked
}

// parseCloudflareTrace 解析 Cloudflare /cdn-cgi/trace 纯文本响应。
// 要求同时具备有效的 2 位地区码 loc、非空 ip 以及至少一个 Cloudflare 特征字段（fl/h/ts/colo），
// 避免把非 trace 的 HTML/JSON 200 响应误判为有效结果。
func parseCloudflareTrace(body []byte) (ip, loc string, ok bool) {
	if len(body) == 0 {
		return "", "", false
	}
	hasCFMarker := false
	for _, rawLine := range strings.Split(string(body), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		k, v, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "ip":
			ip = v
		case "loc":
			loc = strings.ToUpper(v)
		case "fl", "h", "ts", "colo":
			if v != "" {
				hasCFMarker = true
			}
		}
	}
	if !hasCFMarker || ip == "" || len(loc) != 2 {
		return "", "", false
	}
	for i := 0; i < 2; i++ {
		c := loc[i]
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
			return "", "", false
		}
	}
	return ip, loc, true
}

func isTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func (c *anthropicEgressCanary) currentTime() time.Time {
	if c != nil && c.now != nil {
		return c.now()
	}
	return time.Now()
}

func (c *anthropicEgressCanary) targetURL() string {
	if c != nil && c.traceURL != "" {
		return c.traceURL
	}
	return defaultAnthropicEgressCanaryURL
}

func (c *anthropicEgressCanary) check(
	ctx context.Context,
	upstream HTTPUpstream,
	proxyURL string,
	account *Account,
	profile *tlsfingerprint.Profile,
) error {
	if c == nil || upstream == nil || account == nil || strings.TrimSpace(proxyURL) == "" {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}

	now := c.currentTime()
	proxyHost := sanitizeProxyHostForLog(proxyURL)
	accountID := account.ID
	accountConcurrency := account.Concurrency

	c.mu.Lock()
	// 1. 先读单代理缓存：
	//   - 未到软过期 / 非 OK 条目：直接 0ms 返回；
	//   - OK 条目落在 [SoftTTL, HardTTL) 窗口：立即 0ms 放行，并在后台单飞异步续期，
	//     让活跃代理在稳态流量下始终保持 0ms TTFT 增量。
	entry := c.entries[proxyURL]
	var lastBlock error
	if entry != nil {
		if entry.verdict == egressVerdictBlocked {
			lastBlock = &EgressGeoBlockedError{ProxyHost: proxyHost, Country: entry.loc, IP: entry.ip, AccountID: accountID}
		}
		if now.Before(entry.expiresAt) {
			if entry.verdict != egressVerdictOK || entry.refreshAt.IsZero() || now.Before(entry.refreshAt) {
				c.mu.Unlock()
				return lastBlock
			}
			// 命中已验证 OK 代理的软过期窗口：检查熔断与在途状态，决定是否拉起后台续期。
			isHalfOpen := false
			if !c.circuitOpenUntil.IsZero() {
				if now.Before(c.circuitOpenUntil) || c.halfOpenProbing {
					c.mu.Unlock()
					return nil
				}
				c.halfOpenProbing = true
				isHalfOpen = true
			}
			if _, exists := c.inflight[proxyURL]; exists {
				if isHalfOpen {
					c.halfOpenProbing = false
				}
				c.mu.Unlock()
				return nil
			}
			call := &egressCanaryCall{done: make(chan struct{})}
			c.inflight[proxyURL] = call
			c.mu.Unlock()
			c.launchProbeAsync(ctx, call, upstream, proxyURL, proxyHost, accountID, accountConcurrency, profile, isHalfOpen, nil)
			return nil
		}
	}

	// 2. 全局熔断器：如果 cdn-cgi/trace 本身连续降级已熔断，5 分钟内 0ms 直接放行，
	// 绝不因探测端点挂掉拖慢或阻断正常业务。
	isHalfOpen := false
	if !c.circuitOpenUntil.IsZero() {
		if now.Before(c.circuitOpenUntil) {
			c.mu.Unlock()
			return lastBlock
		}
		if c.halfOpenProbing {
			// 已有 1 个请求在半开探活，其余并发请求直接 0ms 放行。
			c.mu.Unlock()
			return lastBlock
		}
		c.halfOpenProbing = true
		isHalfOpen = true
	}

	// 3. 单代理 singleflight 去重，避免到期瞬间并发惊群打爆 cdn-cgi/trace。
	if inflight, ok := c.inflight[proxyURL]; ok {
		if isHalfOpen {
			c.halfOpenProbing = false
		}
		c.mu.Unlock()
		return waitEgressCanaryCall(ctx, inflight, accountID, lastBlock)
	}

	call := &egressCanaryCall{done: make(chan struct{})}
	c.inflight[proxyURL] = call
	c.mu.Unlock()

	c.launchProbeAsync(ctx, call, upstream, proxyURL, proxyHost, accountID, accountConcurrency, profile, isHalfOpen, lastBlock)
	return waitEgressCanaryCall(ctx, call, accountID, lastBlock)
}

func (c *anthropicEgressCanary) launchProbeAsync(
	ctx context.Context,
	call *egressCanaryCall,
	upstream HTTPUpstream,
	proxyURL, proxyHost string,
	accountID int64,
	accountConcurrency int,
	profile *tlsfingerprint.Profile,
	isHalfOpen bool,
	lastBlock error,
) {
	// 脱离单个调用方的取消信号执行共享探活，避免首个调用方提前断连污染并发等待者；
	// 独立 goroutine + recover 确保探活异常永不导致等待者死锁或进程崩溃。
	probeParentCtx := context.WithoutCancel(ctx)
	go func() {
		var err error
		finished := false
		defer func() {
			if r := recover(); r != nil {
				slog.Error("anthropic_egress_canary_probe_panic", "proxy", proxyHost, "panic", r)
				c.clearHalfOpen(isHalfOpen)
				err = lastBlock
			} else if !finished {
				c.clearHalfOpen(isHalfOpen)
				err = lastBlock
			}
			c.mu.Lock()
			call.err = err
			close(call.done)
			delete(c.inflight, proxyURL)
			c.mu.Unlock()
		}()
		err = c.probeOnce(probeParentCtx, upstream, proxyURL, proxyHost, accountID, accountConcurrency, profile, isHalfOpen)
		if err == nil && lastBlock != nil {
			c.mu.Lock()
			cached := c.entries[proxyURL]
			if cached == nil || cached.verdict != egressVerdictOK {
				err = lastBlock
			}
			c.mu.Unlock()
		}
		finished = true
	}()
}

func waitEgressCanaryCall(ctx context.Context, call *egressCanaryCall, accountID int64, lastBlock error) error {
	// The probe has its own deadline. Reserve at least half of a short caller
	// deadline for dispatch, and let the shared probe finish for later callers.
	wait := egressCanaryDispatchWait
	if deadline, ok := ctx.Deadline(); ok {
		wait = min(wait, time.Until(deadline)/2)
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-timer.C:
		if err := ctx.Err(); err != nil {
			return err
		}
		select {
		case <-call.done:
		default:
			return lastBlock
		}
	case <-ctx.Done():
		return ctx.Err()
	case <-call.done:
	}

	if geoErr, ok := call.err.(*EgressGeoBlockedError); ok {
		cp := *geoErr
		cp.AccountID = accountID
		return &cp
	}
	return call.err
}

func (c *anthropicEgressCanary) probeOnce(
	ctx context.Context,
	upstream HTTPUpstream,
	proxyURL, proxyHost string,
	accountID int64,
	accountConcurrency int,
	profile *tlsfingerprint.Profile,
	isHalfOpen bool,
) error {
	probeCtx, cancel := context.WithTimeout(ctx, egressCanaryTimeout)
	defer cancel()

	traceReq, err := http.NewRequestWithContext(probeCtx, http.MethodGet, c.targetURL(), nil)
	if err != nil {
		c.recordDegraded(proxyURL, proxyHost, isHalfOpen, true, "build_request_failed", err.Error())
		return nil
	}
	// 严格零凭据探活：绝不携带 Authorization / Cookie / x-api-key / session id。
	setHeaderRaw(traceReq.Header, "User-Agent", claude.DefaultUserAgent())
	setHeaderRaw(traceReq.Header, "Accept", "text/plain")

	resp, err := upstream.DoWithTLS(traceReq, proxyURL, accountID, accountConcurrency, profile)
	if err != nil {
		// 仅将超时计入全局 cdn-cgi/trace 端点熔断；纯代理本地连接拒绝/不可达只对该代理 fail-open 30s，
		// 避免单个坏代理误熔断整个集群的金丝雀检查，随后交由真实业务请求的传输错误处理触发换号。
		endpointDegraded := isTimeoutError(err)
		c.recordDegraded(proxyURL, proxyHost, isHalfOpen, endpointDegraded, "probe_transport_error", sanitizeUpstreamErrorMessage(err.Error()))
		return nil
	}
	defer func() { _ = resp.Body.Close() }()

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, egressCanaryMaxBodyBytes))
	if readErr != nil {
		c.recordDegraded(proxyURL, proxyHost, isHalfOpen, true, "probe_read_error", sanitizeUpstreamErrorMessage(readErr.Error()))
		return nil
	}
	if resp.StatusCode != http.StatusOK {
		c.recordDegraded(proxyURL, proxyHost, isHalfOpen, true, fmt.Sprintf("http_%d", resp.StatusCode), "")
		return nil
	}

	ip, loc, ok := parseCloudflareTrace(body)
	if !ok {
		c.recordDegraded(proxyURL, proxyHost, isHalfOpen, true, "invalid_trace_payload", "")
		return nil
	}

	now := c.currentTime()
	c.mu.Lock()
	c.consecutiveDegraded = 0
	c.circuitOpenUntil = time.Time{}
	c.halfOpenProbing = false
	if _, exists := c.entries[proxyURL]; !exists && len(c.entries) >= egressCanaryMaxEntries {
		c.entries = make(map[string]*egressCanaryEntry)
	}
	prev, hadPrev := c.lastGood[proxyURL]
	if isAnthropicBlockedCountry(loc) {
		c.entries[proxyURL] = &egressCanaryEntry{
			verdict:   egressVerdictBlocked,
			ip:        ip,
			loc:       loc,
			expiresAt: now.Add(egressCanaryBlockedTTL),
		}
		c.mu.Unlock()
		slog.Warn("anthropic_egress_geo_blocked",
			"account_id", accountID,
			"proxy", proxyHost,
			"loc", loc,
			"ip", ip,
			"prev_loc", prev.loc,
			"prev_ip", prev.ip,
		)
		return &EgressGeoBlockedError{
			ProxyHost: proxyHost,
			Country:   loc,
			IP:        ip,
			AccountID: accountID,
		}
	}

	if hadPrev && (prev.ip != ip || prev.loc != loc) {
		slog.Warn("anthropic_egress_ip_drifted",
			"account_id", accountID,
			"proxy", proxyHost,
			"prev_ip", prev.ip,
			"prev_loc", prev.loc,
			"new_ip", ip,
			"new_loc", loc,
		)
	}
	entry := egressCanaryEntry{
		verdict:   egressVerdictOK,
		ip:        ip,
		loc:       loc,
		refreshAt: now.Add(egressCanaryOKSoftTTL),
		expiresAt: now.Add(egressCanaryOKTTL),
	}
	c.entries[proxyURL] = &entry
	if len(c.lastGood) >= egressCanaryMaxEntries {
		c.lastGood = make(map[string]egressCanaryEntry)
	}
	c.lastGood[proxyURL] = entry
	c.mu.Unlock()
	return nil
}

func (c *anthropicEgressCanary) clearHalfOpen(isHalfOpen bool) {
	if !isHalfOpen {
		return
	}
	c.mu.Lock()
	c.halfOpenProbing = false
	c.mu.Unlock()
}

func (c *anthropicEgressCanary) recordDegraded(proxyURL, proxyHost string, isHalfOpen, endpointDegraded bool, reason, detail string) {
	now := c.currentTime()
	c.mu.Lock()
	if _, exists := c.entries[proxyURL]; !exists && len(c.entries) >= egressCanaryMaxEntries {
		c.entries = make(map[string]*egressCanaryEntry)
	}
	if entry := c.entries[proxyURL]; entry != nil && entry.verdict == egressVerdictBlocked {
		entry.expiresAt = now.Add(egressCanaryFailOpenTTL)
	} else {
		c.entries[proxyURL] = &egressCanaryEntry{verdict: egressVerdictFailOpen, expiresAt: now.Add(egressCanaryFailOpenTTL)}
	}
	tripped := false
	if isHalfOpen {
		c.halfOpenProbing = false
		if endpointDegraded {
			c.circuitOpenUntil = now.Add(egressCanaryCircuitOpenTTL)
			tripped = true
		}
	} else if endpointDegraded {
		c.consecutiveDegraded++
		if c.consecutiveDegraded >= egressCanaryCircuitThreshold {
			c.circuitOpenUntil = now.Add(egressCanaryCircuitOpenTTL)
			tripped = true
		}
	}
	degradedCount := c.consecutiveDegraded
	openUntil := c.circuitOpenUntil
	c.mu.Unlock()

	if tripped {
		slog.Warn("anthropic_egress_canary_circuit_opened",
			"proxy", proxyHost,
			"reason", reason,
			"detail", detail,
			"consecutive_degraded", degradedCount,
			"open_until", openUntil,
		)
		return
	}
	slog.Warn("anthropic_egress_canary_fail_open",
		"proxy", proxyHost,
		"reason", reason,
		"detail", detail,
		"endpoint_degraded", endpointDegraded,
		"consecutive_degraded", degradedCount,
	)
}
