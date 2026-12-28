package service

// 本文件由 gateway_service.go 纯移动拆分而来：Anthropic APIKey 直通
// （passthrough）转发路径及其流式/非流式响应与 usage 解析。仅做代码搬迁，
// 无任何行为变更。

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Wei-Shaw/sub2api/internal/pkg/replaytrial"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/logger"
	"github.com/Wei-Shaw/sub2api/internal/util/responseheaders"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"

	"github.com/gin-gonic/gin"
)

type anthropicPassthroughForwardInput struct {
	Body          []byte
	Parsed        *ParsedRequest
	RequestModel  string
	OriginalModel string
	RequestStream bool
	StartTime     time.Time
}

func (s *GatewayService) forwardAnthropicAPIKeyPassthrough(
	ctx context.Context,
	c *gin.Context,
	account *Account,
	body []byte,
	reqModel string,
	originalModel string,
	reqStream bool,
	startTime time.Time,
) (*ForwardResult, error) {
	return s.forwardAnthropicAPIKeyPassthroughWithInput(ctx, c, account, anthropicPassthroughForwardInput{
		Body:          body,
		RequestModel:  reqModel,
		OriginalModel: originalModel,
		RequestStream: reqStream,
		StartTime:     startTime,
	})
}

func (s *GatewayService) forwardAnthropicAPIKeyPassthroughWithInput(
	ctx context.Context,
	c *gin.Context,
	account *Account,
	input anthropicPassthroughForwardInput,
) (*ForwardResult, error) {
	token, tokenType, err := s.GetAccessToken(ctx, account)
	if err != nil {
		return nil, err
	}
	if tokenType != "apikey" {
		return nil, fmt.Errorf("anthropic api key passthrough requires apikey token, got: %s", tokenType)
	}

	proxyURL := ""
	if account.ProxyID != nil && account.Proxy != nil {
		proxyURL = account.Proxy.URL()
	}

	logger.LegacyPrintf("service.gateway", "[Anthropic 自动透传] 命中 API Key 透传分支: account=%d name=%s model=%s stream=%v",
		account.ID, account.Name, input.RequestModel, input.RequestStream)

	if c != nil {
		c.Set("anthropic_passthrough", true)
	}
	if !preserveAnthropicClientSemantics(ctx) {
		// Pre-filter: strip empty text blocks (including nested in tool_result) to prevent upstream 400.
		input.Body = StripEmptyTextBlocks(input.Body)
		// Pre-filter: strip web-search history blocks the upstream cannot accept
		// (emulation-synthesized ones always; genuine ones additionally for
		// passback-required third-party upstreams such as GLM/Kimi/DeepSeek,
		// which reject server_tool_use with 400). input.RequestModel 已是映射后的模型 ID。
		input.Body = FilterWebSearchHistoryBlocks(input.Body, input.RequestModel)
	}
	if input.Parsed != nil {
		// 透传分支也会改写实际 wire body，成功 usage hash 依赖这里同步当前 body。
		if err := input.Parsed.ReplaceBody(input.Body); err != nil {
			return nil, err
		}
	}

	var resp *http.Response
	var lastWireBody []byte
	retryStart := time.Now()
	for attempt := 1; attempt <= maxRetryAttempts; attempt++ {
		upstreamCtx, releaseUpstreamCtx := detachStreamUpstreamContext(ctx, input.RequestStream)
		upstreamReq, wireBody, err := s.buildUpstreamRequestAnthropicAPIKeyPassthrough(upstreamCtx, c, account, input.Body, token)
		releaseUpstreamCtx()
		if err != nil {
			var blocked *BetaBlockedError
			if preserveAnthropicClientSemantics(ctx) && errors.As(err, &blocked) {
				MarkAnthropicValidationFailure(c)
				MarkResponseCommitted(c)
				writeGatewayErrorResponse(c, http.StatusBadRequest, "invalid_request_error", blocked.Message)
			}
			return nil, err
		}
		lastWireBody = wireBody
		if input.Parsed != nil && !bytes.Equal(wireBody, input.Body) {
			// build 阶段会按 beta 能力清理 body，发送前同步到 ParsedRequest 当前视图。
			if err := input.Parsed.ReplaceBody(wireBody); err != nil {
				return nil, err
			}
			input.Body = input.Parsed.Body.Bytes()
		}

		resp, err = s.httpUpstream.DoWithTLS(upstreamReq, proxyURL, account.ID, account.Concurrency, s.tlsFPProfileService.ResolveTLSProfile(account))
		if err != nil {
			if resp != nil && resp.Body != nil {
				_ = resp.Body.Close()
			}
			return nil, s.handleUpstreamTransportError(ctx, c, account, err, OpsUpstreamErrorEvent{
				UpstreamURL: safeUpstreamURL(upstreamReq.URL.String()),
				Passthrough: true,
			})
		}

		// 透传分支禁止 400 请求体降级重试（该重试会改写请求体）
		if resp.StatusCode >= 400 && resp.StatusCode != 400 && s.shouldRetryAnthropicResponse(account, resp) {
			if attempt < maxRetryAttempts {
				elapsed := time.Since(retryStart)
				if elapsed >= maxRetryElapsed {
					break
				}

				delay := retryBackoffDelay(attempt)
				remaining := maxRetryElapsed - elapsed
				if delay > remaining {
					delay = remaining
				}
				if delay <= 0 {
					break
				}

				respBody, _ := s.readUpstreamErrorBody(resp)
				_ = resp.Body.Close()
				if isDeterministicForbidden(resp.StatusCode, respBody) || anthropicStopMessage(account, resp, respBody) != "" {
					resp.Body = io.NopCloser(bytes.NewReader(respBody))
					break
				}
				appendOpsUpstreamError(c, OpsUpstreamErrorEvent{
					ProxyID:            opsUpstreamProxyID(account),
					ProxyName:          opsUpstreamProxyName(account),
					Platform:           account.Platform,
					AccountID:          account.ID,
					AccountName:        account.Name,
					UpstreamStatusCode: resp.StatusCode,
					UpstreamRequestID:  extractUpstreamRequestID(resp.Header),
					UpstreamURL:        safeUpstreamURL(upstreamReq.URL.String()),
					Passthrough:        true,
					Kind:               "retry",
					Message:            extractUpstreamErrorMessage(respBody),
					Detail: func() string {
						if s.cfg != nil && s.cfg.Gateway.LogUpstreamErrorBody {
							return truncateString(string(respBody), s.cfg.Gateway.LogUpstreamErrorBodyMaxBytes)
						}
						return ""
					}(),
				})
				logger.LegacyPrintf("service.gateway", "Anthropic passthrough account %d: upstream error %d, retry %d/%d after %v (elapsed=%v/%v)",
					account.ID, resp.StatusCode, attempt, maxRetryAttempts, delay, elapsed, maxRetryElapsed)
				if err := sleepWithContext(ctx, delay); err != nil {
					return nil, err
				}
				continue
			}
			break
		}

		break
	}
	if resp == nil || resp.Body == nil {
		return nil, errors.New("upstream request failed: empty response")
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 400 && s.shouldRetryAnthropicResponse(account, resp) {
		if s.shouldFailoverUpstreamError(resp.StatusCode) {
			respBody, _ := s.readUpstreamErrorBody(resp)
			_ = resp.Body.Close()
			resp.Body = io.NopCloser(bytes.NewReader(respBody))

			logger.LegacyPrintf("service.gateway", "[Anthropic Passthrough] Upstream error (retry exhausted, failover): Account=%d(%s) Status=%d RequestID=%s Body=%s",
				account.ID, account.Name, resp.StatusCode, extractUpstreamRequestID(resp.Header), truncateString(string(respBody), 1000))

			s.handleRetryExhaustedSideEffects(ctx, resp, account, input.RequestModel)
			appendOpsUpstreamError(c, OpsUpstreamErrorEvent{
				ProxyID:            opsUpstreamProxyID(account),
				ProxyName:          opsUpstreamProxyName(account),
				Platform:           account.Platform,
				AccountID:          account.ID,
				AccountName:        account.Name,
				UpstreamStatusCode: resp.StatusCode,
				UpstreamRequestID:  extractUpstreamRequestID(resp.Header),
				Passthrough:        true,
				Kind:               "retry_exhausted_failover",
				Message:            extractUpstreamErrorMessage(respBody),
				Detail: func() string {
					if s.cfg != nil && s.cfg.Gateway.LogUpstreamErrorBody {
						return truncateString(string(respBody), s.cfg.Gateway.LogUpstreamErrorBodyMaxBytes)
					}
					return ""
				}(),
			})
			return nil, s.anthropicMessagesForwardError(c, account, resp, respBody)
		}
		return s.handleRetryExhaustedError(ctx, resp, c, account, input.RequestModel)
	}

	if resp.StatusCode >= 400 && s.shouldFailoverUpstreamError(resp.StatusCode) {
		respBody, _ := s.readUpstreamErrorBody(resp)
		_ = resp.Body.Close()
		resp.Body = io.NopCloser(bytes.NewReader(respBody))

		logger.LegacyPrintf("service.gateway", "[Anthropic Passthrough] Upstream error (failover): Account=%d(%s) Status=%d RequestID=%s Body=%s",
			account.ID, account.Name, resp.StatusCode, extractUpstreamRequestID(resp.Header), truncateString(string(respBody), 1000))

		shouldDisable := s.handleFailoverSideEffects(ctx, resp, account, input.RequestModel)
		appendOpsUpstreamError(c, OpsUpstreamErrorEvent{
			ProxyID:            opsUpstreamProxyID(account),
			ProxyName:          opsUpstreamProxyName(account),
			Platform:           account.Platform,
			AccountID:          account.ID,
			AccountName:        account.Name,
			UpstreamStatusCode: resp.StatusCode,
			UpstreamRequestID:  extractUpstreamRequestID(resp.Header),
			Passthrough:        true,
			Kind:               "failover",
			Message:            extractUpstreamErrorMessage(respBody),
			Detail: func() string {
				if s.cfg != nil && s.cfg.Gateway.LogUpstreamErrorBody {
					return truncateString(string(respBody), s.cfg.Gateway.LogUpstreamErrorBodyMaxBytes)
				}
				return ""
			}(),
		})
		return nil, s.anthropicMessagesForwardError(c, account, resp, respBody, shouldDisable)
	}

	if resp.StatusCode >= 400 {
		return s.handleErrorResponse(ctx, resp, c, account, input.RequestModel)
	}

	var usage *ClaudeUsage
	var firstTokenMs *int
	var clientDisconnect bool
	if input.RequestStream {
		streamResult, err := s.handleStreamingResponseAnthropicAPIKeyPassthrough(ctx, resp, c, account, input.StartTime, input.RequestModel)
		if err != nil {
			// 流中断时保留已观测到的 usage 与错误一起返回，避免上游已计量的请求
			// 完全漏记漏计费（issue #5148）。
			if partial := partialStreamUsageResult(c, resp, streamResult, input.OriginalModel, input.RequestModel, input.StartTime, err); partial != nil {
				return partial, err
			}
			return nil, err
		}
		usage = streamResult.usage
		firstTokenMs = streamResult.firstTokenMs
		clientDisconnect = streamResult.clientDisconnect
	} else {
		usage, err = s.handleNonStreamingResponseAnthropicAPIKeyPassthrough(ctx, resp, c, account)
		if err != nil {
			return nil, err
		}
	}
	finishMessagesDiagnostics(c, lastWireBody, usage, clientDisconnect)
	if usage == nil {
		usage = &ClaudeUsage{}
	}

	if resp.StatusCode >= 200 && resp.StatusCode < 300 && !clientDisconnect {
		s.rateLimitService.resetCompletedOverload(ctx, account.ID, input.RequestModel)
	}

	return &ForwardResult{
		RequestID:                     extractUpstreamRequestID(resp.Header),
		UpstreamHeaders:               resp.Header,
		Usage:                         *usage,
		Model:                         input.OriginalModel,
		UpstreamModel:                 input.RequestModel,
		UpstreamResponseModel:         observedUpstreamResponseModel(c),
		UpstreamResponseModelConflict: observedUpstreamResponseModelConflict(c),
		UpstreamResponseServiceTier:   observedUpstreamResponseServiceTier(c),
		UpstreamResponseMessageID:     observedUpstreamResponseMessageID(c),
		Stream:                        input.RequestStream,
		Duration:                      time.Since(input.StartTime),
		FirstTokenMs:                  firstTokenMs,
		ClientDisconnect:              clientDisconnect,
	}, nil
}

func (s *GatewayService) buildUpstreamRequestAnthropicAPIKeyPassthrough(
	ctx context.Context,
	c *gin.Context,
	account *Account,
	body []byte,
	token string,
) (*http.Request, []byte, error) {
	if !preserveAnthropicClientSemantics(ctx) {
		body = stripDeferredToolCacheControl(body)
	}
	targetURL := claudeAPIURL
	baseURL := getAnthropicGatewayBaseURL(account)
	if baseURL != "" {
		validatedURL, err := s.validateUpstreamBaseURL(baseURL)
		if err != nil {
			return nil, nil, err
		}
		targetURL = buildAnthropicMessagesURL(validatedURL)
	}

	clientHeaders := http.Header{}
	if c != nil && c.Request != nil {
		clientHeaders = c.Request.Header
	}
	clientBeta := anthropicClientBetaHeader(clientHeaders)
	setBeta := len(anthropicProtocolHeaderValues(clientHeaders, "anthropic-beta")) > 0
	passthroughBetaFiltered := false
	if preserveAnthropicClientSemantics(ctx) {
		model := gjson.GetBytes(body, "model").String()
		policy := s.evaluateBetaPolicy(ctx, clientBeta, account, model)
		if policy.blockErr != nil {
			return nil, nil, policy.blockErr
		}
		var err error
		clientBeta, setBeta, err = preservedAnthropicBeta(account, model, clientHeaders, "", false, policy.filterSet)
		if err != nil {
			return nil, nil, err
		}
		if sanitized, changed := stripDisallowedAnthropicSpeed(body, clientBeta); changed {
			body = sanitized
		}
	} else {
		policy := s.evaluateBetaPolicy(ctx, clientBeta, account, gjson.GetBytes(body, "model").String())
		if policy.blockErr != nil {
			return nil, nil, policy.blockErr
		}
		if len(policy.filterSet) > 0 && clientBeta != "" {
			filtered := stripBetaTokensWithSet(clientBeta, policy.filterSet)
			if filtered != clientBeta {
				clientBeta = filtered
				passthroughBetaFiltered = true
			}
		}
		if beta, ok := account.HeaderOverrideValue("anthropic-beta"); ok {
			clientBeta = beta
		}
		if sanitized, changed := sanitizeAnthropicBodyForBetaTokens(body, clientBeta); changed {
			body = sanitized
		}
	}

	// Ollama Cloud DeepSeek 出站 max_tokens clamp：判定与上方 targetURL 的
	// base 取值同源，详见 helper 注释。
	if !preserveAnthropicClientSemantics(ctx) {
		body = clampOllamaCloudAnthropicMessagesMaxTokens(account, baseURL, body)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}

	if c != nil && c.Request != nil {
		for key, values := range c.Request.Header {
			lowerKey := strings.ToLower(strings.TrimSpace(key))
			if !allowedHeaders[lowerKey] {
				continue
			}
			wireKey := resolveWireCasing(key)
			for _, v := range values {
				addHeaderRaw(req.Header, wireKey, v)
			}
		}
	}

	// 覆盖入站鉴权残留，并注入上游认证
	req.Header.Del("authorization")
	req.Header.Del("x-api-key")
	req.Header.Del("x-goog-api-key")
	req.Header.Del("cookie")
	// Ollama Cloud Anthropic 兼容端点按实际 base_url 强制 Bearer（同上方
	// targetURL 的 base 取值），其余保持 extra/default 行为。
	setAnthropicAPIKeyAuthHeader(req.Header, account, token, baseURL)

	if getHeaderRaw(req.Header, "content-type") == "" {
		setHeaderRaw(req.Header, "content-type", "application/json")
	}
	if getHeaderRaw(req.Header, "anthropic-version") == "" {
		setHeaderRaw(req.Header, "anthropic-version", "2023-06-01")
	}

	if passthroughBetaFiltered {
		deleteHeaderAllForms(req.Header, "anthropic-beta")
		if clientBeta != "" {
			setHeaderRaw(req.Header, "anthropic-beta", clientBeta)
		}
	}

	// 账号级请求头覆写（最终生效，覆盖上面所有来源的同名头）
	account.ApplyHeaderOverrides(req.Context(), req.Header)
	if preserveAnthropicClientSemantics(ctx) {
		applyPreservedAnthropicProtocolHeaders(req.Header, clientHeaders, clientBeta, setBeta)
	} else {
		filterSonnet55ToolsetBetaHeader(req.Header, body, gjson.GetBytes(body, "model").String())
	}

	if err := s.applyClaudeInjectionModeRelayHeaders(ctx, account, req); err != nil {
		return nil, nil, err
	}
	applyAnyTokenRelaySessionHeader(c, account, req)

	if err := checkSafeguardsBeta(body, anthropicClientBetaHeader(req.Header)); err != nil {
		return nil, nil, err
	}
	replaytrial.ObserveForward(c, body)
	return req, body, nil
}

func (s *GatewayService) handleStreamingResponseAnthropicAPIKeyPassthrough(
	ctx context.Context,
	resp *http.Response,
	c *gin.Context,
	account *Account,
	startTime time.Time,
	model string,
	originalModels ...string,
) (*streamingResult, error) {
	observer := upstreamResponseModelObserverFromContext(c)
	if observer == nil {
		observer = beginUpstreamResponseModelObservation(c)
	}
	if s.rateLimitService != nil {
		s.rateLimitService.UpdateSessionWindow(ctx, account, resp.Header)
	}

	writeAnthropicPassthroughResponseHeaders(c.Writer.Header(), resp.Header, s.responseHeaderFilter)
	WriteAnyTokenUpstreamProofHeaders(ctx, c, account, resp.Header)

	contentType := strings.TrimSpace(resp.Header.Get("Content-Type"))
	if contentType == "" {
		contentType = "text/event-stream"
	}
	c.Header("Content-Type", contentType)
	if c.Writer.Header().Get("Cache-Control") == "" {
		c.Header("Cache-Control", "no-cache")
	}
	if c.Writer.Header().Get("Connection") == "" {
		c.Header("Connection", "keep-alive")
	}
	c.Header("X-Accel-Buffering", "no")

	w := c.Writer
	flusher, ok := w.(http.Flusher)
	if !ok {
		return nil, errors.New("streaming not supported")
	}

	usage := &ClaudeUsage{}
	var firstTokenMs *int
	clientDisconnected := false
	sawTerminalEvent := false

	scanner := bufio.NewScanner(resp.Body)
	maxLineSize := defaultMaxLineSize
	if s.cfg != nil && s.cfg.Gateway.MaxLineSize > 0 {
		maxLineSize = s.cfg.Gateway.MaxLineSize
	}
	scanBuf := getSSEScannerBuf64K()
	scanner.Buffer(scanBuf[:0], maxLineSize)
	scanner.Split(newBoundedSSESplit(s.cfg, maxLineSize, nil))

	type scanEvent struct {
		line string
		err  error
	}
	events := make(chan scanEvent, 16)
	done := make(chan struct{})
	queueBudget := newSSEQueueBudget(s.cfg)
	sendEvent := func(ev scanEvent) bool {
		if !queueBudget.acquire(len(ev.line), done) {
			return false
		}
		select {
		case events <- ev:
			return true
		case <-done:
			queueBudget.release(len(ev.line))
			return false
		}
	}
	var lastReadAt int64
	atomic.StoreInt64(&lastReadAt, time.Now().UnixNano())
	go func(scanBuf *sseScannerBuf64K) {
		defer putSSEScannerBuf64K(scanBuf)
		defer close(events)
		for scanner.Scan() {
			atomic.StoreInt64(&lastReadAt, time.Now().UnixNano())
			if !sendEvent(scanEvent{line: scanner.Text()}) {
				return
			}
		}
		if err := scanner.Err(); err != nil {
			_ = sendEvent(scanEvent{err: err})
		}
	}(scanBuf)
	defer close(done)

	streamInterval := time.Duration(0)
	if s.cfg != nil && s.cfg.Gateway.StreamDataIntervalTimeout > 0 {
		streamInterval = time.Duration(s.cfg.Gateway.StreamDataIntervalTimeout) * time.Second
	}
	var intervalTicker *time.Ticker
	if streamInterval > 0 {
		intervalTicker = time.NewTicker(streamInterval)
		defer intervalTicker.Stop()
	}
	var intervalCh <-chan time.Time
	if intervalTicker != nil {
		intervalCh = intervalTicker.C
	}

	keepaliveInterval := time.Duration(0)
	if s.cfg != nil && s.cfg.Gateway.StreamKeepaliveInterval > 0 {
		keepaliveInterval = time.Duration(s.cfg.Gateway.StreamKeepaliveInterval) * time.Second
	}
	var keepaliveTimer *time.Timer
	if keepaliveInterval > 0 {
		keepaliveTimer = time.NewTimer(keepaliveInterval)
		defer keepaliveTimer.Stop()
	}
	var keepaliveCh <-chan time.Time
	if keepaliveTimer != nil {
		keepaliveCh = keepaliveTimer.C
	}
	lastDataAt := time.Now()
	resetKeepaliveTimer := func() {
		if keepaliveTimer == nil {
			return
		}
		if !keepaliveTimer.Stop() {
			select {
			case <-keepaliveTimer.C:
			default:
			}
		}
		keepaliveTimer.Reset(keepaliveInterval)
	}
	inPartialEvent := false
	clientModel := compositeClientModel(ctx, "")
	if clientModel == "" && len(originalModels) > 0 && originalModels[0] != model {
		clientModel = originalModels[0]
	}

	// A single SSE event may contain several data lines, including nested
	// tool JSON which must never be interpreted as usage or a terminal event.
	// The scanner limits both the byte and line count of the current event.
	preserveProtocol := preserveAnthropicClientSemantics(ctx)
	shape := beginMessageShape(c, account, resp, true)
	var preservedEvent string
	preservedData := make([]string, 0, 4)
	writeLine := func(line string) {
		if !clientDisconnected {
			restored := reverseToolNamesIfPresentString(c, line)
			if _, err := io.WriteString(w, restored); err != nil {
				clientDisconnected = true
				logger.LegacyPrintf("service.gateway", "[Anthropic passthrough] Client disconnected during streaming, continue draining upstream for usage: account=%d", account.ID)
			} else if _, err := io.WriteString(w, "\n"); err != nil {
				clientDisconnected = true
				logger.LegacyPrintf("service.gateway", "[Anthropic passthrough] Client disconnected during streaming, continue draining upstream for usage: account=%d", account.ID)
			} else if line == "" {
				// 按 SSE 事件边界刷出，减少每行 flush 带来的 syscall 开销。
				flusher.Flush()
				lastDataAt = time.Now()
				resetKeepaliveTimer()
				inPartialEvent = false
			} else {
				inPartialEvent = true
			}
		}
	}
	var mappedLines []string
	observeEvent := func() string {
		data := strings.Join(preservedData, "\n")
		clear(preservedData)
		preservedData = preservedData[:0]
		shape.event(data)
		trimmed := strings.TrimSpace(data)
		if anthropicStreamEventIsTerminal(preservedEvent, "") {
			sawTerminalEvent = true
		}
		if trimmed == "[DONE]" || gjson.Valid(trimmed) {
			observer.ObserveAnthropic([]byte(trimmed))
			parseSSEUsagePassthrough(trimmed, usage)
			if observeRefusalEvent(c, account, resp, trimmed) || anthropicStreamEventIsTerminal("", trimmed) {
				sawTerminalEvent = true
			}
		}
		if len(mappedLines) > 0 {
			restoreAnthropicSSEModel(mappedLines, data, clientModel)
			for _, line := range mappedLines {
				writeLine(line)
			}
			clear(mappedLines)
			mappedLines = mappedLines[:0]
		}
		return data
	}
	preservedStreamError := func(data string) error {
		if !preserveProtocol {
			return nil
		}
		if preservedEvent != "error" && gjson.Get(data, "type").String() != "error" {
			return nil
		}
		errType := gjson.Get(data, "error.type").String()
		if errType == "" {
			errType = "upstream_error"
		}
		MarkResponseCommitted(c)
		MarkOpsStreamError(c, errType, extractUpstreamErrorMessage([]byte(data)), resp.StatusCode)
		return fmt.Errorf("upstream SSE error: %s", errType)
	}

	for {
		select {
		case ev, ok := <-events:
			if ok {
				queueBudget.release(len(ev.line))
			}
			if !ok {
				data := observeEvent()
				if streamErr := preservedStreamError(data); streamErr != nil {
					flusher.Flush()
					return &streamingResult{usage: usage, firstTokenMs: firstTokenMs, clientDisconnect: clientDisconnected}, streamErr
				}
				if !clientDisconnected {
					// 兜底补刷，确保最后一个未以空行结尾的事件也能及时送达客户端。
					flusher.Flush()
				}
				if !sawTerminalEvent {
					if clientDisconnected && streamInterval > 0 {
						lastRead := time.Unix(0, atomic.LoadInt64(&lastReadAt))
						if time.Since(lastRead) >= streamInterval {
							return &streamingResult{usage: usage, firstTokenMs: firstTokenMs, clientDisconnect: true}, fmt.Errorf("stream usage incomplete after timeout")
						}
					}
					return &streamingResult{usage: usage, firstTokenMs: firstTokenMs, clientDisconnect: clientDisconnected}, fmt.Errorf("stream usage incomplete: missing terminal event")
				}
				return &streamingResult{usage: usage, firstTokenMs: firstTokenMs, clientDisconnect: clientDisconnected}, nil
			}
			if ev.err != nil {
				// Keep any complete usage already received before a transport error.
				if len(preservedData) > 0 || preservedEvent != "" {
					observeEvent()
				}
				if sawTerminalEvent {
					return &streamingResult{usage: usage, firstTokenMs: firstTokenMs, clientDisconnect: clientDisconnected}, nil
				}
				if clientDisconnected {
					return &streamingResult{usage: usage, firstTokenMs: firstTokenMs, clientDisconnect: true}, fmt.Errorf("stream usage incomplete after disconnect: %w", ev.err)
				}
				if errors.Is(ev.err, context.Canceled) || errors.Is(ev.err, context.DeadlineExceeded) {
					return &streamingResult{usage: usage, firstTokenMs: firstTokenMs, clientDisconnect: true}, fmt.Errorf("stream usage incomplete: %w", ev.err)
				}
				if errors.Is(ev.err, bufio.ErrTooLong) {
					logger.LegacyPrintf("service.gateway", "[Anthropic passthrough] SSE line too long: account=%d max_size=%d error=%v", account.ID, maxLineSize, ev.err)
					return &streamingResult{usage: usage, firstTokenMs: firstTokenMs}, ev.err
				}
				return &streamingResult{usage: usage, firstTokenMs: firstTokenMs}, fmt.Errorf("stream read error: %w", ev.err)
			}

			line := ev.line
			if strings.HasPrefix(line, "event:") {
				preservedEvent = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			}
			if data, ok := extractAnthropicSSEDataLine(line); ok {
				preservedData = append(preservedData, data)
				trimmed := strings.TrimSpace(data)
				if firstTokenMs == nil && trimmed != "" && trimmed != "[DONE]" {
					ms := int(time.Since(startTime).Milliseconds())
					firstTokenMs = &ms
				}
			}
			if line != "" {
				if clientModel != "" && len(preservedData) != 0 {
					// Hold only the current mapped event, including interleaved
					// comments. Don't insert keepalives between data fragments.
					mappedLines = append(mappedLines, line)
					inPartialEvent = true
				} else {
					writeLine(line)
				}
			} else {
				data := observeEvent()
				writeLine("")
				if streamErr := preservedStreamError(data); streamErr != nil {
					return &streamingResult{usage: usage, firstTokenMs: firstTokenMs, clientDisconnect: clientDisconnected}, streamErr
				}
				preservedEvent = ""
			}

		case <-intervalCh:
			lastRead := time.Unix(0, atomic.LoadInt64(&lastReadAt))
			if time.Since(lastRead) < streamInterval {
				continue
			}
			if len(preservedData) > 0 || preservedEvent != "" {
				observeEvent()
			}
			if clientDisconnected {
				return &streamingResult{usage: usage, firstTokenMs: firstTokenMs, clientDisconnect: true}, fmt.Errorf("stream usage incomplete after timeout")
			}
			logger.LegacyPrintf("service.gateway", "[Anthropic passthrough] Stream data interval timeout: account=%d model=%s interval=%s", account.ID, model, streamInterval)
			if s.rateLimitService != nil {
				s.rateLimitService.HandleStreamTimeout(ctx, account, model)
			}
			return &streamingResult{usage: usage, firstTokenMs: firstTokenMs}, fmt.Errorf("stream data interval timeout")

		case <-keepaliveCh:
			if clientDisconnected {
				continue
			}
			if inPartialEvent {
				resetKeepaliveTimer()
				continue
			}
			if time.Since(lastDataAt) < keepaliveInterval {
				resetKeepaliveTimer()
				continue
			}
			if _, err := fmt.Fprint(w, "event: ping\ndata: {\"type\": \"ping\"}\n\n"); err != nil {
				clientDisconnected = true
				logger.LegacyPrintf("service.gateway", "[Anthropic passthrough] Client disconnected during keepalive ping, continue draining upstream for usage: account=%d", account.ID)
				continue
			}
			flusher.Flush()
			lastDataAt = time.Now()
			resetKeepaliveTimer()
		}
	}
}

// Only replace the model value in a complete message_start. Its JSON string
// cannot span physical lines, so framing, comments and other fields stay intact.
func restoreAnthropicSSEModel(lines []string, data, model string) {
	if !gjson.Valid(data) || gjson.Get(data, "type").String() != "message_start" {
		return
	}
	value := gjson.Get(data, "message.model")
	if value.Type != gjson.String || value.Str == model {
		return
	}
	offset := value.Index
	for i, line := range lines {
		part, ok := extractAnthropicSSEDataLine(line)
		if !ok {
			continue
		}
		if offset >= len(part) {
			offset -= len(part) + 1 // newline inserted by strings.Join
			continue
		}
		if offset < 0 || !strings.HasPrefix(part[offset:], value.Raw) {
			return
		}
		at := len(line) - len(part) + offset
		quoted, _ := json.Marshal(model)
		lines[i] = line[:at] + string(quoted) + line[at+len(value.Raw):]
		return
	}
}

func extractAnthropicSSEDataLine(line string) (string, bool) {
	if !strings.HasPrefix(line, "data:") {
		return "", false
	}
	start := len("data:")
	for start < len(line) {
		if line[start] != ' ' && line[start] != '\t' {
			break
		}
		start++
	}
	return line[start:], true
}

// parseSSEUsagePassthrough 从 Anthropic SSE data 行提取 usage（包级函数：
// Anthropic 平台 passthrough 与国产供应商原生 Anthropic 直通共用）。
func parseSSEUsagePassthrough(data string, usage *ClaudeUsage) {
	if usage == nil || data == "" || data == "[DONE]" {
		return
	}

	parsed := gjson.Parse(data)
	eventType := parsed.Get("type").String()
	usageNode := parsed.Get("usage")
	if eventType == "message_start" || !usageNode.Exists() || usageNode.Type == gjson.Null {
		usageNode = parsed.Get("message.usage")
	}
	if !usageNode.IsObject() {
		return
	}
	if eventType == "message_start" || eventType == "message_delta" {
		if total, compact, ok := anthropicIterationUsage(usageNode); ok {
			usage.applyAnthropicIterationSnapshot(total, compact)
			return
		}
	}
	if usage.streamIterations != nil {
		defer usage.refreshStreamIterationTotals()
		usage = usage.streamTopLevelUsage()
	}
	switch eventType {
	case "message_start":
		usage.InputTokens = int(usageNode.Get("input_tokens").Int())
		// 与通用解析一致：保留 message_start 已上报的输出用量，message_delta 的累计值随后覆盖。
		if v := usageNode.Get("output_tokens").Int(); v > 0 {
			usage.OutputTokens = int(v)
		}

	case "message_delta":
		if v := usageNode.Get("input_tokens").Int(); v > 0 {
			usage.InputTokens = int(v)
		}
		if v := usageNode.Get("output_tokens").Int(); v > 0 {
			usage.OutputTokens = int(v)
		}
	}
	mergeRawAnthropicCacheCreationUsage(usageNode, usage)

	// Kimi's Anthropic-compatible stream uses input_tokens with two meanings:
	// message_start reports total prompt input, while message_delta reports only
	// uncached input. prompt_tokens remains the total in both events. Normalize
	// to ClaudeUsage's mutually-exclusive buckets so downstream billing does not
	// subtract cache tokens from an already-uncached value.
	for _, path := range []string{"cache_read_input_tokens", "cached_tokens", "prompt_tokens_details.cached_tokens", "prompt_cache_hit_tokens"} {
		if value := usageNode.Get(path); value.Exists() && value.Type != gjson.Null {
			if tokens := int(value.Int()); tokens > 0 {
				usage.CacheReadInputTokens = tokens
				break
			}
		}
	}
	normalizeAnthropicCompatiblePromptUsage(usageNode, usage)
}

// normalizeAnthropicCompatiblePromptUsage converts provider-native OpenAI-style
// prompt/cache fields into Claude's mutually-exclusive usage buckets. Native
// Anthropic responses do not expose these aliases and are left alone.
func normalizeAnthropicCompatiblePromptUsage(usageNode gjson.Result, usage *ClaudeUsage) bool {
	if usage == nil || !usageNode.Exists() {
		return false
	}
	promptTokens := usageNode.Get("prompt_tokens")
	promptCacheHitTokens := usageNode.Get("prompt_cache_hit_tokens")
	promptCacheMissTokens := usageNode.Get("prompt_cache_miss_tokens")
	if (!promptTokens.Exists() || promptTokens.Int() <= 0) &&
		!promptCacheHitTokens.Exists() && !promptCacheMissTokens.Exists() && !usage.promptTotalPresent {
		return false
	}

	cacheReadTokens := usage.CacheReadInputTokens
	for _, path := range []string{"cache_read_input_tokens", "cached_tokens", "prompt_tokens_details.cached_tokens", "prompt_cache_hit_tokens"} {
		if value := usageNode.Get(path); value.Exists() && value.Type != gjson.Null {
			cacheReadTokens = max(int(value.Int()), 0)
			if cacheReadTokens > 0 {
				break
			}
		}
	}

	mergeRawAnthropicCacheCreationUsage(usageNode, usage)
	if cacheReadTokens > 0 || usage.CacheReadInputTokens <= 0 {
		usage.CacheReadInputTokens = cacheReadTokens
	}
	var cacheMissTokens *int
	if promptCacheMissTokens.Exists() && promptCacheMissTokens.Type != gjson.Null {
		value := int(promptCacheMissTokens.Int())
		cacheMissTokens = &value
	}
	normalizeAnthropicPromptTotal(usage, int(promptTokens.Int()), cacheMissTokens)
	return true
}

func parseClaudeUsageFromResponseBody(body []byte) *ClaudeUsage {
	usageNode := gjson.GetBytes(body, "usage")
	if total, _, ok := anthropicIterationUsage(usageNode); ok {
		return &total
	}
	return claudeTopLevelUsage(usageNode)
}

func claudeTopLevelUsage(usageNode gjson.Result) *ClaudeUsage {
	usage := &ClaudeUsage{}
	if !usageNode.Exists() {
		return usage
	}

	usage.InputTokens = int(usageNode.Get("input_tokens").Int())
	usage.OutputTokens = int(usageNode.Get("output_tokens").Int())
	usage.CacheReadInputTokens = int(usageNode.Get("cache_read_input_tokens").Int())

	mergeRawAnthropicCacheCreationUsage(usageNode, usage)
	if usage.CacheReadInputTokens == 0 {
		if cached := usageNode.Get("cached_tokens").Int(); cached > 0 {
			usage.CacheReadInputTokens = int(cached)
		}
	}
	normalizeAnthropicCompatiblePromptUsage(usageNode, usage)
	return usage
}

// invalidNonStreamingJSONFailoverError 把"上游 2xx 返回非 JSON body"归一为
// failover 错误（包级函数：Anthropic 平台 passthrough 与国产供应商原生
// Anthropic 直通共用）。
func invalidNonStreamingJSONFailoverError(
	ctx context.Context,
	rateLimitService *RateLimitService,
	resp *http.Response,
	account *Account,
	body []byte,
	parseErr error,
	requestedModel ...string,
) error {
	const statusCode = http.StatusBadGateway

	accountID := int64(0)
	accountName := ""
	retryableOnSameAccount := false
	if account != nil {
		accountID = account.ID
		accountName = account.Name
		retryableOnSameAccount = account.IsPoolMode() && account.IsPoolModeRetryableStatus(statusCode)
	}

	logger.LegacyPrintf(
		"service.gateway",
		"Account %d(%s): upstream returned non-JSON 2xx response, attempting failover: status=%d request_id=%s error=%v",
		accountID,
		accountName,
		resp.StatusCode,
		extractUpstreamRequestID(resp.Header),
		parseErr,
	)

	if rateLimitService != nil && account != nil {
		if len(requestedModel) > 0 {
			rateLimitService.HandleUpstreamError(ctx, account, statusCode, resp.Header, body, requestedModel[0])
		} else {
			rateLimitService.HandleUpstreamError(ctx, account, statusCode, resp.Header, body)
		}
	}

	return &UpstreamFailoverError{
		StatusCode:             statusCode,
		ResponseBody:           body,
		ResponseHeaders:        resp.Header,
		RetryableOnSameAccount: retryableOnSameAccount,
	}
}

func (s *GatewayService) handleNonStreamingResponseAnthropicAPIKeyPassthrough(
	ctx context.Context,
	resp *http.Response,
	c *gin.Context,
	account *Account,
) (*ClaudeUsage, error) {
	if s.rateLimitService != nil {
		s.rateLimitService.UpdateSessionWindow(ctx, account, resp.Header)
	}

	body, err := ReadUpstreamResponseBody(resp.Body, s.cfg, c, anthropicTooLargeError)
	if err != nil {
		return nil, err
	}
	observer := upstreamResponseModelObserverFromContext(c)
	if observer == nil {
		observer = beginUpstreamResponseModelObservation(c)
	}
	observer.ObserveAnthropic(body)

	if resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices {
		var raw json.RawMessage
		if err := json.Unmarshal(body, &raw); err != nil {
			return nil, invalidNonStreamingJSONFailoverError(ctx, s.rateLimitService, resp, account, body, err)
		}
	}

	usage := parseClaudeUsageFromResponseBody(body)
	observeMessagesResponse(c, account, resp, body, usage.OutputTokens)
	refused := bytes.Contains(body, []byte("refusal")) && observeRefusal(c, account, resp, parseRawJSONView(body), false)
	if !refused && IsForceCacheBilling(ctx) && !preserveAnthropicClientSemantics(ctx) {
		body, err = classifyAnthropicResponseInputAsCacheRead(body)
		if err != nil {
			return nil, err
		}
	}

	writeAnthropicPassthroughResponseHeaders(c.Writer.Header(), resp.Header, s.responseHeaderFilter)
	WriteAnyTokenUpstreamProofHeaders(ctx, c, account, resp.Header)
	contentType := strings.TrimSpace(resp.Header.Get("Content-Type"))
	if contentType == "" {
		contentType = "application/json"
	}
	if refused {
		c.Header("X-Should-Retry", "false")
	} else {
		body = restoreCompositeClientModel(ctx, body)
		body = reverseToolNamesIfPresent(c, body)
	}
	c.Data(resp.StatusCode, contentType, body)
	return usage, nil
}

func classifyAnthropicResponseInputAsCacheRead(body []byte) ([]byte, error) {
	// Only the upstream top-level counters are visible in the response.
	usage := claudeTopLevelUsage(gjson.GetBytes(body, "usage"))
	if usage.InputTokens <= 0 {
		return body, nil
	}
	classified, err := sjson.SetBytes(body, "usage.input_tokens", 0)
	if err != nil {
		return nil, fmt.Errorf("classify forced cache billing input tokens: %w", err)
	}
	classified, err = sjson.SetBytes(classified, "usage.cache_read_input_tokens", usage.CacheReadInputTokens+usage.InputTokens)
	if err != nil {
		return nil, fmt.Errorf("classify forced cache billing cache read tokens: %w", err)
	}
	return classified, nil
}

func writeAnthropicPassthroughResponseHeaders(dst http.Header, src http.Header, filter *responseheaders.CompiledHeaderFilter) {
	if dst == nil || src == nil {
		return
	}
	// The worker echoes our internal binding. Only echo the original client
	// ID set by the handler, even with a custom response header allowlist.
	for name, values := range responseheaders.FilterHeaders(src, filter) {
		if strings.EqualFold(name, ClientSessionIDHeader) {
			continue
		}
		for _, value := range values {
			dst.Add(name, value)
		}
	}
	// Never expose an upstream marker via custom header allowlists. A local
	// masked 401 has an empty source header set and its own trusted marker.
	if len(src.Values(relayFailureHeader)) != 0 {
		deleteHeaderAllForms(dst, relayFailureHeader)
	}
	writeAnthropicResponseIDs(dst, src, filter)
}

func writeAnthropicResponseIDs(dst, src http.Header, filter *responseheaders.CompiledHeaderFilter) {
	// Advertise only the known rewrite marker from the final gateway hop.
	if src.Get(firstReplyHeader) == firstReplyPolicy && !filter.IsRemoved(firstReplyHeader) {
		dst.Set(firstReplyHeader, firstReplyPolicy)
	}
	if src.Get(directSearchHeader) == directSearchMode && !filter.IsRemoved(directSearchHeader) {
		dst.Set(directSearchHeader, directSearchMode)
	}
	requestID := extractUpstreamRequestID(src)
	cfRay := firstNonEmpty(strings.TrimSpace(src.Get(AnyTokenUpstreamCfRayHeader)), strings.TrimSpace(src.Get("cf-ray")))
	for _, name := range []string{"request-id", "x-request-id", "X-Upstream-Request-Id", "Anthropic-Organization-Id", AnyTokenUpstreamCfRayHeader} {
		value := requestID
		switch name {
		case "Anthropic-Organization-Id":
			value = strings.TrimSpace(src.Get(name))
		case AnyTokenUpstreamCfRayHeader:
			value = cfRay
		}
		// A retry can reach a different organization or edge PoP before the first byte is written.
		if value == "" || filter.IsRemoved(name) {
			dst.Del(name)
		} else {
			dst.Set(name, value)
		}
	}
}
