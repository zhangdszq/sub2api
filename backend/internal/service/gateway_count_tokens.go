package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/Wei-Shaw/sub2api/internal/pkg/claude"
	"github.com/Wei-Shaw/sub2api/internal/pkg/logger"
	"github.com/tidwall/gjson"

	"github.com/gin-gonic/gin"
)

// ForwardCountTokens 转发 count_tokens 请求到上游 API
// 特点：不记录使用量、仅支持非流式响应
func (s *GatewayService) ForwardCountTokens(ctx context.Context, c *gin.Context, account *Account, parsed *ParsedRequest) error {
	if parsed == nil {
		s.countTokensError(c, http.StatusBadRequest, "invalid_request_error", "Request body is empty")
		return fmt.Errorf("parse request: empty request")
	}
	if account != nil && account.Platform == PlatformAnthropic {
		var modeErr error
		ctx, modeErr = s.EnsureVerifiedClaudeInjectionMode(ctx, c)
		if modeErr != nil {
			s.countTokensError(c, http.StatusServiceUnavailable, "api_error", "Claude injection mode temporarily unavailable")
			return modeErr
		}
	}
	ctx = s.withDualAnchorKeyPolicy(ctx, c)
	ctx = s.withClaudeInjectionModeSnapshot(ctx, c)
	ctx = s.nativeAnthropicProtocolContext(ctx, c, account)
	validationModel := parsed.Model
	if account != nil {
		if account.IsBedrock() {
			if resolved, ok := ResolveBedrockModelID(account, validationModel); ok {
				validationModel = resolved
			}
		} else if account.Type == AccountTypeAPIKey {
			validationModel = account.GetMappedModel(validationModel)
		}
	}
	requestPolicy := anthropicRequestPolicyFor(c, validationModel)
	preserveProtocol := preserveAnthropicClientSemantics(ctx)
	if preserveProtocol {
		var headers http.Header
		if c != nil && c.Request != nil {
			headers = c.Request.Header
		}
		if err := requestPolicy.validateAnthropicClientRequest(parsed.Body.Bytes(), headers, true); err != nil {
			BeginAnyTokenRequestTrace(c)
			s.countTokensError(c, http.StatusBadRequest, "invalid_request_error", err.Error())
			return &gatewayRequestValidationError{err}
		}
	}
	// Client classification uses the incoming metadata; forwarding uses a separate body.
	clientMetadataUserID := parsed.MetadataUserID
	parsed, privacyErr := s.anthropicForwardingRequest(ctx, account, parsed)
	if privacyErr != nil {
		return privacyErr
	}
	// Antigravity 账户不支持 count_tokens，返回 404 让客户端 fallback 到本地估算。
	// 返回 nil 避免 handler 层记录为错误，也不设置 ops 上游错误上下文。
	// 凭据只能走其他协议的 OAuth 账号同理，且必须在取 token、建请求之前拦下。
	if account != nil && (account.Platform == PlatformAntigravity || !anthropicMessagesCredentialAllowed(account)) {
		s.countTokensError(c, http.StatusNotFound, "not_found_error", "count_tokens endpoint is not supported for this platform")
		return nil
	}

	if err := s.verifyFinalTierPolicy(ctx, account, validationModel); err != nil {
		s.countTokensError(c, http.StatusServiceUnavailable, "api_error", "Account is unavailable for this model")
		return err
	}
	if account != nil && account.Platform == PlatformAnthropic && c != nil && c.Request != nil {
		policy := s.evaluateBetaPolicy(ctx, anthropicClientBetaHeader(c.Request.Header), account, validationModel)
		if policy.blockErr != nil {
			s.countTokensError(c, http.StatusBadRequest, "invalid_request_error", policy.blockErr.Error())
			return policy.blockErr
		}
		filterSet := policy.filterSet
		if filterSet == nil {
			filterSet = map[string]struct{}{}
		}
		c.Set(betaPolicyFilterSetKey, filterSet)
	}
	if account != nil && account.Platform == PlatformAnthropic {
		prepared, err := requestPolicy.prepareClaudeMessages(parsed, validationModel)
		if err != nil {
			BeginAnyTokenRequestTrace(c)
			s.countTokensError(c, http.StatusBadRequest, "invalid_request_error", err.Error())
			return &gatewayRequestValidationError{err}
		}
		parsed = prepared
	}

	// The count endpoint rejects even explicit generation defaults. Only remove
	// them after validating the original fields. Keep all other input and beta
	// fields intact, including for clients using native protocol preservation.
	if requestPolicy.allowClaude56Defaults && account != nil && account.Platform == PlatformAnthropic {
		body := parsed.Body.Bytes()
		changed := false
		for _, field := range []string{"temperature", "top_p", "top_k"} {
			if gjson.GetBytes(body, field).Exists() {
				if next, ok := deleteJSONPathBytes(body, field); ok {
					body, changed = next, true
				}
			}
		}
		if changed {
			forward, err := parsed.CloneForBody(body)
			if err != nil {
				return fmt.Errorf("prepare count_tokens input: %w", err)
			}
			forward.Model, forward.OnUpstreamAccepted = parsed.Model, parsed.OnUpstreamAccepted
			parsed = forward
		}
	}

	if account != nil && account.IsAnthropicAPIKeyPassthroughEnabled() {
		passthroughBody := parsed.Body.Bytes()
		passthroughModel := parsed.Model
		if reqModel := parsed.Model; reqModel != "" {
			if mappedModel := account.GetMappedModel(reqModel); mappedModel != reqModel {
				passthroughBody = s.replaceModelInBody(passthroughBody, mappedModel)
				passthroughModel = mappedModel
				logger.LegacyPrintf("service.gateway", "CountTokens passthrough model mapping: %s -> %s (account: %s)", reqModel, mappedModel, account.Name)
			}
		}
		return s.forwardCountTokensAnthropicAPIKeyPassthrough(ctx, c, account, passthroughBody, passthroughModel)
	}

	// Bedrock 不支持 count_tokens 端点
	if account != nil && account.IsBedrock() {
		s.countTokensError(c, http.StatusNotFound, "not_found_error", "count_tokens endpoint is not supported for Bedrock")
		return nil
	}

	body := parsed.Body.Bytes()
	replaceBody := func(next []byte) error {
		if err := parsed.ReplaceBody(next); err != nil {
			return fmt.Errorf("rewrite count_tokens body: %w", err)
		}
		body = parsed.Body.Bytes()
		return nil
	}
	reqModel := parsed.Model

	// Pre-filter: strip empty text blocks to prevent upstream 400.
	if !preserveProtocol {
		if err := replaceBody(StripEmptyTextBlocks(body)); err != nil {
			return err
		}
	}

	isClaudeCodeCT := IsClaudeCodeClient(ctx) || isClaudeCodeClient(c.GetHeader("User-Agent"), clientMetadataUserID)
	if !isClaudeCodeCT && clientMetadataUserID != "" {
		isClaudeCodeCT = systemHasBillingAttributionBlock(body)
	}
	shouldMimicClaudeCode := account.IsOAuth() && !isClaudeCodeCT
	// Match generation while leaving relay hops and untrusted requests unchanged.
	if experimentalDualAnchorActivation && dualAnchorAuthorized(ctx) && account.Platform == PlatformAnthropic && account.IsOAuth() && !account.IsCustomBaseURLEnabled() {
		if err := replaceBody(nativeZeroBody(ctx, c, body)); err != nil {
			return err
		}
	}

	if c != nil {
		c.Set(claudeOAuthSessionIDKey, "")
	}
	if shouldMimicClaudeCode {
		minimalSystem := s.claudeOAuthMinimalSystemEnabled(ctx)
		var clientSessionHeader, clientPromptHeader string
		if c != nil && c.Request != nil {
			clientSessionHeader = getHeaderRaw(c.Request.Header, "X-Claude-Code-Session-Id")
			clientPromptHeader = getHeaderRaw(c.Request.Header, "x-claude-code-prompt-id")
		}
		sessionID := ""
		if parsed.MetadataUserID != "" {
			if parsedUID := ParseMetadataUserID(parsed.MetadataUserID); parsedUID != nil {
				sessionID = parsedUID.SessionID
			}
		}
		if sessionID == "" {
			sessionID = deriveClaudeSessionIDForBody(account.ID, sessionContextDiscriminator(parsed.SessionContext), body, clientSessionHeader)
		}
		if c != nil && sessionID != "" {
			c.Set(claudeOAuthSessionIDKey, sessionID)
		}
		promptID := resolveClaudePromptID(body, sessionID, clientPromptHeader)
		prevReqID := s.getClaudePrevRequestID(ctx, account.ID, sessionID)

		systemRaw, _ := parsed.SystemValue()
		if err := replaceBody(s.rewriteClaudeOAuthSystemForCountModeWithOptions(ctx, body, systemRaw, reqModel, minimalSystem, promptID, prevReqID)); err != nil {
			return err
		}
		var normalizedBody []byte
		normalizedBody, reqModel = normalizeClaudeOAuthRequestBody(body, reqModel, claudeOAuthNormalizeOptions{preserveSystem: minimalSystem, preserveClientFields: preserveProtocol})

		if err := replaceBody(normalizedBody); err != nil {
			return err
		}

		if !preserveProtocol {
			if err := replaceBody(s.rewriteMessageCacheControlIfEnabled(ctx, body)); err != nil {
				return err
			}
			if rw := buildToolNameRewriteFromBody(body); rw != nil {
				if err := replaceBody(applyToolNameRewriteToBody(body, rw)); err != nil {
					return err
				}
			} else {
				if err := replaceBody(applyToolsLastCacheBreakpoint(body)); err != nil {
					return err
				}
			}
		}
	}

	// Apply the same configured transformations as generation before counting.
	if next, ok := s.normalizeClientDatelineIfEnabled(ctx, account, body); ok {
		if err := replaceBody(next); err != nil {
			return err
		}
	}
	if !preserveProtocol {
		if err := replaceBody(enforceCacheControlLimit(body)); err != nil {
			return err
		}
	}

	// 应用模型映射：
	// - APIKey 账号：使用账号级别的显式映射（如果配置），否则透传原始模型名
	// - OAuth/SetupToken 账号：使用 Anthropic 标准映射（短ID → 长ID）
	if reqModel != "" {
		mappedModel := reqModel
		mappingSource := ""
		if account.Type == AccountTypeAPIKey {
			mappedModel = account.GetMappedModel(reqModel)
			if mappedModel != reqModel {
				mappingSource = "account"
			}
		}
		if mappingSource == "" && account.Platform == PlatformAnthropic && account.Type != AccountTypeAPIKey {
			normalized := claude.NormalizeModelID(reqModel)
			if normalized != reqModel {
				mappedModel = normalized
				mappingSource = "prefix"
			}
		}
		if mappedModel != reqModel {
			originalReqModel := reqModel
			if err := replaceBody(s.replaceModelInBody(body, mappedModel)); err != nil {
				return err
			}
			reqModel = mappedModel
			parsed.Model = mappedModel
			logger.LegacyPrintf("service.gateway", "CountTokens model mapping applied: %s -> %s (account: %s, source=%s)", originalReqModel, mappedModel, account.Name, mappingSource)
		}
	}

	if s.shouldInjectAnthropicCacheTTL1h(ctx, account) {
		if err := replaceBody(injectAnthropicCacheControlTTL1h(body)); err != nil {
			return err
		}
	}

	// 获取凭证
	token, tokenType, err := s.GetAccessToken(ctx, account)
	if err != nil {
		s.countTokensError(c, http.StatusBadGateway, "upstream_error", "Failed to get access token")
		return err
	}

	// 构建上游请求
	upstreamReq, wireBody, err := s.buildCountTokensRequest(ctx, c, account, body, token, tokenType, reqModel, shouldMimicClaudeCode)
	if err != nil {
		var blocked *BetaBlockedError
		if errors.As(err, &blocked) {
			s.countTokensError(c, http.StatusBadRequest, "invalid_request_error", blocked.Error())
		} else {
			s.countTokensError(c, http.StatusInternalServerError, "api_error", "Failed to build request")
		}
		return err
	}
	// 先记录首发 wire body；如果后面进入 400 retry，retry 会基于未签名的逻辑 body 重新构建。
	acceptedWireBody := wireBody

	// 获取代理URL（自定义 base URL 模式下，proxy 通过 buildCustomRelayURL 作为查询参数传递）
	proxyURL := ""
	if account.ProxyID != nil && account.Proxy != nil {
		if !account.IsCustomBaseURLEnabled() || account.GetCustomBaseURL() == "" {
			proxyURL = account.Proxy.URL()
		}
	}

	// 发送请求
	resp, err := s.sendAnthropicRequest(upstreamReq, proxyURL, account, s.tlsFPProfileService.ResolveTLSProfile(account))
	if err != nil {
		var geoErr *EgressGeoBlockedError
		if errors.As(err, &geoErr) {
			s.tempUnscheduleEgressGeoBlocked(ctx, account, geoErr)
			c.Header("X-Should-Retry", "false")
			s.countTokensError(c, http.StatusServiceUnavailable, "upstream_error", "Upstream unavailable")
			return &UpstreamFailoverError{
				StatusCode:   http.StatusServiceUnavailable,
				Scope:        GatewayFailureScopeAccount,
				Reason:       egressGeoBlockedReason,
				ResponseBody: gatewayTransportFailoverBody,
			}
		}
		setOpsUpstreamError(c, 0, sanitizeUpstreamErrorMessage(err.Error()), "")
		s.countTokensError(c, http.StatusBadGateway, "upstream_error", "Request failed")
		return fmt.Errorf("upstream request failed: %w", err)
	}

	// 读取响应体
	countTokensTooLarge := func(c *gin.Context) {
		s.countTokensError(c, http.StatusBadGateway, "upstream_error", "Upstream response too large")
	}
	respBody, err := ReadUpstreamResponseBody(resp.Body, s.cfg, c, countTokensTooLarge)
	_ = resp.Body.Close()
	if err != nil {
		if resp.StatusCode == http.StatusUnauthorized {
			if managedRelay(account) && s.rateLimitService != nil {
				s.rateLimitService.HandleUpstreamError(ctx, account, resp.StatusCode, resp.Header, respBody, reqModel)
			}
			c.Writer.Header().Del("WWW-Authenticate")
			c.Writer.Header().Del("Retry-After")
			c.Header("X-Should-Retry", "false")
		}
		if !errors.Is(err, ErrUpstreamResponseBodyTooLarge) {
			s.countTokensError(c, http.StatusBadGateway, "upstream_error", "Failed to read response")
		}
		return err
	}

	// 检测 thinking block 签名错误（400）并重试一次（过滤 thinking blocks）
	if resp.StatusCode == 400 && s.shouldRectifySignatureError(ctx, account, respBody, reqModel) {
		logger.LegacyPrintf("service.gateway", "Account %d: detected thinking block signature error on count_tokens, retrying with filtered thinking blocks", account.ID)

		filteredBody := FilterThinkingBlocksForRetry(body, reqModel)
		retryReq, retryWireBody, buildErr := s.buildCountTokensRequest(ctx, c, account, filteredBody, token, tokenType, reqModel, shouldMimicClaudeCode)
		if buildErr == nil {
			retryResp, retryErr := s.sendAnthropicRequest(retryReq, proxyURL, account, s.tlsFPProfileService.ResolveTLSProfile(account))
			if retryErr == nil {
				if retryResp.StatusCode < 400 {
					// count_tokens 签名重试成功后记录最终 wire body，错误响应仍保留原 body 便于后续处理。
					acceptedWireBody = retryWireBody
				}
				resp = retryResp
				respBody, err = ReadUpstreamResponseBody(resp.Body, s.cfg, c, countTokensTooLarge)
				_ = resp.Body.Close()
				if err != nil {
					if resp.StatusCode == http.StatusUnauthorized {
						if managedRelay(account) && s.rateLimitService != nil {
							s.rateLimitService.HandleUpstreamError(ctx, account, resp.StatusCode, resp.Header, respBody, reqModel)
						}
						c.Writer.Header().Del("WWW-Authenticate")
						c.Writer.Header().Del("Retry-After")
						c.Header("X-Should-Retry", "false")
					}
					if !errors.Is(err, ErrUpstreamResponseBodyTooLarge) {
						s.countTokensError(c, http.StatusBadGateway, "upstream_error", "Failed to read response")
					}
					return err
				}
			}
		}
	}

	if resp.StatusCode < 400 && !bytes.Equal(acceptedWireBody, body) {
		// count_tokens 成功后再同步最终 wire body，避免 retry 从已签名 body 派生。
		if err := replaceBody(acceptedWireBody); err != nil {
			return err
		}
	}

	// 处理错误响应
	if resp.StatusCode >= 400 {
		// 标记账号状态（429/529等）；传入实际发往上游的模型，临时不可调度规则才能按模型隔离
		s.rateLimitService.HandleUpstreamError(ctx, account, resp.StatusCode, resp.Header, respBody, reqModel)

		upstreamMsg := strings.TrimSpace(extractUpstreamErrorMessage(respBody))
		upstreamMsg = sanitizeUpstreamErrorMessage(upstreamMsg)
		upstreamDetail := ""
		if s.cfg != nil && s.cfg.Gateway.LogUpstreamErrorBody {
			maxBytes := s.cfg.Gateway.LogUpstreamErrorBodyMaxBytes
			if maxBytes <= 0 {
				maxBytes = 2048
			}
			upstreamDetail = truncateString(string(respBody), maxBytes)
		}
		setOpsUpstreamError(c, resp.StatusCode, upstreamMsg, upstreamDetail)

		// 记录上游错误摘要便于排障（不回显请求内容）
		if s.cfg != nil && s.cfg.Gateway.LogUpstreamErrorBody {
			logger.LegacyPrintf("service.gateway",
				"count_tokens upstream error %d (account=%d platform=%s type=%s): %s",
				resp.StatusCode,
				account.ID,
				account.Platform,
				account.Type,
				truncateForLog(respBody, s.cfg.Gateway.LogUpstreamErrorBodyMaxBytes),
			)
		}

		if resp.StatusCode == http.StatusUnauthorized || preserveProtocol {
			s.WritePreservedAnthropicErrorResponse(c, resp, respBody)
			return fmt.Errorf("upstream error: %d", resp.StatusCode)
		}

		writeAnthropicResponseIDs(c.Writer.Header(), resp.Header, s.responseHeaderFilter)

		// 返回简化的错误响应
		errMsg := "Upstream request failed"
		switch resp.StatusCode {
		case 429:
			s.writeAnthropicRetryAfter(c, resp.Header)
			errMsg = "Rate limit exceeded"
		case 529:
			errMsg = "Service overloaded"
		}
		s.countTokensError(c, resp.StatusCode, "upstream_error", errMsg)
		if upstreamMsg == "" {
			return fmt.Errorf("upstream error: %d", resp.StatusCode)
		}
		return fmt.Errorf("upstream error: %d message=%s", resp.StatusCode, upstreamMsg)
	}

	// 透传成功响应（回传上游 request-id 等标准响应头）
	writeAnthropicPassthroughResponseHeaders(c.Writer.Header(), resp.Header, s.responseHeaderFilter)
	c.Data(resp.StatusCode, "application/json", respBody)
	return nil
}

// forwardCountTokensAnthropicAPIKeyPassthrough 透传 count_tokens 请求；upstreamModel 是 body 中实际发往上游的模型，
// 仅用于上游错误处理按模型隔离。
func (s *GatewayService) forwardCountTokensAnthropicAPIKeyPassthrough(ctx context.Context, c *gin.Context, account *Account, body []byte, upstreamModel string) error {
	token, tokenType, err := s.GetAccessToken(ctx, account)
	if err != nil {
		s.countTokensError(c, http.StatusBadGateway, "upstream_error", "Failed to get access token")
		return err
	}
	if tokenType != "apikey" {
		s.countTokensError(c, http.StatusBadGateway, "upstream_error", "Invalid account token type")
		return fmt.Errorf("anthropic api key passthrough requires apikey token, got: %s", tokenType)
	}

	upstreamReq, err := s.buildCountTokensRequestAnthropicAPIKeyPassthrough(ctx, c, account, body, token)
	if err != nil {
		var blocked *BetaBlockedError
		if errors.As(err, &blocked) {
			s.countTokensError(c, http.StatusBadRequest, "invalid_request_error", blocked.Error())
		} else {
			s.countTokensError(c, http.StatusInternalServerError, "api_error", "Failed to build request")
		}
		return err
	}

	proxyURL := ""
	if account.ProxyID != nil && account.Proxy != nil {
		proxyURL = account.Proxy.URL()
	}

	resp, err := s.httpUpstream.DoWithTLS(upstreamReq, proxyURL, account.ID, account.Concurrency, s.tlsFPProfileService.ResolveTLSProfile(account))
	if err != nil {
		setOpsUpstreamError(c, 0, sanitizeUpstreamErrorMessage(err.Error()), "")
		appendOpsUpstreamError(c, OpsUpstreamErrorEvent{
			ProxyID:            opsUpstreamProxyID(account),
			ProxyName:          opsUpstreamProxyName(account),
			Platform:           account.Platform,
			AccountID:          account.ID,
			AccountName:        account.Name,
			UpstreamStatusCode: 0,
			UpstreamURL:        safeUpstreamURL(upstreamReq.URL.String()),
			Passthrough:        true,
			Kind:               "request_error",
			Message:            sanitizeUpstreamErrorMessage(err.Error()),
		})
		s.countTokensError(c, http.StatusBadGateway, "upstream_error", "Request failed")
		return fmt.Errorf("upstream request failed: %w", err)
	}

	countTokensTooLarge := func(c *gin.Context) {
		s.countTokensError(c, http.StatusBadGateway, "upstream_error", "Upstream response too large")
	}
	respBody, err := ReadUpstreamResponseBody(resp.Body, s.cfg, c, countTokensTooLarge)
	_ = resp.Body.Close()
	if err != nil {
		if resp.StatusCode == http.StatusUnauthorized {
			if managedRelay(account) && s.rateLimitService != nil {
				s.rateLimitService.HandleUpstreamError(ctx, account, resp.StatusCode, resp.Header, respBody, upstreamModel)
			}
			c.Writer.Header().Del("WWW-Authenticate")
			c.Writer.Header().Del("Retry-After")
			c.Header("X-Should-Retry", "false")
		}
		if !errors.Is(err, ErrUpstreamResponseBodyTooLarge) {
			s.countTokensError(c, http.StatusBadGateway, "upstream_error", "Failed to read response")
		}
		return err
	}

	if resp.StatusCode >= 400 {
		if s.rateLimitService != nil {
			s.rateLimitService.HandleUpstreamError(ctx, account, resp.StatusCode, resp.Header, respBody, upstreamModel)
		}

		upstreamMsg := strings.TrimSpace(extractUpstreamErrorMessage(respBody))
		upstreamMsg = sanitizeUpstreamErrorMessage(upstreamMsg)

		// 中转站不支持 count_tokens 端点时（404），返回 404 让客户端 fallback 到本地估算。
		// 仅在错误消息明确指向 count_tokens endpoint 不存在时生效，避免误吞其他 404（如错误 base_url）。
		// 返回 nil 避免 handler 层记录为错误，也不设置 ops 上游错误上下文。
		if !preserveAnthropicClientSemantics(ctx) && isCountTokensUnsupported404(resp.StatusCode, respBody) {
			logger.LegacyPrintf("service.gateway",
				"[count_tokens] Upstream does not support count_tokens (404), returning 404: account=%d name=%s msg=%s",
				account.ID, account.Name, truncateString(upstreamMsg, 512))
			s.countTokensError(c, http.StatusNotFound, "not_found_error", "count_tokens endpoint is not supported by upstream")
			return nil
		}

		upstreamDetail := ""
		if s.cfg != nil && s.cfg.Gateway.LogUpstreamErrorBody {
			maxBytes := s.cfg.Gateway.LogUpstreamErrorBodyMaxBytes
			if maxBytes <= 0 {
				maxBytes = 2048
			}
			upstreamDetail = truncateString(string(respBody), maxBytes)
		}
		setOpsUpstreamError(c, resp.StatusCode, upstreamMsg, upstreamDetail)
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
			Kind:               "http_error",
			Message:            upstreamMsg,
			Detail:             upstreamDetail,
		})

		if resp.StatusCode == http.StatusUnauthorized || preserveAnthropicClientSemantics(ctx) {
			s.WritePreservedAnthropicErrorResponse(c, resp, respBody)
			if upstreamMsg == "" {
				return fmt.Errorf("upstream error: %d", resp.StatusCode)
			}
			return fmt.Errorf("upstream error: %d message=%s", resp.StatusCode, upstreamMsg)
		}

		writeAnthropicResponseIDs(c.Writer.Header(), resp.Header, s.responseHeaderFilter)

		errMsg := "Upstream request failed"
		switch resp.StatusCode {
		case 429:
			s.writeAnthropicRetryAfter(c, resp.Header)
			errMsg = "Rate limit exceeded"
		case 529:
			errMsg = "Service overloaded"
		}
		s.countTokensError(c, resp.StatusCode, "upstream_error", errMsg)
		if upstreamMsg == "" {
			return fmt.Errorf("upstream error: %d", resp.StatusCode)
		}
		return fmt.Errorf("upstream error: %d message=%s", resp.StatusCode, upstreamMsg)
	}

	writeAnthropicPassthroughResponseHeaders(c.Writer.Header(), resp.Header, s.responseHeaderFilter)
	contentType := strings.TrimSpace(resp.Header.Get("Content-Type"))
	if contentType == "" {
		contentType = "application/json"
	}
	c.Data(resp.StatusCode, contentType, respBody)
	return nil
}

func (s *GatewayService) buildCountTokensRequestAnthropicAPIKeyPassthrough(
	ctx context.Context,
	c *gin.Context,
	account *Account,
	body []byte,
	token string,
) (*http.Request, error) {
	if !preserveAnthropicClientSemantics(ctx) {
		body = stripDeferredToolCacheControl(body)
	}
	targetURL := claudeAPICountTokensURL
	baseURL := getAnthropicGatewayBaseURL(account)
	if baseURL != "" {
		validatedURL, err := s.validateUpstreamBaseURL(baseURL)
		if err != nil {
			return nil, err
		}
		targetURL = validatedURL + "/v1/messages/count_tokens?beta=true"
	}
	if !preserveAnthropicClientSemantics(ctx) {
		body = sanitizeCountTokensRequestBody(body)
	}

	// 同 buildUpstreamRequestAnthropicAPIKeyPassthrough：能力维度 sanitize。
	clientHeaders := http.Header{}
	if c != nil && c.Request != nil {
		clientHeaders = c.Request.Header
	}
	model := gjson.GetBytes(body, "model").String()
	clientBeta := anthropicClientBetaHeader(clientHeaders)
	filter := s.getBetaPolicyFilterSet(ctx, c, account, model)
	if preserveAnthropicClientSemantics(ctx) {
		var err error
		clientBeta, _, err = preservedAnthropicBeta(account, model, clientHeaders, clientBeta, clientBeta != "", filter)
		if err != nil {
			return nil, err
		}
	} else {
		clientBeta = stripBetaTokensWithSet(clientBeta, filter)
		if override, ok := account.HeaderOverrideValue("anthropic-beta"); ok {
			clientBeta = override
		}
		if sanitized, changed := sanitizeAnthropicBodyForBetaTokens(body, clientBeta); changed {
			body = sanitized
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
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

	// Do not let the allowlist copy restore the unfiltered client header.
	deleteHeaderAllForms(req.Header, "anthropic-beta")
	if clientBeta != "" {
		setHeaderRaw(req.Header, "anthropic-beta", clientBeta)
	}

	// 账号级请求头覆写（最终生效，覆盖上面所有来源的同名头）
	account.ApplyHeaderOverrides(req.Context(), req.Header)
	if preserveAnthropicClientSemantics(ctx) {
		applyPreservedAnthropicProtocolHeaders(req.Header, clientHeaders, clientBeta, clientBeta != "")
	} else {
		filterSonnet55ToolsetBetaHeader(req.Header, body, gjson.GetBytes(body, "model").String())
	}

	if err := s.applyClaudeInjectionModeRelayHeaders(ctx, account, req); err != nil {
		return nil, err
	}
	applyAnyTokenRelaySessionHeader(c, account, req)

	return req, nil
}

// buildCountTokensRequest 构建 count_tokens 上游请求
func (s *GatewayService) buildCountTokensRequest(ctx context.Context, c *gin.Context, account *Account, body []byte, token, tokenType, modelID string, mimicClaudeCode bool) (*http.Request, []byte, error) {
	if !preserveAnthropicClientSemantics(ctx) {
		body = stripDeferredToolCacheControl(body)
	}
	// 确定目标 URL
	targetURL := claudeAPICountTokensURL
	baseURL := ""
	if account.Type == AccountTypeAPIKey {
		baseURL = getAnthropicGatewayBaseURL(account)
		if baseURL != "" {
			validatedURL, err := s.validateUpstreamBaseURL(baseURL)
			if err != nil {
				return nil, nil, err
			}
			targetURL = validatedURL + "/v1/messages/count_tokens?beta=true"
		}
	} else if account.IsCustomBaseURLEnabled() {
		customURL := account.GetCustomBaseURL()
		if customURL == "" {
			return nil, nil, fmt.Errorf("custom_base_url is enabled but not configured for account %d", account.ID)
		}
		validatedURL, err := s.validateUpstreamBaseURL(customURL)
		if err != nil {
			return nil, nil, err
		}
		targetURL = s.buildCustomRelayURL(validatedURL, "/v1/messages/count_tokens", account)
	}

	clientHeaders := http.Header{}
	if c != nil && c.Request != nil {
		clientHeaders = c.Request.Header
	}

	// OAuth 账号：应用统一指纹和重写 userID（受设置开关控制）
	// 如果启用了会话ID伪装，会在重写后替换 session 部分为固定值
	ctEnableFP, ctEnableMPT := true, false
	if s.settingService != nil {
		ctEnableFP, ctEnableMPT, _ = s.settingService.GetGatewayForwardingSettings(ctx)
	}
	var ctFingerprint *Fingerprint
	if account.IsOAuth() && s.identityService != nil {
		fp, err := s.identityService.GetOrCreateFingerprint(ctx, account, clientHeaders)
		if err == nil {
			ctFingerprint = fp
			if !ctEnableMPT && !preserveAnthropicClientSemantics(ctx) {
				accountUUID := account.GetExtraString("account_uuid")
				if accountUUID != "" && fp.ClientID != "" {
					if newBody, err := s.identityService.RewriteUserIDWithMasking(ctx, body, account, accountUUID, fp.ClientID, fp.UserAgent); err == nil && len(newBody) > 0 {
						body = newBody
					}
				}
			}
		}
	}

	// Disabled fingerprint unification does not disable forced mimicry headers.
	var billingFingerprint *Fingerprint
	if ctEnableFP {
		billingFingerprint = ctFingerprint
	}
	// 一致性铁律：同一次请求内只取一次 mimic UA，billing cc_version 与出站
	// User-Agent 头共用这一个字符串（同 buildUpstreamRequest）。
	ctMimicUserAgent := claude.DefaultUserAgent()
	if billingUA := effectiveBillingUserAgent(ctMimicUserAgent, tokenType, mimicClaudeCode, billingFingerprint); billingUA != "" && !preserveAnthropicClientSemantics(ctx) {
		body = syncBillingHeaderVersion(body, billingUA)
	}

	// === 计算最终 anthropic-beta header（先于 body sanitize 与 CCH 签名）===
	// 顺序约束同 buildUpstreamRequest。
	ctEffectiveDropSet := mergeDropSets(s.getBetaPolicyFilterSet(ctx, c, account, modelID))
	finalBetaHeader, finalBetaShouldSet := s.computeFinalCountTokensAnthropicBeta(
		tokenType, mimicClaudeCode, modelID, clientHeaders, body, ctEffectiveDropSet,
	)

	// 账号覆写了 anthropic-beta 时，覆写值即最终上游值：净化以覆写值为准
	if beta, ok := account.HeaderOverrideValue("anthropic-beta"); ok {
		finalBetaHeader, finalBetaShouldSet = beta, true
	}
	finalBetaHeader = filterSonnet55ToolsetBeta(finalBetaHeader, body, modelID)

	if preserveAnthropicClientSemantics(ctx) {
		var err error
		finalBetaHeader, finalBetaShouldSet, err = preservedAnthropicBeta(account, modelID, clientHeaders, finalBetaHeader, finalBetaShouldSet, ctEffectiveDropSet)
		if err != nil {
			return nil, nil, err
		}
		if sanitized, changed := stripDisallowedAnthropicSpeed(body, finalBetaHeader); changed {
			body = sanitized
		}
	} else if sanitized, changed := sanitizeAnthropicBodyForBetaTokens(body, finalBetaHeader); changed {
		body = sanitized
	}

	if !preserveAnthropicClientSemantics(ctx) {
		body = sanitizeCountTokensRequestBody(body)
	}

	req, err := http.NewRequestWithContext(ctx, "POST", targetURL, bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}

	// 设置认证头（保持原始大小写）
	if tokenType == "oauth" {
		setHeaderRaw(req.Header, "authorization", "Bearer "+token)
	} else {
		// Ollama Cloud Anthropic 兼容端点按实际 base_url 强制 Bearer（同上方
		// targetURL 的 base 取值），其余保持 extra/default 行为。
		setAnthropicAPIKeyAuthHeader(req.Header, account, token, baseURL)
	}

	// 白名单透传 headers（恢复真实 wire casing）。
	// OAuth mimic 路径与 buildUpstreamRequest 保持一致：跳过客户端头透传，避免泄漏第三方 SDK 头。
	if tokenType != "oauth" || !mimicClaudeCode {
		for key, values := range clientHeaders {
			lowerKey := strings.ToLower(key)
			if allowedHeaders[lowerKey] {
				wireKey := resolveWireCasing(key)
				for _, v := range values {
					addHeaderRaw(req.Header, wireKey, v)
				}
			}
		}
	}

	// OAuth 账号：应用指纹到请求头（受设置开关控制）
	if ctEnableFP && ctFingerprint != nil {
		s.identityService.ApplyFingerprint(req, ctFingerprint)
	}

	// 确保必要的 headers 存在（保持原始大小写）
	if getHeaderRaw(req.Header, "content-type") == "" {
		setHeaderRaw(req.Header, "content-type", "application/json")
	}
	if getHeaderRaw(req.Header, "anthropic-version") == "" {
		setHeaderRaw(req.Header, "anthropic-version", "2023-06-01")
	}
	if tokenType == "oauth" {
		applyClaudeOAuthHeaderDefaults(req)
	}

	// OAuth + mimic Claude Code：强制注入 CLI 指纹 header
	if tokenType == "oauth" && mimicClaudeCode {
		applyClaudeCodeMimicHeaders(req, false, ctMimicUserAgent)
	}

	// 写入最终 anthropic-beta header（Del 一次避免白名单透传值残留）
	deleteHeaderAllForms(req.Header, "anthropic-beta")
	if finalBetaShouldSet {
		setHeaderRaw(req.Header, "anthropic-beta", finalBetaHeader)
	}

	// 同步 X-Claude-Code-Session-Id 与 x-claude-code-prompt-id 头
	var ctSessionID string
	if uid := gjson.GetBytes(body, "metadata.user_id").String(); uid != "" {
		if parsed := ParseMetadataUserID(uid); parsed != nil {
			ctSessionID = parsed.SessionID
		}
	}
	if tokenType == "oauth" && mimicClaudeCode {
		if ctSessionID == "" && c != nil {
			ctSessionID = strings.TrimSpace(c.GetString(claudeOAuthSessionIDKey))
		}
		if ctSessionID == "" {
			var fpClientID string
			if ctFingerprint != nil {
				fpClientID = ctFingerprint.ClientID
			}
			ctSessionID = deriveClaudeSessionIDForBody(account.ID, fpClientID, body, getHeaderRaw(clientHeaders, "X-Claude-Code-Session-Id"))
		}
		if ctSessionID != "" {
			setHeaderRaw(req.Header, "X-Claude-Code-Session-Id", ctSessionID)
		}
		ctPromptID := resolveClaudePromptID(body, ctSessionID, getHeaderRaw(clientHeaders, "x-claude-code-prompt-id"))
		if ctPromptID != "" {
			setHeaderRaw(req.Header, "x-claude-code-prompt-id", ctPromptID)
		}
	} else if sessionHeader := getHeaderRaw(req.Header, "X-Claude-Code-Session-Id"); sessionHeader != "" && ctSessionID != "" {
		setHeaderRaw(req.Header, "X-Claude-Code-Session-Id", ctSessionID)
	}

	// 账号级请求头覆写（仅 anthropic/openai api_key 账号启用时生效；OAuth 路径 no-op）
	account.ApplyHeaderOverrides(req.Context(), req.Header)
	if preserveAnthropicClientSemantics(ctx) {
		applyPreservedAnthropicProtocolHeaders(req.Header, clientHeaders, finalBetaHeader, finalBetaShouldSet)
	} else {
		filterSonnet55ToolsetBetaHeader(req.Header, body, modelID)
	}

	if c != nil && tokenType == "oauth" {
		c.Set(claudeMimicDebugInfoKey, newClaudeMimicDebugLine(req, body, account, tokenType, mimicClaudeCode))
	}
	if s.debugClaudeMimicEnabled() {
		logClaudeMimicDebug(req, body, account, tokenType, mimicClaudeCode)
	}

	if err := s.applyClaudeInjectionModeRelayHeaders(ctx, account, req); err != nil {
		return nil, nil, err
	}
	applyAnyTokenRelaySessionHeader(c, account, req)

	return req, body, nil
}

var countTokensAllowedTopLevelFields = map[string]struct{}{
	"model":              {},
	"messages":           {},
	"system":             {},
	"tools":              {},
	"tool_choice":        {},
	"thinking":           {},
	"mcp_servers":        {},
	"context_management": {},
	"compaction":         {},
	"billing_policy":     {},
	"cache_control":      {},
	"output_config":      {},
	"output_format":      {},
	"speed":              {},
}

func escapeSJSONTopLevelKey(key string) string {
	var b strings.Builder
	b.Grow(len(key))
	for i := 0; i < len(key); i++ {
		switch key[i] {
		case '\\', '.', '*', '?', ':':
			b.WriteByte('\\')
		}
		b.WriteByte(key[i])
	}
	return b.String()
}

// sanitizeCountTokensRequestBody 按 Anthropic /v1/messages/count_tokens 严格字段白名单清理顶层键：
// 剔除 max_tokens / stream / temperature / metadata / diagnostics / fallbacks / thread / service_tier 等
// 生成期或传输层专属字段（避免上游报 Extra inputs are not permitted），同时保留原样合法字段字节。
func sanitizeCountTokensRequestBody(body []byte) []byte {
	parsed := gjson.ParseBytes(body)
	if !parsed.IsObject() {
		return body
	}
	var toDelete []string
	parsed.ForEach(func(k, _ gjson.Result) bool {
		if k.Type == gjson.String {
			if _, ok := countTokensAllowedTopLevelFields[k.Str]; !ok {
				toDelete = append(toDelete, k.Str)
			}
		}
		return true
	})
	if len(toDelete) == 0 {
		return body
	}
	out := body
	for _, key := range toDelete {
		if next, ok := deleteJSONPathBytes(out, escapeSJSONTopLevelKey(key)); ok {
			out = next
		}
	}
	return out
}

// countTokensError 返回 count_tokens 错误响应
func (s *GatewayService) countTokensError(c *gin.Context, status int, errType, message string) {
	if status == http.StatusBadRequest && errType == "invalid_request_error" {
		MarkAnthropicValidationFailure(c)
	}
	c.JSON(status, gin.H{
		"type": "error",
		"error": gin.H{
			"type":    errType,
			"message": message,
		},
	})
}
