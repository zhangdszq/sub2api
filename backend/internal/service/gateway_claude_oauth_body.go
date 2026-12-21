package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/anthropicfp"
	"github.com/Wei-Shaw/sub2api/internal/pkg/claude"
	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	infraerrors "github.com/Wei-Shaw/sub2api/internal/pkg/errors"
	"github.com/Wei-Shaw/sub2api/internal/pkg/logger"
	"github.com/google/uuid"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"

	"github.com/gin-gonic/gin"
)

type anthropicCacheControlPayload struct {
	Type string `json:"type"`
	TTL  string `json:"ttl,omitempty"`
}

type anthropicSystemTextBlockPayload struct {
	Type         string                        `json:"type"`
	Text         string                        `json:"text"`
	CacheControl *anthropicCacheControlPayload `json:"cache_control,omitempty"`
}

type anthropicMetadataPayload struct {
	UserID string `json:"user_id"`
}

// replaceModelInBody 替换请求体中的model字段
// 优先使用定点修改，尽量保持客户端原始字段顺序。
func (s *GatewayService) replaceModelInBody(body []byte, newModel string) []byte {
	return ReplaceModelInBody(body, newModel)
}

type claudeOAuthNormalizeOptions struct {
	preserveSystem       bool
	preserveClientFields bool
	injectMetadata       bool
	metadataUserID       string
	injectDiagnostics    bool
}

var claudeCodeIdentityBlockPrefixes = []string{
	"You are Claude Code, Anthropic's official CLI for Claude",
	"You are a Claude agent, built on Anthropic's Claude Agent SDK",
}

func isClaudeCodeIdentityBlockText(text string) bool {
	trimmed := strings.TrimSpace(text)
	for _, prefix := range claudeCodeIdentityBlockPrefixes {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}

func hasClaudeCodeIdentityInFirstBlocks(blocks [][]byte, maxScan int) bool {
	limit := len(blocks)
	if maxScan > 0 && limit > maxScan {
		limit = maxScan
	}
	for i := 0; i < limit; i++ {
		blockType := gjson.GetBytes(blocks[i], "type").String()
		if blockType != "" && blockType != "text" {
			continue
		}
		if isClaudeCodeIdentityBlockText(gjson.GetBytes(blocks[i], "text").String()) {
			return true
		}
	}
	return false
}

// sanitizeSystemText rewrites only the fixed OpenCode identity sentence (if present).
// We intentionally avoid broad keyword replacement in system prompts to prevent
// accidentally changing user-provided instructions.
func sanitizeSystemText(text string) string {
	if text == "" {
		return text
	}
	// Some clients include a fixed OpenCode identity sentence. Anthropic may treat
	// this as a non-Claude-Code fingerprint, so rewrite it to the canonical
	// Claude Code banner before generic "OpenCode"/"opencode" replacements.
	text = strings.ReplaceAll(
		text,
		"You are OpenCode, the best coding agent on the planet.",
		strings.TrimSpace(claudeCodeSystemPrompt),
	)
	return text
}

func marshalAnthropicSystemTextBlock(text string, includeCacheControl bool) ([]byte, error) {
	block := anthropicSystemTextBlockPayload{
		Type: "text",
		Text: text,
	}
	if includeCacheControl {
		block.CacheControl = &anthropicCacheControlPayload{
			Type: "ephemeral",
			TTL:  claude.DefaultCacheControlTTL,
		}
	}
	return json.Marshal(block)
}

func marshalAnthropicSystemTextBlockWithCacheControl(text string, cacheControl any) ([]byte, error) {
	block := map[string]any{
		"type": "text",
		"text": text,
	}
	if cacheControl != nil {
		block["cache_control"] = cacheControl
	}
	return json.Marshal(block)
}

func marshalAnthropicMetadata(userID string) ([]byte, error) {
	return json.Marshal(anthropicMetadataPayload{UserID: userID})
}

func buildJSONArrayRaw(items [][]byte) []byte {
	if len(items) == 0 {
		return []byte("[]")
	}

	total := 2
	for _, item := range items {
		total += len(item)
	}
	total += len(items) - 1

	buf := make([]byte, 0, total)
	buf = append(buf, '[')
	for i, item := range items {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, item...)
	}
	buf = append(buf, ']')
	return buf
}

func setJSONValueBytes(body []byte, path string, value any) ([]byte, bool) {
	next, err := sjson.SetBytes(body, path, value)
	if err != nil {
		return body, false
	}
	return next, true
}

func setJSONRawBytes(body []byte, path string, raw []byte) ([]byte, bool) {
	next, err := sjson.SetRawBytes(body, path, raw)
	if err != nil {
		return body, false
	}
	return next, true
}

func deleteJSONPathBytes(body []byte, path string) ([]byte, bool) {
	next, err := sjson.DeleteBytes(body, path)
	if err != nil {
		return body, false
	}
	return next, true
}

// normalizeClaudeOAuthSystemBody 只做 system 文本的规范化，**不动 cache_control**。
//
// 这里曾经按 opts 剥离客户端打在 system 上的断点。那个动作是「system 必然被整个
// 重写」时代的配套：内容都搬进 messages 了，残留断点指着空气。system 注入变成
// 可配置之后前提就没了——注入开启时留在 system 上的断点是我们自己拼的稳定锚点，
// 注入关闭时它是客户端的缓存意图，两种情形都没有删它的理由。
// 4 块上限属于上游硬约束，由 enforceCacheControlLimit 在各条出口兜底。
func normalizeClaudeOAuthSystemBody(body []byte) ([]byte, bool) {
	sys := gjson.GetBytes(body, "system")
	if !sys.Exists() {
		return body, false
	}

	out := body
	modified := false

	switch {
	case sys.Type == gjson.String:
		sanitized := sanitizeSystemText(sys.String())
		if sanitized != sys.String() {
			if next, ok := setJSONValueBytes(out, "system", sanitized); ok {
				out = next
				modified = true
			}
		}
	case sys.IsArray():
		index := 0
		sys.ForEach(func(_, item gjson.Result) bool {
			if item.Get("type").String() == "text" {
				textResult := item.Get("text")
				if textResult.Exists() && textResult.Type == gjson.String {
					text := textResult.String()
					sanitized := sanitizeSystemText(text)
					if sanitized != text {
						if next, ok := setJSONValueBytes(out, fmt.Sprintf("system.%d.text", index), sanitized); ok {
							out = next
							modified = true
						}
					}
				}
			}

			index++
			return true
		})
	}

	return out, modified
}

func ensureClaudeOAuthMetadataUserID(body []byte, userID string) ([]byte, bool) {
	if strings.TrimSpace(userID) == "" {
		return body, false
	}

	metadata := gjson.GetBytes(body, "metadata")
	if !metadata.Exists() || metadata.Type == gjson.Null {
		raw, err := marshalAnthropicMetadata(userID)
		if err != nil {
			return body, false
		}
		return setJSONRawBytes(body, "metadata", raw)
	}

	trimmedRaw := strings.TrimSpace(metadata.Raw)
	if strings.HasPrefix(trimmedRaw, "{") {
		existing := metadata.Get("user_id")
		if existing.Exists() && existing.Type == gjson.String && existing.String() != "" {
			return body, false
		}
		return setJSONValueBytes(body, "metadata.user_id", userID)
	}

	raw, err := marshalAnthropicMetadata(userID)
	if err != nil {
		return body, false
	}
	return setJSONRawBytes(body, "metadata", raw)
}

func normalizeClaudeOAuthRequestBody(body []byte, modelID string, opts claudeOAuthNormalizeOptions) ([]byte, string) {
	if len(body) == 0 {
		return body, modelID
	}

	out := body
	modified := false

	if !opts.preserveSystem {
		if next, changed := normalizeClaudeOAuthSystemBody(out); changed {
			out = next
			modified = true
		}
	}

	rawModel := gjson.GetBytes(out, "model")
	if rawModel.Exists() && rawModel.Type == gjson.String {
		normalized := claude.NormalizeModelID(rawModel.String())
		if normalized != rawModel.String() {
			if next, ok := setJSONValueBytes(out, "model", normalized); ok {
				out = next
				modified = true
			}
			modelID = normalized
		}
	}

	// MICRO native requests preserve supplied fields, including missing required
	// fields and explicit zero/null values. Authentication metadata may still be
	// added when the caller omitted metadata or sent an empty `{}` object without
	// any fields; cosmetic diagnostics is added on /v1/messages when absent to align
	// with CLI 2.1.333+.
	if opts.preserveClientFields {
		if opts.injectMetadata {
			meta := gjson.GetBytes(out, "metadata")
			if !meta.Exists() || (meta.IsObject() && len(meta.Map()) == 0) {
				if next, changed := ensureClaudeOAuthMetadataUserID(out, opts.metadataUserID); changed {
					out = next
				}
			}
		}
		if opts.injectDiagnostics && !gjson.GetBytes(out, "diagnostics").Exists() {
			if next, ok := setJSONRawBytes(out, "diagnostics", []byte(`{"previous_message_id":null}`)); ok {
				out = next
			}
		}
		return out, modelID
	}

	// 确保 tools 字段存在（即使为空数组）
	if !gjson.GetBytes(out, "tools").Exists() {
		if next, ok := setJSONRawBytes(out, "tools", []byte("[]")); ok {
			out = next
			modified = true
		}
	}

	if opts.injectMetadata && opts.metadataUserID != "" {
		if next, changed := ensureClaudeOAuthMetadataUserID(out, opts.metadataUserID); changed {
			out = next
			modified = true
		}
	}

	if opts.injectDiagnostics && !gjson.GetBytes(out, "diagnostics").Exists() {
		if next, ok := setJSONRawBytes(out, "diagnostics", []byte(`{"previous_message_id":null}`)); ok {
			out = next
			modified = true
		}
	}

	// temperature：真实 Claude Code CLI 总是发送 temperature（默认 1，客户端可覆盖）。
	// 之前的实现直接 delete 会导致 payload 缺字段，与真实 CLI 字节级不一致。
	// 策略：客户端传了什么就透传；没传则补默认 1。
	// 例外：采样锁定的模型（sonnet-5-5/haiku-5-5）上 temperature+top_p 共存即 400，
	// 客户端只传 top_p 时不得再补 temperature，否则网关自己制造 400（issue #7919）。
	samplingLocked := claude.IsSonnet55(modelID) || claude.IsHaiku55(modelID)
	if !gjson.GetBytes(out, "temperature").Exists() && claude.Claude56ModelID(modelID) == "" &&
		!claude.IsOpus55(modelID) && !claude.IsFable52(modelID) && !claude.IsMythos52(modelID) &&
		(!samplingLocked || !gjson.GetBytes(out, "top_p").Exists()) {
		if next, ok := setJSONValueBytes(out, "temperature", 1); ok {
			out = next
			modified = true
		}
	}

	// max_tokens：真实 CLI 的默认值是 128000。缺失时补齐以对齐指纹。
	if !gjson.GetBytes(out, "max_tokens").Exists() {
		if next, ok := setJSONValueBytes(out, "max_tokens", 128000); ok {
			out = next
			modified = true
		}
	}

	// context_management：thinking.type 为 enabled/adaptive 时，真实 CLI 会自动
	// 附带 {"edits":[{"type":"clear_thinking_20251015","keep":"all"}]}。
	// 客户端显式传了就透传；否则按 CLI 行为补齐。
	//
	// 注：本函数不按 model 名决定是否保留 context_management。“最终 beta
	// header 不含 context-management-2025-06-27 时 strip 字段”的能力维度
	// 对称约束由 sanitizeAnthropicBodyForBetaTokens 在 buildUpstreamRequest /
	// buildCountTokensRequest 层统一执行，与 Bedrock 路径的
	// sanitizeBedrockFieldsForBetaTokens 对称。
	if !gjson.GetBytes(out, "context_management").Exists() {
		thinkingType := gjson.GetBytes(out, "thinking.type").String()
		if thinkingType == "enabled" || thinkingType == "adaptive" {
			const cmDefault = `{"edits":[{"type":"clear_thinking_20251015","keep":"all"}]}`
			if next, ok := setJSONRawBytes(out, "context_management", []byte(cmDefault)); ok {
				out = next
				modified = true
			}
		}
	}

	// tool_choice：与 Parrot 对齐，不再无条件删除。
	// - 客户端传了 {"type":"tool","name":"X"} → 保留结构，name 由
	//   applyToolNameRewriteToBody 同步映射为假名
	// - 其他形态（auto/any/none）原样透传
	// 如果 body 里完全没有 tools（空数组），tool_choice 没意义时才删除
	toolsResult := gjson.GetBytes(out, "tools")
	if !toolsResult.IsArray() || !toolsResult.Get("0").Exists() {
		if !isClaude55SignedThinkingModel(modelID) && gjson.GetBytes(out, "tool_choice").Exists() {
			if next, ok := deleteJSONPathBytes(out, "tool_choice"); ok {
				out = next
				modified = true
			}
		}
	}

	if !modified {
		return body, modelID
	}

	return out, modelID
}

func (s *GatewayService) buildOAuthMetadataUserID(parsed *ParsedRequest, account *Account, fp *Fingerprint) string {
	return s.buildOAuthMetadataUserIDWithSessionHeader(parsed, account, fp, "")
}

func (s *GatewayService) buildOAuthMetadataUserIDWithSessionHeader(parsed *ParsedRequest, account *Account, fp *Fingerprint, clientSessionHeader string) string {
	if parsed == nil || account == nil {
		return ""
	}
	if parsed.MetadataUserID != "" {
		return ""
	}

	userID := strings.TrimSpace(account.GetClaudeUserID())
	if userID == "" && fp != nil {
		userID = fp.ClientID
	}
	if userID == "" {
		// Fall back to a random, well-formed client id so we can still satisfy
		// Claude Code OAuth requirements when account metadata is incomplete.
		userID = generateClientID()
	}

	// session_id 用"会话级稳定种子"派生（普通请求按账号 + 客户端区分因子 + 首条 user 文本；
	// message-threads continue 续写请求按 previous_message_id 派生，避免工具轮碰撞）。
	var bodyBytes []byte
	if parsed.Body != nil {
		bodyBytes = parsed.Body.Bytes()
	}
	sessionID := deriveClaudeSessionIDForBody(account.ID, sessionContextDiscriminator(parsed.SessionContext), bodyBytes, clientSessionHeader)

	// 根据指纹 UA 版本选择输出格式；fp 缺失（如 Redis 故障兜底）时回落当前生效 CLI 版本，
	// 避免退化为旧版 user_..._account_..._session_... 拼接格式。
	var uaVersion string
	if fp != nil {
		uaVersion = ExtractCLIVersion(fp.UserAgent)
	}
	if uaVersion == "" {
		uaVersion = claude.EffectiveCLIVersion()
	}
	accountUUID := strings.TrimSpace(account.GetExtraString("account_uuid"))
	return FormatMetadataUserID(userID, accountUUID, sessionID, uaVersion)
}

// applyClaudeCodeOAuthMimicryToBody 将"非 Claude Code 客户端 + Claude OAuth 账号"
// 路径上原本只在 /v1/messages 里做的完整伪装应用到任意 body 上。
//
// 这是 /v1/messages 主路径上 rewriteSystemForNonClaudeCode +
// normalizeClaudeOAuthRequestBody 流程的通用版，供 OpenAI 协议兼容层
// (ForwardAsChatCompletions / ForwardAsResponses) 复用。
//
// 参数：
//   - ctx / c：用于读取指纹和 gateway settings；c 可为 nil（如 count_tokens）。
//   - account：必须是 OAuth 账号，且调用方已判断不是 Claude Code 客户端。
//   - body：已经 marshal 成 Anthropic /v1/messages 格式的请求体。
//   - systemRaw：body 中原始 system 字段（用于判断是否需要 rewrite）。
//   - model：最终会发给上游的模型 ID（用于模型规范化 + metadata 版本选择）。
//
// 返回：改写后的 body。即使中间任何一步失败，也会退化成原 body（不会 panic）。
func (s *GatewayService) applyClaudeCodeOAuthMimicryToBody(
	ctx context.Context,
	c *gin.Context,
	account *Account,
	body []byte,
	systemRaw any,
	model string,
) []byte {
	if account == nil || !account.IsOAuth() || len(body) == 0 {
		return body
	}

	minimalSystem := s.claudeOAuthMinimalSystemEnabled(ctx)
	normalizeOpts := claudeOAuthNormalizeOptions{
		preserveSystem:    minimalSystem,
		injectDiagnostics: true,
	}

	var clientSessionHeader, clientPromptHeader string
	if c != nil && c.Request != nil {
		clientSessionHeader = getHeaderRaw(c.Request.Header, "X-Claude-Code-Session-Id")
		clientPromptHeader = getHeaderRaw(c.Request.Header, "x-claude-code-prompt-id")
	}

	var fp *Fingerprint
	if s.identityService != nil && c != nil && c.Request != nil {
		if resolvedFP, err := s.identityService.GetOrCreateFingerprint(ctx, account, c.Request.Header); err == nil && resolvedFP != nil {
			fp = resolvedFP
			mimicMPT := false
			if s.settingService != nil {
				_, mimicMPT, _ = s.settingService.GetGatewayForwardingSettings(ctx)
			}
			if !mimicMPT {
				if uid := s.buildOAuthMetadataUserIDFromBodyWithSessionHeader(ctx, account, fp, body, clientSessionHeader); uid != "" {
					normalizeOpts.injectMetadata = true
					normalizeOpts.metadataUserID = uid
				}
			}
		}
	}

	sessionID := ""
	if existingUID := gjson.GetBytes(body, "metadata.user_id").String(); existingUID != "" {
		if parsedUID := ParseMetadataUserID(existingUID); parsedUID != nil {
			sessionID = parsedUID.SessionID
		}
	}
	if sessionID == "" && normalizeOpts.metadataUserID != "" {
		if parsedUID := ParseMetadataUserID(normalizeOpts.metadataUserID); parsedUID != nil {
			sessionID = parsedUID.SessionID
		}
	}
	if sessionID == "" {
		var fpClientID string
		if fp != nil {
			fpClientID = fp.ClientID
		}
		sessionID = deriveClaudeSessionIDForBody(account.ID, fpClientID, body, clientSessionHeader)
	}
	if c != nil {
		c.Set(claudeOAuthSessionIDKey, sessionID)
	}
	promptID := resolveClaudePromptID(body, sessionID, clientPromptHeader)
	prevReqID := s.getClaudePrevRequestID(ctx, account.ID, sessionID)

	body = s.rewriteClaudeOAuthSystemForModeWithOptions(ctx, body, systemRaw, model, minimalSystem, promptID, prevReqID)
	body, _ = normalizeClaudeOAuthRequestBody(body, model, normalizeOpts)

	// Phase D+E+F: messages cache 策略 + 工具名混淆 + tools[-1] 断点
	// 对齐 Parrot transform_request 里剩余的字段级改写。顺序有语义约束：
	//   1) messages cache：仅在配置开启时清除客户端断点并注入代理断点
	//   2) tool rewrite：最后改 tools[*].name / tool_choice.name 并在 tools[-1]
	//      上打断点；mapping 存入 gin.Context 供响应侧 bytes.Replace 还原。
	body = s.rewriteMessageCacheControlIfEnabled(ctx, body)

	if rw := buildToolNameRewriteFromBody(body); rw != nil {
		body = applyToolNameRewriteToBody(body, rw)
		if c != nil {
			c.Set(toolNameRewriteKey, rw)
		}
	} else {
		body = applyToolsLastCacheBreakpoint(body)
	}

	return body
}

// buildOAuthMetadataUserIDFromBody 是 buildOAuthMetadataUserID 的变体，
// 适用于调用方手上没有 ParsedRequest 的场景（如 OpenAI 协议兼容层）。
//
// 与 buildOAuthMetadataUserID 的唯一区别：
//   - session hash 从 body 本体按同样规则重算，而不是读取 ParsedRequest 缓存值。
//   - 如果 body 里已经存在 metadata.user_id，则返回空（由 ensureClaudeOAuthMetadataUserID
//     自行决定是否覆盖）。
func (s *GatewayService) buildOAuthMetadataUserIDFromBody(
	ctx context.Context,
	account *Account,
	fp *Fingerprint,
	body []byte,
) string {
	return s.buildOAuthMetadataUserIDFromBodyWithSessionHeader(ctx, account, fp, body, "")
}

func (s *GatewayService) buildOAuthMetadataUserIDFromBodyWithSessionHeader(
	ctx context.Context,
	account *Account,
	fp *Fingerprint,
	body []byte,
	clientSessionHeader string,
) string {
	_ = ctx
	if account == nil {
		return ""
	}
	if existing := gjson.GetBytes(body, "metadata.user_id").String(); existing != "" {
		return ""
	}

	userID := strings.TrimSpace(account.GetClaudeUserID())
	if userID == "" && fp != nil {
		userID = fp.ClientID
	}
	if userID == "" {
		userID = generateClientID()
	}

	var clientDiscriminator string
	if fp != nil {
		clientDiscriminator = fp.ClientID
	}
	sessionID := deriveClaudeSessionIDForBody(account.ID, clientDiscriminator, body, clientSessionHeader)

	var uaVersion string
	if fp != nil {
		uaVersion = ExtractCLIVersion(fp.UserAgent)
	}
	if uaVersion == "" {
		uaVersion = claude.EffectiveCLIVersion()
	}
	accountUUID := strings.TrimSpace(account.GetExtraString("account_uuid"))
	return FormatMetadataUserID(userID, accountUUID, sessionID, uaVersion)
}

// buildStableSessionSeed 为伪装路径合成的 metadata.user_id session_id 生成"会话级稳定"种子。
//
// 真实 Claude Code 的 session_id 是进程级随机 UUID，在一段会话内跨请求保持不变。无状态代理
// 无法恢复该值，这里用"会话内不变的锚点"近似：账号 ID + 客户端区分因子 + 首条 user 消息文本。
// 对话在尾部追加 messages 时这三者都不变，因此 generateSessionUUID(seed) 跨轮稳定。
//
// 注意：粘性路由键 GenerateSessionHash 按设计逐轮变化（见其测试），本函数与之独立、互不影响。
// accountID 恒存在，故 seed 永不为空 —— 输出始终是确定性 UUID，而非随机值。
func buildStableSessionSeed(accountID int64, clientDiscriminator, firstUserText string) string {
	var b strings.Builder
	_, _ = b.WriteString(strconv.FormatInt(accountID, 10))
	_, _ = b.WriteString("::")
	_, _ = b.WriteString(clientDiscriminator)
	_, _ = b.WriteString("::")
	_, _ = b.WriteString(firstUserText)
	return b.String()
}

// sessionContextDiscriminator 把请求上下文（客户端 IP / 归一化 UA / API Key ID）拼成
// 一个跨客户端的区分因子，避免不同用户的相同首条消息派生出相同 session_id。
func sessionContextDiscriminator(sc *SessionContext) string {
	if sc == nil {
		return ""
	}
	return sc.ClientIP + ":" + NormalizeSessionUserAgent(sc.UserAgent) + ":" + strconv.FormatInt(sc.APIKeyID, 10)
}

// GenerateSessionUUID creates a deterministic UUID4 from a seed string.
func GenerateSessionUUID(seed string) string {
	return generateSessionUUID(seed)
}

func generateSessionUUID(seed string) string {
	if seed == "" {
		return uuid.NewString()
	}
	hash := sha256.Sum256([]byte(seed))
	bytes := hash[:16]
	bytes[6] = (bytes[6] & 0x0f) | 0x40
	bytes[8] = (bytes[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x",
		bytes[0:4], bytes[4:6], bytes[6:8], bytes[8:10], bytes[10:16])
}

// normalizeSystemParam 将 json.RawMessage 类型的 system 参数转为标准 Go 类型（string / []any / nil），
// 避免 type switch 中 json.RawMessage（底层 []byte）无法匹配 case string / case []any / case nil 的问题。
// 这是 Go 的 typed nil 陷阱：(json.RawMessage, nil) ≠ (nil, nil)。
func normalizeSystemParam(system any) any {
	raw, ok := system.(json.RawMessage)
	if !ok {
		return system
	}
	if len(raw) == 0 {
		return nil
	}
	var parsed any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil
	}
	return parsed
}

// systemIncludesClaudeCodePrompt 检查 system 中是否已包含 Claude Code 提示词
// 使用前缀匹配支持多种变体（标准版、Agent SDK 版等）
func systemIncludesClaudeCodePrompt(system any) bool {
	system = normalizeSystemParam(system)
	switch v := system.(type) {
	case string:
		return hasClaudeCodePrefix(v)
	case []any:
		for _, item := range v {
			if m, ok := item.(map[string]any); ok {
				if text, ok := m["text"].(string); ok && hasClaudeCodePrefix(text) {
					return true
				}
			}
		}
	}
	return false
}

// hasClaudeCodePrefix 检查文本是否以 Claude Code 提示词的特征前缀开头
func hasClaudeCodePrefix(text string) bool {
	for _, prefix := range claudeCodePromptPrefixes {
		if strings.HasPrefix(text, prefix) {
			return true
		}
	}
	return false
}

// injectClaudeCodePrompt 在 system 开头注入 Claude Code 提示词
// 处理 null、字符串、数组三种格式
func injectClaudeCodePrompt(body []byte, system any) []byte {
	system = normalizeSystemParam(system)
	claudeCodeBlock, err := marshalAnthropicSystemTextBlock(claudeCodeSystemPrompt, true)
	if err != nil {
		logger.LegacyPrintf("service.gateway", "Warning: failed to build Claude Code prompt block: %v", err)
		return body
	}
	// Opencode plugin applies an extra safeguard: it not only prepends the Claude Code
	// banner, it also prefixes the next system instruction with the same banner plus
	// a blank line. This helps when upstream concatenates system instructions.
	claudeCodePrefix := strings.TrimSpace(claudeCodeSystemPrompt)

	var items [][]byte

	switch v := system.(type) {
	case nil:
		items = [][]byte{claudeCodeBlock}
	case string:
		// Be tolerant of older/newer clients that may differ only by trailing whitespace/newlines.
		if strings.TrimSpace(v) == "" || strings.TrimSpace(v) == strings.TrimSpace(claudeCodeSystemPrompt) {
			items = [][]byte{claudeCodeBlock}
		} else {
			// Mirror opencode behavior: keep the banner as a separate system entry,
			// but also prefix the next system text with the banner.
			merged := v
			if !strings.HasPrefix(v, claudeCodePrefix) {
				merged = claudeCodePrefix + "\n\n" + v
			}
			nextBlock, buildErr := marshalAnthropicSystemTextBlock(merged, false)
			if buildErr != nil {
				logger.LegacyPrintf("service.gateway", "Warning: failed to build prefixed Claude Code system block: %v", buildErr)
				return body
			}
			items = [][]byte{claudeCodeBlock, nextBlock}
		}
	case []any:
		items = make([][]byte, 0, len(v)+1)
		items = append(items, claudeCodeBlock)
		prefixedNext := false
		systemResult := gjson.GetBytes(body, "system")
		if systemResult.IsArray() {
			systemResult.ForEach(func(_, item gjson.Result) bool {
				textResult := item.Get("text")
				if textResult.Exists() && textResult.Type == gjson.String &&
					strings.TrimSpace(textResult.String()) == strings.TrimSpace(claudeCodeSystemPrompt) {
					return true
				}

				raw := []byte(item.Raw)
				// Prefix the first subsequent text system block once.
				if !prefixedNext && item.Get("type").String() == "text" && textResult.Exists() && textResult.Type == gjson.String {
					text := textResult.String()
					if strings.TrimSpace(text) != "" && !strings.HasPrefix(text, claudeCodePrefix) {
						next, setErr := sjson.SetBytes(raw, "text", claudeCodePrefix+"\n\n"+text)
						if setErr == nil {
							raw = next
							prefixedNext = true
						}
					}
				}
				items = append(items, raw)
				return true
			})
		} else {
			for _, item := range v {
				m, ok := item.(map[string]any)
				if !ok {
					raw, marshalErr := json.Marshal(item)
					if marshalErr == nil {
						items = append(items, raw)
					}
					continue
				}
				if text, ok := m["text"].(string); ok && strings.TrimSpace(text) == strings.TrimSpace(claudeCodeSystemPrompt) {
					continue
				}
				if !prefixedNext {
					if blockType, _ := m["type"].(string); blockType == "text" {
						if text, ok := m["text"].(string); ok && strings.TrimSpace(text) != "" && !strings.HasPrefix(text, claudeCodePrefix) {
							m["text"] = claudeCodePrefix + "\n\n" + text
							prefixedNext = true
						}
					}
				}
				raw, marshalErr := json.Marshal(m)
				if marshalErr == nil {
					items = append(items, raw)
				}
			}
		}
	default:
		items = [][]byte{claudeCodeBlock}
	}

	result, ok := setJSONRawBytes(body, "system", buildJSONArrayRaw(items))
	if !ok {
		logger.LegacyPrintf("service.gateway", "Warning: failed to inject Claude Code prompt")
		return body
	}
	return result
}

// rewriteSystemForNonClaudeCode retains the legacy configured-block and instruction-migration behavior.
func rewriteSystemForNonClaudeCode(body []byte, system any) []byte {
	return rewriteSystemForNonClaudeCodeWithPromptBlocks(body, system, "", "", "")
}

func rewriteSystemForNonClaudeCodeWithPrompt(body []byte, system any, expansionPrompt string) []byte {
	return rewriteSystemForNonClaudeCodeWithPromptBlocks(body, system, "", expansionPrompt, "")
}

type claudeOAuthSystemPromptBlockConfig struct {
	Enabled      *bool           `json:"enabled,omitempty"`
	Type         string          `json:"type,omitempty"`
	Text         string          `json:"text,omitempty"`
	CacheControl json.RawMessage `json:"cache_control,omitempty"`
}

type claudeOAuthSystemPromptBlocksEnvelope struct {
	Blocks []claudeOAuthSystemPromptBlockConfig `json:"blocks"`
}

func defaultClaudeOAuthExpansionPrompt(expansionPrompt string) string {
	expansionPrompt = strings.TrimSpace(expansionPrompt)
	if expansionPrompt == "" {
		return claudeCodeSystemPromptExpansion
	}
	return expansionPrompt
}

func parseClaudeOAuthSystemPromptBlocksConfig(raw string) ([]claudeOAuthSystemPromptBlockConfig, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	if strings.HasPrefix(raw, "[") {
		var blocks []claudeOAuthSystemPromptBlockConfig
		if err := json.Unmarshal([]byte(raw), &blocks); err != nil {
			return nil, err
		}
		return blocks, nil
	}
	var envelope claudeOAuthSystemPromptBlocksEnvelope
	if err := json.Unmarshal([]byte(raw), &envelope); err != nil {
		return nil, err
	}
	return envelope.Blocks, nil
}

func decodeClaudeOAuthSystemPromptCacheControl(raw json.RawMessage) (any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || bytes.Equal(trimmed, []byte("false")) {
		return nil, nil
	}
	if bytes.Equal(trimmed, []byte("true")) {
		return map[string]string{
			"type": "ephemeral",
			"ttl":  claude.DefaultCacheControlTTL,
		}, nil
	}
	var value any
	if err := json.Unmarshal(trimmed, &value); err != nil {
		return nil, err
	}
	if _, ok := value.(map[string]any); !ok {
		return nil, fmt.Errorf("cache_control must be boolean, null, or object")
	}
	return value, nil
}

func expandClaudeOAuthSystemPromptTextTemplate(body []byte, text string, expansionPrompt string) (string, error) {
	return expandClaudeOAuthSystemPromptTextTemplateWithOptions(body, text, expansionPrompt, "", "")
}

func expandClaudeOAuthSystemPromptTextTemplateWithPromptID(body []byte, text string, expansionPrompt string, promptID string) (string, error) {
	return expandClaudeOAuthSystemPromptTextTemplateWithOptions(body, text, expansionPrompt, promptID, "")
}

func expandClaudeOAuthSystemPromptTextTemplateWithOptions(body []byte, text string, expansionPrompt string, promptID string, prevReqID string) (string, error) {
	if text == "" {
		return "", nil
	}
	expansionPrompt = defaultClaudeOAuthExpansionPrompt(expansionPrompt)
	// 同一次展开内只取一次版本号，billing attribution / 指纹 / 占位符三处共用，
	// 避免运行期版本翻转瞬间取到不同值。
	cliVersion := claude.EffectiveCLIVersion()
	billingText, err := buildBillingAttributionTextWithOptions(body, cliVersion, promptID, prevReqID)
	if err != nil {
		return "", err
	}
	fp := computeClaudeCodeFingerprint(body, cliVersion)
	replacer := strings.NewReplacer(
		"{billing_header}", billingText,
		"{cc_version}", cliVersion,
		"{fp}", fp,
		"{claude_code_system_prompt}", claudeCodeSystemPrompt,
		"{claude_code_expansion_prompt}", expansionPrompt,
	)
	return replacer.Replace(text), nil
}

func defaultClaudeOAuthSystemPromptBlockConfig() []claudeOAuthSystemPromptBlockConfig {
	enabled := true
	return []claudeOAuthSystemPromptBlockConfig{
		{
			Enabled: &enabled,
			Type:    "text",
			Text:    "{billing_header}",
		},
		{
			Enabled: &enabled,
			Type:    "text",
			Text:    "{claude_code_system_prompt}",
		},
		{
			Enabled: &enabled,
			Type:    "text",
			Text:    "{claude_code_expansion_prompt}",
			CacheControl: json.RawMessage(
				fmt.Sprintf(`{"type":"ephemeral","ttl":%q}`, claude.DefaultCacheControlTTL),
			),
		},
	}
}

func buildClaudeOAuthSystemPromptBlocksJSON(body []byte, model, expansionPrompt, blocksConfig string) ([][]byte, error) {
	return buildClaudeOAuthSystemPromptBlocksJSONWithOptions(body, model, expansionPrompt, blocksConfig, "", "")
}

func buildClaudeOAuthSystemPromptBlocksJSONWithPromptID(body []byte, model, expansionPrompt, blocksConfig, promptID string) ([][]byte, error) {
	return buildClaudeOAuthSystemPromptBlocksJSONWithOptions(body, model, expansionPrompt, blocksConfig, promptID, "")
}

func buildClaudeOAuthSystemPromptBlocksJSONWithOptions(body []byte, model, expansionPrompt, blocksConfig, promptID, prevReqID string) ([][]byte, error) {
	blocks, err := parseClaudeOAuthSystemPromptBlocksConfig(blocksConfig)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(blocksConfig) == "" {
		blocks = defaultClaudeOAuthSystemPromptBlockConfig()
	}

	isContinuation := isClaudeThreadContinuation(body)
	items := make([][]byte, 0, len(blocks))
	for i, block := range blocks {
		if block.Enabled != nil && !*block.Enabled {
			continue
		}
		blockType := strings.TrimSpace(block.Type)
		if blockType == "" {
			blockType = "text"
		}
		if blockType != "text" {
			return nil, fmt.Errorf("system block %d type %q is not supported", i, block.Type)
		}
		trimmedText := strings.TrimSpace(block.Text)
		if isContinuation && (trimmedText == "{claude_code_system_prompt}" || trimmedText == "{claude_code_expansion_prompt}") {
			continue
		}
		text, err := expandClaudeOAuthSystemPromptTextTemplateWithOptions(body, block.Text, expansionPrompt, promptID, prevReqID)
		if err != nil {
			return nil, err
		}
		// Fable omits the built-in expansion. Preserve administrator-defined
		// instructions, their order, and their individual cache settings.
		if strings.TrimSpace(text) == "" || (isAnthropicFableModel(model) && strings.TrimSpace(text) == claudeCodeSystemPromptExpansion) {
			continue
		}
		cacheControl, err := decodeClaudeOAuthSystemPromptCacheControl(block.CacheControl)
		if err != nil {
			return nil, fmt.Errorf("system block %d cache_control: %w", i, err)
		}
		raw, err := marshalAnthropicSystemTextBlockWithCacheControl(text, cacheControl)
		if err != nil {
			return nil, err
		}
		items = append(items, raw)
	}
	return items, nil
}

func ValidateClaudeOAuthSystemPromptBlocksConfig(raw string) error {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	blocks, err := parseClaudeOAuthSystemPromptBlocksConfig(raw)
	if err != nil {
		return infraerrors.BadRequest("INVALID_CLAUDE_OAUTH_SYSTEM_PROMPT_BLOCKS", "claude oauth system prompt blocks must be valid JSON")
	}
	for i, block := range blocks {
		blockType := strings.TrimSpace(block.Type)
		if blockType == "" {
			blockType = "text"
		}
		if blockType != "text" {
			return infraerrors.BadRequest("INVALID_CLAUDE_OAUTH_SYSTEM_PROMPT_BLOCKS", fmt.Sprintf("system block %d type must be text", i))
		}
		if _, err := decodeClaudeOAuthSystemPromptCacheControl(block.CacheControl); err != nil {
			return infraerrors.BadRequest("INVALID_CLAUDE_OAUTH_SYSTEM_PROMPT_BLOCKS", fmt.Sprintf("system block %d cache_control is invalid", i))
		}
	}
	return nil
}

type migratedSystemBlock struct {
	text         string
	cacheControl any
}

func extractSystemBlocksForMigration(system any) []migratedSystemBlock {
	switch v := system.(type) {
	case string:
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			return nil
		}
		return []migratedSystemBlock{{text: trimmed}}
	case []any:
		blocks := make([]migratedSystemBlock, 0, len(v))
		for _, item := range v {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			text, ok := m["text"].(string)
			if !ok || strings.TrimSpace(text) == "" {
				continue
			}
			var cacheControl any
			if cc, exists := m["cache_control"]; exists && cc != nil {
				cacheControl = cc
			}
			blocks = append(blocks, migratedSystemBlock{
				text:         text,
				cacheControl: cacheControl,
			})
		}
		return blocks
	default:
		return nil
	}
}

const maxDirectOAuthSystemAppendChars = 4096

var thirdPartyAgentSystemMarkers = []string{
	"x-anthropic-billing-header",
	"openclaw",
	"opencode",
	"cline",
	"roo code",
	"roocode",
	"kilo code",
	"kilocode",
	"cursor",
	"windsurf",
	"aider",
	"continue.dev",
}

// shouldKeepClientSystemInSystemArray reports whether custom client system blocks
// can be safely appended to the outbound system[] array after the Claude Code
// blocks instead of being demoted to synthetic user/assistant messages.
//
// Keeping clean, uncached system instructions in system[] preserves true
// system-over-user instruction hierarchy (required by Claude 5.5 models).
// Cached requests always take the separate-turn messages migration path so
// sliding/appended system cache breakpoints stay prefix-compatible across turns,
// and known third-party coding-agent prompts still migrate to messages.
func shouldKeepClientSystemInSystemArray(body []byte, blocks []migratedSystemBlock) bool {
	if len(blocks) == 0 {
		return false
	}
	if bytes.Contains(body, cacheControlKeyBytes) {
		return false
	}
	totalLen := 0
	for _, b := range blocks {
		if b.cacheControl != nil {
			return false
		}
		totalLen += len(b.text)
		if totalLen > maxDirectOAuthSystemAppendChars {
			return false
		}
		lower := strings.ToLower(b.text)
		for _, marker := range thirdPartyAgentSystemMarkers {
			if strings.Contains(lower, marker) {
				return false
			}
		}
	}
	return true
}

func rewriteSystemForNonClaudeCodeWithPromptBlocks(body []byte, system any, model, expansionPrompt, blocksConfig string) []byte {
	return rewriteSystemForNonClaudeCodeWithPromptBlocksAndOptions(body, system, model, expansionPrompt, blocksConfig, "", "")
}

func rewriteSystemForNonClaudeCodeWithPromptBlocksAndPromptID(body []byte, system any, model, expansionPrompt, blocksConfig, promptID string) []byte {
	return rewriteSystemForNonClaudeCodeWithPromptBlocksAndOptions(body, system, model, expansionPrompt, blocksConfig, promptID, "")
}

func rewriteSystemForNonClaudeCodeWithPromptBlocksAndOptions(body []byte, system any, model, expansionPrompt, blocksConfig, promptID, prevReqID string) []byte {
	system = normalizeSystemParam(system)
	expansionPrompt = defaultClaudeOAuthExpansionPrompt(expansionPrompt)

	// 1. 提取原始 system prompt 各块及其各自的缓存断点（保留块边界以维护 prompt cache 前缀命中）
	migratedBlocks := extractSystemBlocksForMigration(system)

	// 2. 构造 system 数组，对齐真实 Claude Code CLI 的 3-block 形态：
	//    [0] billing attribution block（cc_version={cliVer}.{fp}; cc_entrypoint=cli; ...）
	//    [1] "You are Claude Code..." 身份前缀 block（默认不带 cache_control；thread continue 续写轮省略）
	//    [2] 工具无关的通用提示词扩充 block（带 cache_control 作为稳定缓存断点；thread continue 续写轮省略）
	systemBlocks, blockErr := buildClaudeOAuthSystemPromptBlocksJSONWithOptions(body, model, expansionPrompt, blocksConfig, promptID, prevReqID)
	if blockErr != nil {
		logger.LegacyPrintf("service.gateway", "Warning: failed to build configured Claude OAuth system blocks: %v", blockErr)
		systemBlocks, blockErr = buildClaudeOAuthSystemPromptBlocksJSONWithOptions(body, model, expansionPrompt, "", promptID, prevReqID)
	}
	if blockErr != nil {
		logger.LegacyPrintf("service.gateway", "Warning: failed to build default Claude OAuth system blocks: %v", blockErr)
		return body
	}

	if len(systemBlocks) == 0 {
		return body
	}

	ccPromptTrimmed := strings.TrimSpace(claudeCodeSystemPrompt)
	shouldMigrate := false
	if len(migratedBlocks) > 0 {
		firstTrimmed := strings.TrimSpace(migratedBlocks[0].text)
		skipMigration := (len(migratedBlocks) == 1 && firstTrimmed == ccPromptTrimmed) || hasClaudeCodePrefix(firstTrimmed)
		if !skipMigration {
			if shouldKeepClientSystemInSystemArray(body, migratedBlocks) {
				appended := make([][]byte, 0, len(migratedBlocks))
				for _, b := range migratedBlocks {
					rawBlock, marshalErr := marshalAnthropicSystemTextBlockWithCacheControl(sanitizeSystemText(b.text), nil)
					if marshalErr != nil {
						logger.LegacyPrintf("service.gateway", "Warning: failed to marshal appended client system block: %v", marshalErr)
						shouldMigrate = true
						break
					}
					appended = append(appended, rawBlock)
				}
				if !shouldMigrate {
					systemBlocks = append(systemBlocks, appended...)
				}
			} else {
				shouldMigrate = true
			}
		}
	}

	out, ok := setJSONRawBytes(body, "system", buildJSONArrayRaw(systemBlocks))
	if !ok {
		logger.LegacyPrintf("service.gateway", "Warning: failed to set Claude Code system prompt")
		return body
	}

	// 3. 将需要迁移的原始 system prompt 逐块映射为独立的 user/assistant 消息对注入到 messages 开头。
	//    每个原始 system 块独占一轮单块 user 消息，避免多块拼入同一 messages[0].content 时
	//    改变首块末尾的 turn/block 边界 token（导致 moved / keep_old 断点全部 cache miss）。
	if shouldMigrate {
		items := make([][]byte, 0, len(migratedBlocks)*2+4)
		for i, b := range migratedBlocks {
			text := b.text
			ackText := "Understood."
			if i == 0 {
				text = "[System Instructions]\n" + text
				ackText = "Understood. I will follow these instructions."
			}
			block := map[string]any{
				"type": "text",
				"text": text,
			}
			if b.cacheControl != nil {
				block["cache_control"] = b.cacheControl
			}
			instrMsg, err1 := json.Marshal(map[string]any{
				"role":    "user",
				"content": []map[string]any{block},
			})
			ackMsg, err2 := json.Marshal(map[string]any{
				"role": "assistant",
				"content": []map[string]any{
					{"type": "text", "text": ackText},
				},
			})
			if err1 != nil || err2 != nil {
				logger.LegacyPrintf("service.gateway", "Warning: failed to marshal system-to-messages injection")
				return out
			}
			items = append(items, instrMsg, ackMsg)
		}

		// 重建 messages 数组：[...migratedPairs, ...originalMessages]
		messagesResult := gjson.GetBytes(out, "messages")
		if messagesResult.IsArray() {
			messagesResult.ForEach(func(_, msg gjson.Result) bool {
				items = append(items, []byte(msg.Raw))
				return true
			})
		}

		if next, setOk := setJSONRawBytes(out, "messages", buildJSONArrayRaw(items)); setOk {
			out = next
		}
	}

	return out
}

func rewriteMinimalClaudeOAuthSystem(body []byte, system any, model string) []byte {
	return rewriteMinimalClaudeOAuthSystemWithOptions(body, system, model, "", "")
}

func rewriteMinimalClaudeOAuthSystemWithPromptID(body []byte, system any, model, promptID string) []byte {
	return rewriteMinimalClaudeOAuthSystemWithOptions(body, system, model, promptID, "")
}

func rewriteMinimalClaudeOAuthSystemWithOptions(body []byte, system any, model, promptID, prevReqID string) []byte {
	return rewriteMinimalClaudeOAuthSystemInternal(body, system, model, promptID, prevReqID, true, true)
}

func rewriteMinimalClaudeOAuthSystemForCountTokens(body []byte, system any, model string) []byte {
	// The count endpoint includes the proxy's billing-attribution text even though
	// generation usage excludes it. Omit our own billing block at construction time;
	// never scan or remove caller-provided system blocks with similar text.
	return rewriteMinimalClaudeOAuthSystemInternal(body, system, model, "", "", false, true)
}

// rewriteMinimalClaudeOAuthSystemInternal 按真实 Claude CLI 2.1.333+ 规范构造 MICRO system 数组：
//   - 顺序固定为 [billing, identity, ...客户端原块...]（count_tokens 跳过网关自建 billing 块，
//     保持与 /v1/messages 计费口径对齐）；
//   - 幂等保护：若客户端已携带真实 billing 块（含 cc_version= 或 cc_entrypoint=）则原样保留在 system[0]，
//     若前 3 块内已含 CLI/Agent SDK 身份前缀则不重复注入 identity；
//   - 空白防御：纯空白字符串 system（如 " "）不包装成空 text block，避免上游 400；
//   - message-threads 续写（thread.type == "continue"）：不注入 identity 块，且 billing 块省略 turn indices。
func rewriteMinimalClaudeOAuthSystemInternal(body []byte, system any, model, promptID, prevReqID string, includeBilling, includeIdentity bool) []byte {
	_ = model
	original := gjson.GetBytes(body, "system")
	bodyHasSystem := original.Exists()
	if !bodyHasSystem && system != nil {
		raw, marshalErr := json.Marshal(normalizeSystemParam(system))
		if marshalErr != nil {
			return body
		}
		original = gjson.ParseBytes(raw)
	}

	var clientBlocks [][]byte
	if original.IsArray() {
		original.ForEach(func(_, item gjson.Result) bool {
			clientBlocks = append(clientBlocks, []byte(item.Raw))
			return true
		})
	} else if original.Type == gjson.String && strings.TrimSpace(original.String()) != "" {
		block, marshalErr := marshalAnthropicSystemTextBlockWithCacheControl(original.String(), nil)
		if marshalErr != nil {
			return body
		}
		clientBlocks = append(clientBlocks, block)
	}

	clientHasBilling := len(clientBlocks) > 0 && isRealClaudeBillingHeaderText(gjson.GetBytes(clientBlocks[0], "text").String())
	clientHasIdentity := hasClaudeCodeIdentityInFirstBlocks(clientBlocks, 3)
	isContinuation := isClaudeThreadContinuation(body)

	needBilling := includeBilling && !clientHasBilling
	needIdentity := includeIdentity && !clientHasIdentity && !isContinuation

	if !needBilling && !needIdentity {
		// 客户端自带完整块（例如经中转丢失 UA 的真 Claude Code / Agent SDK 流量）：
		// 仅当 body 自身已含数组形式的 system（或完全无 system 且无额外块）时零改写返回；
		// 若 system 是通过独立参数传入或为纯空白字符串，则仍需写回规范化的 system 数组。
		if (bodyHasSystem && original.IsArray()) || (!bodyHasSystem && len(clientBlocks) == 0) {
			return body
		}
		if len(clientBlocks) == 0 {
			// 纯空白字符串 system：在 continue 续写且不注 billing 时不能保留空白串。
			out, ok := setJSONRawBytes(body, "system", []byte("[]"))
			if !ok {
				return body
			}
			return out
		}
		out, ok := setJSONRawBytes(body, "system", buildJSONArrayRaw(clientBlocks))
		if !ok {
			return body
		}
		return out
	}

	var billingBlock []byte
	if needBilling {
		billingText, err := buildBillingAttributionTextWithOptions(body, claude.EffectiveCLIVersion(), promptID, prevReqID)
		if err != nil {
			return body
		}
		billingBlock, err = marshalAnthropicSystemTextBlockWithCacheControl(billingText, nil)
		if err != nil {
			return body
		}
	}

	var identityBlock []byte
	if needIdentity {
		var err error
		identityBlock, err = marshalAnthropicSystemTextBlockWithCacheControl(claudeCodeSystemPrompt, nil)
		if err != nil {
			return body
		}
	}

	outBlocks := make([][]byte, 0, len(clientBlocks)+2)
	if clientHasBilling {
		// 客户端自带 billing 块必须稳居 system[0]，身份块插在 system[1]
		outBlocks = append(outBlocks, clientBlocks[0])
		if needIdentity {
			outBlocks = append(outBlocks, identityBlock)
		}
		outBlocks = append(outBlocks, clientBlocks[1:]...)
	} else {
		if needBilling {
			outBlocks = append(outBlocks, billingBlock)
		}
		if needIdentity {
			outBlocks = append(outBlocks, identityBlock)
		}
		outBlocks = append(outBlocks, clientBlocks...)
	}

	out, ok := setJSONRawBytes(body, "system", buildJSONArrayRaw(outBlocks))
	if !ok {
		return body
	}
	return out
}

type cacheControlPath struct {
	path string
	log  string
}

func collectCacheControlPaths(body []byte) (invalidThinking []cacheControlPath, messagePaths []string, toolPaths []string, systemPaths []string) {
	// Borrow only during this synchronous scan. Returned paths/logs own their
	// strings; no result may retain the request body after this function returns.
	view := openAIWSPayloadStringView(body)
	system := gjson.Get(view, "system")
	if system.IsArray() {
		sysIndex := 0
		system.ForEach(func(_, item gjson.Result) bool {
			if item.Get("cache_control").Exists() {
				path := fmt.Sprintf("system.%d.cache_control", sysIndex)
				if item.Get("type").String() == "thinking" {
					invalidThinking = append(invalidThinking, cacheControlPath{
						path: path,
						log:  "[Warning] Removed illegal cache_control from thinking block in system",
					})
				} else {
					systemPaths = append(systemPaths, path)
				}
			}
			sysIndex++
			return true
		})
	}

	messages := gjson.Get(view, "messages")
	if messages.IsArray() {
		msgIndex := 0
		messages.ForEach(func(_, msg gjson.Result) bool {
			content := msg.Get("content")
			if content.IsArray() {
				contentIndex := 0
				content.ForEach(func(_, item gjson.Result) bool {
					if item.Get("cache_control").Exists() {
						path := fmt.Sprintf("messages.%d.content.%d.cache_control", msgIndex, contentIndex)
						if item.Get("type").String() == "thinking" {
							invalidThinking = append(invalidThinking, cacheControlPath{
								path: path,
								log:  fmt.Sprintf("[Warning] Removed illegal cache_control from thinking block in messages[%d].content[%d]", msgIndex, contentIndex),
							})
						} else {
							messagePaths = append(messagePaths, path)
						}
					}
					contentIndex++
					return true
				})
			}
			msgIndex++
			return true
		})
	}

	tools := gjson.Get(view, "tools")
	if tools.IsArray() {
		toolIndex := 0
		tools.ForEach(func(_, tool gjson.Result) bool {
			if tool.Get("cache_control").Exists() {
				toolPaths = append(toolPaths, fmt.Sprintf("tools.%d.cache_control", toolIndex))
			}
			toolIndex++
			return true
		})
	}

	return invalidThinking, messagePaths, toolPaths, systemPaths
}

var (
	cacheControlKeyBytes   = []byte(`"cache_control"`)
	thinkingBlockTypeBytes = []byte(`"thinking"`)
	cacheTTL1hJSONBytes    = []byte(`"1h"`)
	jsonUnicodeEscapeBytes = []byte(`\u`)
)

// enforceCacheControlLimit 让出站 cache_control 满足上游约束：
// 先执行块数量限制，再修正 TTL 顺序。
//
// 大多数请求的 cache_control 块不超过 4 个、没有 thinking 块、也没有 1h TTL，
// 此时两步都是 no-op。用字节级预检查跳过两次 collectCacheControlPaths 遍历。
// 预检查只会多算（把请求送回原路径），不会漏判；含 \u 转义的 body 可能把
// 键名或值写成转义形式，字节匹配看不到，因此直接走原路径。
func enforceCacheControlLimit(body []byte) []byte {
	if len(body) == 0 {
		return body
	}
	if bytes.Contains(body, jsonUnicodeEscapeBytes) {
		return normalizeCacheControlTTLOrder(enforceCacheControlBlockLimit(body))
	}
	if !bytes.Contains(body, cacheControlKeyBytes) {
		return body
	}
	if bytes.Count(body, cacheControlKeyBytes) <= maxCacheControlBlocks &&
		!bytes.Contains(body, thinkingBlockTypeBytes) {
		if !bytes.Contains(body, cacheTTL1hJSONBytes) {
			return body
		}
		return normalizeCacheControlTTLOrder(body)
	}
	out := enforceCacheControlBlockLimit(body)
	// Escaped bodies returned earlier, so a missing "1h" literal here is exact:
	// the TTL walk would find no 1h breakpoint and rewrite nothing, yet it still
	// costs a full collectCacheControlPaths pass over the body. Deletions above
	// only remove cache_control keys, so they cannot introduce a 1h breakpoint.
	if !bytes.Contains(body, cacheTTL1hJSONBytes) {
		return out
	}
	return normalizeCacheControlTTLOrder(out)
}

// enforceCacheControlBlockLimit 强制执行 cache_control 块数量限制（最多 4 个）
// 超限时优先移除工具断点，再移除 messages 断点，最后才移除 system 断点。
func enforceCacheControlBlockLimit(body []byte) []byte {
	if len(body) == 0 {
		return body
	}

	invalidThinking, messagePaths, toolPaths, systemPaths := collectCacheControlPaths(body)
	out := body
	modified := false

	// 先清理 thinking 块中的非法 cache_control（thinking 块不支持该字段）
	for _, item := range invalidThinking {
		if !gjson.GetBytes(out, item.path).Exists() {
			continue
		}
		next, ok := deleteJSONPathBytes(out, item.path)
		if !ok {
			continue
		}
		out = next
		modified = true
		logger.LegacyPrintf("service.gateway", "%s", item.log)
	}

	count := len(messagePaths) + len(toolPaths) + len(systemPaths)
	if count <= maxCacheControlBlocks {
		if modified {
			return out
		}
		return body
	}

	// 超限：优先从 tools 中移除，再从 messages 中移除，最后才从 system 中移除。
	remaining := count - maxCacheControlBlocks
	for i := len(toolPaths) - 1; i >= 0 && remaining > 0; i-- {
		path := toolPaths[i]
		if !gjson.GetBytes(out, path).Exists() {
			continue
		}
		next, ok := deleteJSONPathBytes(out, path)
		if !ok {
			continue
		}
		out = next
		modified = true
		remaining--
	}

	for _, path := range messagePaths {
		if remaining <= 0 {
			break
		}
		if !gjson.GetBytes(out, path).Exists() {
			continue
		}
		next, ok := deleteJSONPathBytes(out, path)
		if !ok {
			continue
		}
		out = next
		modified = true
		remaining--
	}

	for i := len(systemPaths) - 1; i >= 0 && remaining > 0; i-- {
		path := systemPaths[i]
		if !gjson.GetBytes(out, path).Exists() {
			continue
		}
		next, ok := deleteJSONPathBytes(out, path)
		if !ok {
			continue
		}
		out = next
		modified = true
		remaining--
	}

	if modified {
		return out
	}
	return body
}

// normalizeCacheControlTTLOrder raises earlier ephemeral breakpoints to 1h when
// a later breakpoint uses 1h. Anthropic processes tools, system, then messages,
// and rejects a ttl=1h breakpoint that follows a 5m one; an omitted ttl means 5m.
// The mimic path adds its own 5m breakpoints to tools and system, so a client
// 1h breakpoint in messages would otherwise turn a valid request into a 400.
//
// Raising keeps the client's choice. Tokens before a 1h breakpoint are already
// written at the 1h rate, so the earlier breakpoints add no cache write cost.
// Requests with a valid order are returned unchanged.
func normalizeCacheControlTTLOrder(body []byte) []byte {
	_, messagePaths, toolPaths, systemPaths := collectCacheControlPaths(body)
	paths := make([]string, 0, len(toolPaths)+len(systemPaths)+len(messagePaths)+1)
	paths = append(paths, toolPaths...)
	paths = append(paths, systemPaths...)
	paths = append(paths, messagePaths...)
	// A top-level cache_control applies to the last cacheable block.
	if gjson.GetBytes(body, "cache_control").Exists() {
		paths = append(paths, "cache_control")
	}

	last1h := -1
	for i, path := range paths {
		if gjson.GetBytes(body, path+".ttl").String() == cacheTTLTarget1h {
			last1h = i
		}
	}

	out := body
	for _, path := range paths[:last1h+1] {
		cc := gjson.GetBytes(out, path)
		if cc.Get("type").String() != "ephemeral" || cc.Get("ttl").String() == cacheTTLTarget1h {
			continue
		}
		if next, err := sjson.SetBytes(out, path+".ttl", cacheTTLTarget1h); err == nil {
			out = next
		}
	}
	return out
}

// injectAnthropicCacheControlTTL1h 将已有 ephemeral cache_control 块的 ttl 强制写为 1h。
// 仅修改已经存在的 cache_control，不新增缓存断点。
//
// Claude Code compaction requests are written at 5m instead: the conversation is
// replaced by the summary afterwards, so nothing reads the extra tokens again,
// and a 5m breakpoint still reads the prefix the main thread wrote at 1h.
func injectAnthropicCacheControlTTL1h(body []byte) []byte {
	if isClaudeCodeCompactionRequest(body) {
		return forceEphemeralCacheControlTTL(body, cacheTTLTarget5m)
	}
	return forceEphemeralCacheControlTTL(body, cacheTTLTarget1h)
}

// claudeCodeCompactPreamble opens the compact prompt of Claude Code 2.1.282 in
// its full, partial-from and partial-up-to variants, and no other prompt it sends.
const claudeCodeCompactPreamble = "CRITICAL: Respond with TEXT ONLY. Do NOT call any tools.\n\n"

// isClaudeCodeCompactionRequest reports whether the last user message is a compact
// prompt. When auto-compaction fires during a tool loop the prompt arrives as a text
// block merged into the user message that carries the tool_result.
func isClaudeCodeCompactionRequest(body []byte) bool {
	return claudeLastUserTextHasPrefix(body, claudeCodeCompactPreamble)
}

// claudeLastUserTextHasPrefix reports whether a text block (or the string content) of
// the last user message starts with any of prefixes.
func claudeLastUserTextHasPrefix(body []byte, prefixes ...string) bool {
	hasPrefix := func(s string) bool {
		for _, p := range prefixes {
			if strings.HasPrefix(s, p) {
				return true
			}
		}
		return false
	}
	var last gjson.Result
	gjson.GetBytes(body, "messages").ForEach(func(_, msg gjson.Result) bool {
		if msg.Get("role").String() == "user" {
			last = msg.Get("content")
		}
		return true
	})
	if last.Type == gjson.String {
		return hasPrefix(last.Str)
	}
	found := false
	last.ForEach(func(_, block gjson.Result) bool {
		found = block.Get("type").String() == "text" && hasPrefix(block.Get("text").String())
		return !found
	})
	return found
}

func forceEphemeralCacheControlTTL(body []byte, ttl string) []byte {
	if len(body) == 0 || ttl == "" {
		return body
	}
	out := body
	var paths []string
	addPath := func(path string, value gjson.Result) {
		cc := value.Get("cache_control")
		if !cc.Exists() || cc.Get("type").String() != "ephemeral" {
			return
		}
		if cc.Get("ttl").String() == ttl {
			return
		}
		paths = append(paths, path+".cache_control.ttl")
	}

	if topCC := gjson.GetBytes(body, "cache_control"); topCC.Exists() && topCC.Get("type").String() == "ephemeral" && topCC.Get("ttl").String() != ttl {
		paths = append(paths, "cache_control.ttl")
	}

	system := gjson.GetBytes(body, "system")
	if system.IsArray() {
		idx := -1
		system.ForEach(func(_, block gjson.Result) bool {
			idx++
			addPath(fmt.Sprintf("system.%d", idx), block)
			return true
		})
	}

	messages := gjson.GetBytes(body, "messages")
	if messages.IsArray() {
		msgIdx := -1
		messages.ForEach(func(_, msg gjson.Result) bool {
			msgIdx++
			content := msg.Get("content")
			if !content.IsArray() {
				return true
			}
			contentIdx := -1
			content.ForEach(func(_, block gjson.Result) bool {
				contentIdx++
				// Signed history is opaque, including any cache metadata.
				switch block.Get("type").Str {
				case "thinking", "redacted_thinking":
					return true
				}
				addPath(fmt.Sprintf("messages.%d.content.%d", msgIdx, contentIdx), block)
				return true
			})
			return true
		})
	}

	tools := gjson.GetBytes(body, "tools")
	if tools.IsArray() {
		idx := -1
		tools.ForEach(func(_, tool gjson.Result) bool {
			idx++
			addPath(fmt.Sprintf("tools.%d", idx), tool)
			return true
		})
	}

	for _, path := range paths {
		if next, err := sjson.SetBytes(out, path, ttl); err == nil {
			out = next
		}
	}
	return out
}

func (s *GatewayService) shouldInjectAnthropicCacheTTL1h(ctx context.Context, account *Account) bool {
	if preserveAnthropicClientSemantics(ctx) || account == nil || !account.IsAnthropicOAuthOrSetupToken() || s == nil || s.settingService == nil {
		return false
	}
	return s.settingService.IsAnthropicCacheTTL1hInjectionEnabled(ctx)
}

// shouldNormalizeClientDateline reports whether the request body's client
// dateline should be normalized before forwarding to Anthropic. The switch is
// scoped to Anthropic OAuth/SetupToken accounts only; API-Key accounts and
// non-Anthropic platforms bypass this step entirely.
func (s *GatewayService) shouldNormalizeClientDateline(ctx context.Context, account *Account) bool {
	if preserveAnthropicClientSemantics(ctx) || account == nil || !account.IsAnthropicOAuthOrSetupToken() || s == nil || s.settingService == nil {
		return false
	}
	return s.settingService.IsClientDatelineNormalizationEnabled(ctx)
}

// normalizeClientDatelineIfEnabled applies dateline normalization to body when
// the switch is on and the account qualifies. Returns (nextBody, true) only
// when the body actually changed; otherwise returns (nil, false) so callers
// can skip the writeback.
func (s *GatewayService) normalizeClientDatelineIfEnabled(ctx context.Context, account *Account, body []byte) ([]byte, bool) {
	if !s.shouldNormalizeClientDateline(ctx, account) {
		return nil, false
	}
	next, _, changed := anthropicfp.NormalizeDateline(body)
	if !changed {
		return nil, false
	}
	return next, true
}

// resolvedClaudeInjectionModeKey snapshots an authenticated setting for one request.
type resolvedClaudeInjectionModeKey struct{}

func (s *GatewayService) withClaudeInjectionModeSnapshot(ctx context.Context, c *gin.Context) context.Context {
	if _, ok := ctx.Value(resolvedClaudeInjectionModeKey{}).(string); ok {
		return ctx
	}
	mode := ""
	// A handler may retry with an earlier context. Reuse only our private
	// authenticated snapshot while retaining the caller's cancellation and values.
	if c != nil && c.Request != nil {
		mode, _ = c.Request.Context().Value(resolvedClaudeInjectionModeKey{}).(string)
	}
	if mode == "" {
		mode = s.claudeOAuthInjectionMode(ctx)
	}
	ctx = context.WithValue(ctx, resolvedClaudeInjectionModeKey{}, mode)
	if c != nil && c.Request != nil {
		c.Request = c.Request.WithContext(ctx)
	}
	return ctx
}

func (s *GatewayService) claudeOAuthMinimalSystemEnabled(ctx context.Context) bool {
	return s.claudeOAuthInjectionMode(ctx) != ClaudeInjectionModeFull
}

func (s *GatewayService) claudeOAuthInjectionMode(ctx context.Context) string {
	if mode, ok := TrustedClaudeInjectionModeFromContext(ctx); ok {
		return mode
	}
	if experimentalDualAnchorActivation && ctx != nil {
		if _, allowed := ctx.Value(authorizedDualAnchorKey{}).(dualAnchorIdentity); allowed {
			return ClaudeInjectionModeZeroDual
		}
	}
	if ctx != nil {
		if mode, ok := ctx.Value(resolvedClaudeInjectionModeKey{}).(string); ok {
			return mode
		}
	}
	// Resolve only from authenticated API-key ownership, never client-supplied headers.
	if s == nil || s.settingService == nil || ctx == nil {
		return ClaudeInjectionModeMicro
	}
	userID, ok := ctx.Value(ctxkey.UserID).(int64)
	if !ok || userID <= 0 {
		return ClaudeInjectionModeMicro
	}
	return s.settingService.ClaudeOAuthInjectionModeForUser(ctx, userID)
}

const (
	claudePrevRequestTTL          = 30 * time.Minute
	claudePrevRequestOpTimeout    = 500 * time.Millisecond
	claudePrevRequestMaxSessionID = 128
)

func (s *GatewayService) getClaudePrevRequestID(ctx context.Context, accountID int64, sessionID string) string {
	if s == nil || s.cache == nil || accountID <= 0 {
		return ""
	}
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" || len(sessionID) > claudePrevRequestMaxSessionID {
		return ""
	}
	prevCache, ok := s.cache.(GatewayClaudePrevRequestCache)
	if !ok {
		return ""
	}
	opCtx, cancel := context.WithTimeout(ctx, claudePrevRequestOpTimeout)
	defer cancel()
	reqID, err := prevCache.GetClaudePrevRequestID(opCtx, accountID, sessionID)
	if err != nil {
		return ""
	}
	reqID = strings.TrimSpace(reqID)
	if !isValidBillingFieldValue(reqID) {
		return ""
	}
	return reqID
}

// recordClaudePrevRequestID 记录同一账号+会话最近一次 /v1/messages 上游响应的 request-id，
// 供下一轮在 billing block 中串链 cc_prev_req；若上游未返回 request-id（如 CDN 错误页），
// 主动删除旧记录，避免拿已过时的 request-id 伪造 cc_prev_req。
func (s *GatewayService) recordClaudePrevRequestID(ctx context.Context, accountID int64, sessionID string, respHeaders http.Header) {
	if s == nil || s.cache == nil || accountID <= 0 {
		return
	}
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" || len(sessionID) > claudePrevRequestMaxSessionID {
		return
	}
	prevCache, ok := s.cache.(GatewayClaudePrevRequestCache)
	if !ok {
		return
	}
	opCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), claudePrevRequestOpTimeout)
	defer cancel()
	var reqID string
	if respHeaders != nil {
		reqID = strings.TrimSpace(respHeaders.Get("request-id"))
	}
	if reqID == "" || !isValidBillingFieldValue(reqID) {
		_ = prevCache.DeleteClaudePrevRequestID(opCtx, accountID, sessionID)
		return
	}
	_ = prevCache.SetClaudePrevRequestID(opCtx, accountID, sessionID, reqID, claudePrevRequestTTL)
}

func (s *GatewayService) rewriteClaudeOAuthSystemForMode(ctx context.Context, body []byte, system any, model string, minimal bool) []byte {
	return s.rewriteClaudeOAuthSystemForModeWithOptions(ctx, body, system, model, minimal, "", "")
}

func (s *GatewayService) rewriteClaudeOAuthSystemForModeWithPromptID(ctx context.Context, body []byte, system any, model string, minimal bool, promptID string) []byte {
	return s.rewriteClaudeOAuthSystemForModeWithOptions(ctx, body, system, model, minimal, promptID, "")
}

func (s *GatewayService) rewriteClaudeOAuthSystemForModeWithOptions(ctx context.Context, body []byte, system any, model string, minimal bool, promptID, prevReqID string) []byte {
	enabled, prompt, blocks := s.claudeOAuthSystemPromptInjectionSettings(ctx)
	if !enabled {
		return body
	}
	if minimal && isClaudeZeroMode(s.claudeOAuthInjectionMode(ctx)) {
		return rewriteMinimalClaudeOAuthSystemInternal(body, system, model, promptID, prevReqID, true, false)
	}
	if minimal {
		return rewriteMinimalClaudeOAuthSystemWithOptions(body, system, model, promptID, prevReqID)
	}
	return rewriteSystemForNonClaudeCodeWithPromptBlocksAndOptions(body, normalizeSystemParam(system), model, prompt, blocks, promptID, prevReqID)
}

func (s *GatewayService) rewriteClaudeOAuthSystemForCountMode(ctx context.Context, body []byte, system any, model string, minimal bool) []byte {
	return s.rewriteClaudeOAuthSystemForCountModeWithOptions(ctx, body, system, model, minimal, "", "")
}

func (s *GatewayService) rewriteClaudeOAuthSystemForCountModeWithPromptID(ctx context.Context, body []byte, system any, model string, minimal bool, promptID string) []byte {
	return s.rewriteClaudeOAuthSystemForCountModeWithOptions(ctx, body, system, model, minimal, promptID, "")
}

func (s *GatewayService) rewriteClaudeOAuthSystemForCountModeWithOptions(ctx context.Context, body []byte, system any, model string, minimal bool, promptID, prevReqID string) []byte {
	if !minimal {
		return s.rewriteClaudeOAuthSystemForModeWithOptions(ctx, body, system, model, false, promptID, prevReqID)
	}
	enabled, _, _ := s.claudeOAuthSystemPromptInjectionSettings(ctx)
	if !enabled {
		return body
	}
	if isClaudeZeroMode(s.claudeOAuthInjectionMode(ctx)) {
		return rewriteMinimalClaudeOAuthSystemInternal(body, system, model, "", "", false, false)
	}
	return rewriteMinimalClaudeOAuthSystemForCountTokens(body, system, model)
}

func (s *GatewayService) claudeOAuthSystemPromptInjectionSettings(ctx context.Context) (bool, string, string) {
	if s == nil || s.settingService == nil {
		return true, "", ""
	}
	return s.settingService.GetClaudeOAuthSystemPromptInjectionSettings(ctx)
}

// systemHasBillingAttributionBlock 检查请求体的 system 字段中是否包含真实 Claude Code
// 客户端注入的 billing attribution block。该 block 格式稳定（见 gateway_billing_block.go），
// 仅由真实 Claude Code CLI 生成；第三方客户端（opencode 等）不会生成此 block。
//
// 用于识别被上游 API 网关代理的真实 Claude Code 流量：此类请求的 User-Agent 被网关替换
// 为 Go-http-client，但 body 保留了完整的客户端特征。如果不识别这类请求而走 mimicry
// 重写 system，会破坏 Anthropic prompt cache 的前缀一致性，导致 messages 级缓存永不命中。
func systemHasBillingAttributionBlock(body []byte) bool {
	system := gjson.GetBytes(body, "system")
	if !system.IsArray() {
		return false
	}
	found := false
	system.ForEach(func(_, item gjson.Result) bool {
		text := item.Get("text").String()
		if strings.HasPrefix(text, claudeCodeBillingHeaderPrefix) &&
			strings.Contains(text, claudeCodeEntrypointMarker) {
			found = true
			return false
		}
		return true
	})
	return found
}

func isClaudeZeroMode(mode string) bool {
	return mode == ClaudeInjectionModeZero || mode == ClaudeInjectionModeZeroDual
}
