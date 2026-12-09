package service

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"unicode/utf16"

	"github.com/google/uuid"
	"github.com/tidwall/gjson"
)

// fingerprintSalt 是计算 cc_version 后缀指纹的盐值。
//
// 来源：与 Parrot src/transform/cc_mimicry.py 的 FINGERPRINT_SALT 完全一致；
// 这是真实 Claude Code CLI 抓包推导出的常量，改动会导致 fp 与 CLI 不一致，
// 进一步触发 Anthropic 的第三方检测。
const fingerprintSalt = "59cf53e54c78"

// computeClaudeCodeFingerprint 复刻真实 Claude Code CLI 的 cc_version 指纹算法：
//
//  1. 取 messages 中第一条 role=user 的纯文本（首块非 <system-reminder> 的 text）
//  2. 按 JavaScript UTF-16 码元取零基下标 4、7、20（不足以 '0' 补齐）
//  3. 拼接采样码元后按 JavaScript UTF-8 语义编码，再对 SALT + chars + cc_version
//     计算 SHA256，取 hex 前 3 字符
//
// 算法与官方 CLI 2.1.333+ 字节对齐。任何偏差都会导致 cc_version=X.Y.Z.{fp} 在上游侧与真实 CLI 不一致。
func computeClaudeCodeFingerprint(body []byte, version string) string {
	firstText := extractFirstUserText(body)
	indices := [...]int{4, 7, 20}
	// Only the prefix through index 20 is needed, even for very long prompts.
	textUnits := make([]uint16, 0, 22)
	for _, r := range firstText {
		textUnits = utf16.AppendRune(textUnits, r)
		if len(textUnits) > indices[len(indices)-1] {
			break
		}
	}
	chars := make([]uint16, 0, len(indices))
	for _, i := range indices {
		if i < len(textUnits) {
			chars = append(chars, textUnits[i])
		} else {
			chars = append(chars, '0')
		}
	}
	// Decode after joining: sampled halves can form a new surrogate pair.
	// Unpaired halves become U+FFFD, matching JS UTF-8 encoding for the hash.
	sample := string(utf16.Decode(chars))
	sum := sha256.Sum256([]byte(fingerprintSalt + sample + version))
	return hex.EncodeToString(sum[:])[:3]
}

// extractFirstUserText 提取 messages 中第一条 user 消息的首段真实用户 text 内容。
// 兼容 string 和 []block 两种 content 格式；在 []block 形态下跳过前置的 <system-reminder>
// 块（Claude Code 会把 system-reminder 放在用户实际输入之前），与真实 CLI 指纹算法对齐。
func extractFirstUserText(body []byte) string {
	messages := gjson.GetBytes(body, "messages")
	if !messages.IsArray() {
		return ""
	}
	first := ""
	messages.ForEach(func(_, msg gjson.Result) bool {
		if msg.Get("role").String() != "user" {
			return true
		}
		content := msg.Get("content")
		if content.Type == gjson.String {
			first = content.String()
			return false
		}
		if content.IsArray() {
			content.ForEach(func(_, block gjson.Result) bool {
				if block.Get("type").String() != "text" {
					return true
				}
				txt := block.Get("text").String()
				if strings.HasPrefix(strings.TrimSpace(txt), "<system-reminder>") {
					return true
				}
				first = txt
				return false
			})
			return false
		}
		return false
	})
	return first
}

// claudeThreadContinuationPrevMessageID 判断请求是否为 Claude message-threads
// 续写请求（thread.type == "continue"），并返回其 previous_message_id（可能为空串）。
func claudeThreadContinuationPrevMessageID(body []byte) (string, bool) {
	thread := gjson.GetBytes(body, "thread")
	if !thread.Exists() || thread.Get("type").String() != "continue" {
		return "", false
	}
	return strings.TrimSpace(thread.Get("previous_message_id").String()), true
}

func isClaudeThreadContinuation(body []byte) bool {
	_, ok := claudeThreadContinuationPrevMessageID(body)
	return ok
}

func isTypedUserPromptMessage(msg gjson.Result) bool {
	content := msg.Get("content")
	if content.Type == gjson.String {
		return true
	}
	if !content.IsArray() {
		return false
	}
	hasToolResult := false
	content.ForEach(func(_, block gjson.Result) bool {
		if block.Get("type").String() == "tool_result" {
			hasToolResult = true
			return false
		}
		return true
	})
	return !hasToolResult
}

func extractMessageTextJoined(msg gjson.Result) string {
	content := msg.Get("content")
	if content.Type == gjson.String {
		return content.String()
	}
	if !content.IsArray() {
		return ""
	}
	var parts []string
	content.ForEach(func(_, block gjson.Result) bool {
		parts = append(parts, block.Get("text").String())
		return true
	})
	return strings.Join(parts, "\x1f")
}

func lastHumanTurn(body []byte) (int, string) {
	messages := gjson.GetBytes(body, "messages")
	if !messages.IsArray() {
		return 0, ""
	}
	found := false
	lastIdx := 0
	lastText := ""
	idx := 0
	messages.ForEach(func(_, msg gjson.Result) bool {
		if msg.Get("role").String() == "user" && isTypedUserPromptMessage(msg) {
			found = true
			lastIdx = idx
			lastText = extractMessageTextJoined(msg)
		}
		idx++
		return true
	})
	if !found {
		return 0, ""
	}
	return lastIdx, lastText
}

// claudeTurnPosition 计算 cc_prompt_index 与 cc_turn_index，与真实 Claude CLI 2.1.333+ 一致：
//   - cc_turn_index：messages 中 role=user 的消息数（至少为 1）
//   - cc_prompt_index：其中不含 tool_result 的人类输入轮次数量
func claudeTurnPosition(body []byte) (promptIndex, turnIndex int) {
	messages := gjson.GetBytes(body, "messages")
	users := 0
	prompts := 0
	if messages.IsArray() {
		messages.ForEach(func(_, msg gjson.Result) bool {
			if msg.Get("role").String() == "user" {
				users++
				if isTypedUserPromptMessage(msg) {
					prompts++
				}
			}
			return true
		})
	}
	if users < 1 {
		users = 1
	}
	return prompts, users
}

func isValidHTTPHeaderValue(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b != '\t' && (b < ' ' || b > '~') {
			return false
		}
	}
	return true
}

func isValidBillingFieldValue(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b <= ' ' || b > '~' || b == ';' {
			return false
		}
	}
	return true
}

func isValidHyphenatedUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	_, err := uuid.Parse(s)
	return err == nil
}

// isRealClaudeBillingHeaderText 判定文本是否为真正的 Claude Code 计费头块。
// 要求同时具备 x-anthropic-billing-header: 前缀以及 cc_version= 或 cc_entrypoint= 字段，
// 避免把仅以该前缀开头的用户自定义指令误识别为计费块。
func isRealClaudeBillingHeaderText(text string) bool {
	return strings.HasPrefix(text, claudeCodeBillingHeaderPrefix) &&
		(strings.Contains(text, "cc_version=") || strings.Contains(text, claudeCodeEntrypointMarker))
}

// extractBillingPromptID 从请求体 system[0] 的计费头块中提取 cc_prompt_id。
// 即使客户端自带的 cc_prompt_id 不是标准 UUID，只要是合法 HTTP Header 值即原样返回，
// 保证出站 x-claude-code-prompt-id 头与计费块严格一致。
func extractBillingPromptID(body []byte) string {
	system := gjson.GetBytes(body, "system")
	var firstText string
	switch {
	case system.Type == gjson.String:
		firstText = system.Str
	case system.IsArray():
		firstText = system.Get("0.text").String()
	default:
		return ""
	}
	if !isRealClaudeBillingHeaderText(firstText) {
		return ""
	}
	for _, field := range strings.Split(firstText, ";") {
		field = strings.TrimSpace(field)
		if val, ok := strings.CutPrefix(field, "cc_prompt_id="); ok {
			val = strings.TrimSpace(val)
			if isValidHTTPHeaderValue(val) {
				return val
			}
		}
	}
	return ""
}

// resolveClaudePromptID 按优先级解析本次请求的 cc_prompt_id / x-claude-code-prompt-id：
//  1. 请求体 system[0] 已携带的计费块 cc_prompt_id（原样保留，即便非 UUID）
//  2. 客户端请求头 x-claude-code-prompt-id（须为合法 36 位带连字符 UUID）
//  3. 基于 session + 末条人类输入的位置与文本（续写轮额外混入 previous_message_id）确定性派生
func resolveClaudePromptID(body []byte, sessionID, clientPromptHeader string) string {
	if id := extractBillingPromptID(body); id != "" {
		return id
	}
	if trimmed := strings.TrimSpace(clientPromptHeader); isValidHyphenatedUUID(trimmed) {
		return trimmed
	}
	index, text := lastHumanTurn(body)
	var seed string
	if prev, isCont := claudeThreadContinuationPrevMessageID(body); isCont && prev != "" {
		seed = fmt.Sprintf("claude-prompt:%s:%s:%d:%s", sessionID, prev, index, text)
	} else {
		seed = fmt.Sprintf("claude-prompt:%s:%d:%s", sessionID, index, text)
	}
	return generateSessionUUID(seed)
}

// deriveClaudeSessionIDForBody 为伪装路径派生稳定的合法 UUID session_id：
//   - 客户端透传合法 36 位带连字符 UUID 的 x-claude-code-session-id 时原样保留；
//   - 客户端透传非 UUID 的 x-claude-code-session-id（如 relay-pair-xxx）时按账号+客户区分因子+头值
//     确定性派生合法 UUID，避免向 Anthropic OAuth 泄漏非 UUID 会话标识；
//   - 若为 message-threads continue 续写请求：按 previous_message_id 派生（缺失则生成新 UUID），
//     避免工具调用续写轮因无首条 user 文本而全部碰撞到同一 session_id；
//   - 普通请求：按 accountID + clientDiscriminator + 首条 user 文本派生。
func deriveClaudeSessionIDForBody(accountID int64, clientDiscriminator string, body []byte, clientSessionHeader string) string {
	if trimmed := strings.TrimSpace(clientSessionHeader); trimmed != "" {
		if isValidHyphenatedUUID(trimmed) {
			return trimmed
		}
		return generateSessionUUID(fmt.Sprintf("%d::%s::hdr::%s", accountID, clientDiscriminator, trimmed))
	}
	if prev, isCont := claudeThreadContinuationPrevMessageID(body); isCont {
		if prev != "" {
			return generateSessionUUID(fmt.Sprintf("%d::%s::thread::%s", accountID, clientDiscriminator, prev))
		}
		return uuid.NewString()
	}
	return generateSessionUUID(buildStableSessionSeed(accountID, clientDiscriminator, extractFirstUserText(body)))
}

// buildBillingAttributionText 构造 system 数组的 billing attribution 文本。
//
// 形态对齐真实 Claude Code CLI 2.1.333+：
//
//	x-anthropic-billing-header: cc_version=2.1.333.{fp}; cc_entrypoint=cli; cc_prev_req={req_id}; cc_prompt_id={uuid}; cc_turn_origin=human; cc_prompt_index={p}; cc_turn_index={t};
//
// 其中 cc_prev_req 仅在同会话存在真实上一轮上游 request-id 时输出（绝不伪造）；
// 在 message-threads continue 续写请求中省略 cc_prompt_index 与 cc_turn_index（与真实 CLI 一致）。
// 此 block 不带 cache_control（与真实 CLI 一致；cache breakpoint 由后续的 system block 承担）。
func buildBillingAttributionText(body []byte, cliVersion string) (string, error) {
	return buildBillingAttributionTextWithOptions(body, cliVersion, "", "")
}

func buildBillingAttributionTextWithPromptID(body []byte, cliVersion, promptID string) (string, error) {
	return buildBillingAttributionTextWithOptions(body, cliVersion, promptID, "")
}

func buildBillingAttributionTextWithOptions(body []byte, cliVersion, promptID, prevReqID string) (string, error) {
	if cliVersion == "" {
		return "", fmt.Errorf("cliVersion required")
	}
	fp := computeClaudeCodeFingerprint(body, cliVersion)
	if !isValidBillingFieldValue(promptID) {
		promptID = resolveClaudePromptID(body, "", "")
	}
	var b strings.Builder
	_, _ = fmt.Fprintf(&b,
		"x-anthropic-billing-header: cc_version=%s.%s; cc_entrypoint=cli;",
		cliVersion, fp,
	)
	if trimmedPrev := strings.TrimSpace(prevReqID); isValidBillingFieldValue(trimmedPrev) {
		_, _ = fmt.Fprintf(&b, " cc_prev_req=%s;", trimmedPrev)
	}
	_, _ = fmt.Fprintf(&b, " cc_prompt_id=%s; cc_turn_origin=human;", promptID)
	if !isClaudeThreadContinuation(body) {
		promptIdx, turnIdx := claudeTurnPosition(body)
		_, _ = fmt.Fprintf(&b, " cc_prompt_index=%d; cc_turn_index=%d;", promptIdx, turnIdx)
	}
	return b.String(), nil
}
