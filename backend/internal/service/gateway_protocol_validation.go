package service

import (
	"errors"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/Wei-Shaw/sub2api/internal/domain"
	"github.com/Wei-Shaw/sub2api/internal/pkg/claude"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

const AnthropicValidationRejectedKey = "access_risk_anthropic_validation_rejected"
const safeguardsBeta = "dangerous-tool-use-2026-09-03"

// Pair an explicit Messages review request before normal channel beta policy.
// Never restore a token after the policy has filtered or blocked it.
func PairSafeguardsBeta(headers http.Header, body []byte) {
	if headers != nil && gjson.GetBytes(body, "safeguards").Exists() && !containsBetaPattern(anthropicClientBetaHeader(headers), "dangerous-tool-use-*") {
		headers.Add("Anthropic-Beta", safeguardsBeta)
	}
}

func checkSafeguardsBeta(body []byte, beta string) error {
	if !containsBetaPattern(beta, "dangerous-tool-use-*") && gjson.GetBytes(body, "safeguards").Exists() {
		return &BetaBlockedError{Message: "safeguards requires the dangerous-tool-use beta on this channel"}
	}
	return nil
}

const anthropicBetaThinkingDisplayUpdates = "thinking-display-updates-2026-08-18"

var errAnthropicBodyMustBeObject = errors.New("request body must be a JSON object")

// A local contract rejection requires a different request. Do not suggest
// replaying the same payload or change headers after a keepalive was sent.
func MarkAnthropicValidationFailure(c *gin.Context) {
	if c == nil || c.Writer == nil || c.Writer.Written() {
		return
	}
	c.Set(AnthropicValidationRejectedKey, true)
	headers := c.Writer.Header()
	if headers.Get("X-Should-Retry") == "" && headers.Get("Retry-After") == "" {
		headers.Set("X-Should-Retry", "false")
	}
}

// anthropicMessagesAllowedTopLevelFields enumerates every recognized top-level
// field accepted by the Anthropic /v1/messages API (core + known beta + gateway
// passthrough/Bedrock compat fields). Any other top-level key (such as client
// internal tags like "shared_space_id") is rejected at gateway ingress before
// acquiring account slots or forwarding upstream.
var anthropicMessagesAllowedTopLevelFields = map[string]struct{}{
	"model":                 {},
	"messages":              {},
	"max_tokens":            {},
	"system":                {},
	"stream":                {},
	"temperature":           {},
	"top_p":                 {},
	"top_k":                 {},
	"stop_sequences":        {},
	"metadata":              {},
	"tools":                 {},
	"safeguards":            {}, // Auto mode review. Preserve the client field and its dangerous-tool-use beta.
	"tool_choice":           {},
	"thinking":              {},
	"service_tier":          {},
	"cache_control":         {},
	"inference_geo":         {},
	"interface_geo":         {},
	"output_config":         {},
	"output_format":         {},
	"context_management":    {},
	"compaction":            {},
	"billing_policy":        {},
	"mcp_servers":           {},
	"container":             {},
	"speed":                 {},
	"betas":                 {},
	"fallbacks":             {},
	"fallback_credit_token": {},
	"thread":                {},
	"diagnostics":           {},
	"user_profile_id":       {},
	"task_budget":           {},
	"anthropic_version":     {},
	"anthropic_beta":        {},
	"provider":              {},
}

// StripEnterpriseMessagesMetadata runs only after enterprise authentication.
// Use the same field allowlist as validation. Copy retained raw JSON values once,
// without decoding messages, changing numbers or touching the replay snapshot.
func StripEnterpriseMessagesMetadata(body []byte) []byte {
	root := parseRawJSONView(body)
	if !root.IsObject() || !root.Get("shared_space_id").Exists() || !gjson.ValidBytes(body) {
		return nil
	}
	seen := make(map[string]bool)
	out := make([]byte, 0, len(body))
	out = append(out, '{')
	valid := true
	root.ForEach(func(k, v gjson.Result) bool {
		if seen[k.Str] {
			valid = false
			return false
		}
		seen[k.Str] = true
		switch k.Str {
		case "shared_space_id", "version":
			return true
		case "uid":
			valid = v.Type == gjson.String && v.Str == ""
			return valid
		case "model":
			valid = v.Type == gjson.String && (v.Str == "claude-opus-5-5" || v.Str == "claude-opus-5-6")
		case "max_tokens":
			valid = v.Type == gjson.Number && v.Num >= 1 && v.Num <= 32000 && math.Trunc(v.Num) == v.Num
		}
		if !valid || validateAnthropicMessageFieldName(k.Str) != nil {
			valid = false
			return false
		}
		if len(out) > 1 {
			out = append(out, ',')
		}
		out = append(out, k.Raw...)
		out = append(out, ':')
		out = append(out, v.Raw...)
		return true
	})
	if !valid || !seen["model"] || !seen["max_tokens"] || !seen["shared_space_id"] {
		return nil
	}
	return append(out, '}')
}

// ValidateAnthropicMessagesTopLevelFields rejects unknown top-level JSON keys
// on Anthropic /v1/messages (and count_tokens) ingress before touching any
// upstream account or proxy, returning Anthropic's exact error phrasing.
// Callers passing already-validated bodies from ParseGatewayRequest can use
// ValidateParsedAnthropicMessagesTopLevelFields to reuse the parser's root scan.
func ValidateAnthropicMessagesTopLevelFields(body []byte) error {
	if !gjson.ValidBytes(body) {
		return fmt.Errorf("request body must be valid JSON")
	}
	root := parseRawJSONView(body)
	if !root.IsObject() {
		return errAnthropicBodyMustBeObject
	}
	var unknownErr error
	root.ForEach(func(k, _ gjson.Result) bool {
		unknownErr = validateAnthropicMessageFieldName(k.Str)
		return unknownErr == nil
	})
	return unknownErr
}

// ValidateParsedAnthropicMessagesTopLevelFields returns the result from the
// immutable Anthropic body snapshot. An unparsed or replaced body is validated
// from its current bytes.
func ValidateParsedAnthropicMessagesTopLevelFields(parsed *ParsedRequest) error {
	if parsed == nil || parsed.Body == nil {
		return errAnthropicBodyMustBeObject
	}
	if state := parsed.Body.parsed; state != nil && state.protocol == domain.PlatformAnthropic {
		return state.anthropicTopLevelErr
	}
	return ValidateAnthropicMessagesTopLevelFields(parsed.Body.Bytes())
}

func validateAnthropicMessageFieldName(name string) error {
	if _, ok := anthropicMessagesAllowedTopLevelFields[name]; !ok {
		return fmt.Errorf("%s: Extra inputs are not permitted", name)
	}
	return nil
}

// Evaluate the resolved model and authenticated caller before either the
// protocol preflight or model-specific validation. A zero policy is strict.
type anthropicRequestPolicy struct {
	allowClaude56Defaults bool
	diagnostic            *messagesDiagnostic
}

func anthropicRequestPolicyFor(c *gin.Context, model string) anthropicRequestPolicy {
	diagnostic := messagesDiagnosticFor(c)
	if diagnostic != nil {
		// A retry can resolve to a different model.
		diagnostic.samplingDefault = ""
	}
	if c == nil || c.Request == nil || claude.Claude56ModelID(model) == "" ||
		!anyTokenAPIKeyFromGin(c).allowsClaude56SamplingDefaults() {
		return anthropicRequestPolicy{}
	}
	switch getHeaderRaw(c.Request.Header, "anthropic-version") {
	case "", "2023-06-01":
		return anthropicRequestPolicy{allowClaude56Defaults: true, diagnostic: diagnostic}
	default:
		return anthropicRequestPolicy{}
	}
}

// validateAnthropicClientRequest checks the original request before compatibility
// defaults can hide an invalid parameter. Counting accepts input fields without
// a generation budget. Model-specific and unknown feature validation stays with
// the upstream; this is deliberately not a closed list of supported parameters.
func (p anthropicRequestPolicy) validateAnthropicClientRequest(body []byte, headers http.Header, countOnly bool) error {
	if !countOnly {
		budget := gjson.GetBytes(body, "max_tokens")
		if !budget.Exists() {
			return fmt.Errorf("max_tokens: Field required")
		}
		if budget.Type != gjson.Number || math.IsInf(budget.Num, 0) || math.IsNaN(budget.Num) ||
			budget.Num < 0 || math.Trunc(budget.Num) != budget.Num {
			return fmt.Errorf("max_tokens: must be a non-negative integer")
		}
	}

	// The customer's contract is 2023-06-01. Under 2026-10-21 these fields
	// were removed entirely, including at their old default values.
	version := getHeaderRaw(headers, "anthropic-version")
	if version == "2026-10-21" {
		for _, field := range []string{"temperature", "top_p", "top_k"} {
			if gjson.GetBytes(body, field).Exists() {
				return fmt.Errorf("%s: not supported by anthropic-version 2026-10-21", field)
			}
		}
	} else if version == "" || version == "2023-06-01" {
		if temperature := gjson.GetBytes(body, "temperature"); temperature.Exists() &&
			!(p.allowClaude56Defaults && temperature.Type == gjson.Null) &&
			(temperature.Type != gjson.Number || temperature.Num < 0 || temperature.Num > 1 || math.IsNaN(temperature.Num)) {
			return fmt.Errorf("temperature: must be a number between 0 and 1")
		}
	}

	metadata := gjson.GetBytes(body, "metadata")
	if metadata.Exists() && metadata.Type != gjson.Null && !metadata.IsObject() {
		return fmt.Errorf("metadata: must be an object")
	}
	if userID := metadata.Get("user_id"); userID.Exists() && userID.Type != gjson.Null {
		if userID.Type != gjson.String {
			return fmt.Errorf("metadata.user_id: must be a string or null")
		}
		if utf8.RuneCountInString(userID.Str) > 512 {
			return fmt.Errorf("metadata.user_id: must contain at most 512 characters")
		}
	}

	beta := anthropicClientBetaHeader(headers)
	if binding := gjson.GetBytes(body, "thinking.block_binding"); binding.Exists() && binding.Type != gjson.Null &&
		!containsBetaToken(beta, claude.BetaThinkingBindingControls) {
		return fmt.Errorf("thinking.block_binding requires anthropic-beta: %s", claude.BetaThinkingBindingControls)
	}
	if gjson.GetBytes(body, "thinking.display").String() == "updates" &&
		!containsBetaToken(beta, anthropicBetaThinkingDisplayUpdates) {
		return fmt.Errorf("thinking.display=updates requires anthropic-beta: %s", anthropicBetaThinkingDisplayUpdates)
	}
	var missingBeta error
	gjson.GetBytes(body, "context_management.edits").ForEach(func(_, edit gjson.Result) bool {
		required := ""
		switch edit.Get("type").String() {
		case "compact_20260112":
			required = claude.BetaCompact
		case "clear_thinking_20251015", "clear_tool_uses_20250919":
			required = claude.BetaContextManagement
		}
		if required != "" && !containsBetaToken(beta, required) {
			missingBeta = fmt.Errorf("context_management edit %s requires anthropic-beta: %s", edit.Get("type").String(), required)
			return false
		}
		return true
	})
	return missingBeta
}

// anthropicClientBetaHeader includes repeated headers and noncanonical wire
// casing. Header.Get/getHeaderRaw only return the first value and can otherwise
// accidentally discard the feature or unknown token a client wants validated.
func anthropicClientBetaHeader(headers http.Header) string {
	return strings.Join(anthropicProtocolHeaderValues(headers, "anthropic-beta"), ",")
}

// HasLegacyStructuredOutputBeta checks for an explicit client opt-in only.
func HasLegacyStructuredOutputBeta(headers http.Header) bool {
	return containsBetaToken(anthropicClientBetaHeader(headers), claude.BetaStructuredOutputs)
}

func anthropicProtocolHeaderValues(headers http.Header, name string) []string {
	keys := make([]string, 0, 1)
	for key := range headers {
		if strings.EqualFold(key, name) {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	var values []string
	for _, key := range keys {
		values = append(values, headers[key]...)
	}
	return values
}

// isBillingSpendBetaToken 判定该 beta 是否属于会导致超出订阅额外扣费的计费类 beta。
// 对这类 beta，在 MICRO 协议保真模式下执行平滑降级（剔除 beta + 剥离非 standard speed），
// 而不是直接返回 400 拒单。
func isBillingSpendBetaToken(token string) bool {
	return strings.HasPrefix(token, "fast-mode-") || strings.HasPrefix(token, "fallback-credit-")
}

// preservedAnthropicBeta retains authentication/default tokens already selected
// by the transport while ensuring every requested token reaches the upstream.
// An administrator's incompatible filter/override is an explicit rejection for
// feature betas, while spend-control betas (fast-mode-*, fallback-credit-*)
// smoothly downgrade by filtering rather than failing the request with 400.
func preservedAnthropicBeta(account *Account, model string, headers http.Header, legacyBeta string, legacyShouldSet bool, drop map[string]struct{}) (string, bool, error) {
	clientBeta := anthropicClientBetaHeader(headers)
	clientTokens := parseAnthropicBetaHeader(clientBeta)
	keptClientTokens := make([]string, 0, len(clientTokens))
	for _, token := range clientTokens {
		if betaTokenInDropSet(token, drop) {
			// Haiku 5.5 natively supports 1M. Filtering the old opt-in does
			// not change the window. Explicit block rules run before this step.
			if isBillingSpendBetaToken(token) || (token == claude.BetaContext1M && claude.IsHaiku55(model)) {
				continue
			}
			return "", false, &BetaBlockedError{Message: fmt.Sprintf("anthropic-beta %q is disabled by this channel; the request was not modified", token)}
		}
		keptClientTokens = append(keptClientTokens, token)
	}
	keptClientBeta := strings.Join(keptClientTokens, ",")
	if account != nil {
		if override, ok := account.GetHeaderOverrides()["anthropic-beta"]; ok && !sameAnthropicBetaTokens(override, keptClientBeta) {
			return "", false, &BetaBlockedError{Message: "anthropic-beta conflicts with this channel's header override; the request was not modified"}
		}
		if override, ok := account.GetHeaderOverrides()["anthropic-version"]; ok {
			versions := anthropicProtocolHeaderValues(headers, "anthropic-version")
			if len(versions) == 0 {
				versions = []string{"2023-06-01"}
			}
			if len(versions) != 1 || override != versions[0] {
				return "", false, &BetaBlockedError{Message: "anthropic-version conflicts with this channel's header override; the request was not modified"}
			}
		}
	}
	beta := mergeAnthropicBetaDropping(parseAnthropicBetaHeader(legacyBeta), keptClientBeta, drop)
	return beta, beta != "" && (legacyShouldSet || len(keptClientTokens) != 0), nil
}

func sameAnthropicBetaTokens(a, b string) bool {
	aSet := buildBetaTokenSet(parseAnthropicBetaHeader(a))
	bSet := buildBetaTokenSet(parseAnthropicBetaHeader(b))
	if len(aSet) != len(bSet) {
		return false
	}
	for token := range aSet {
		if _, exists := bSet[token]; !exists {
			return false
		}
	}
	return true
}

// applyPreservedAnthropicProtocolHeaders runs after transport defaults and
// account overrides, so protected protocol headers cannot be changed later.
func applyPreservedAnthropicProtocolHeaders(dst, client http.Header, beta string, setBeta bool) {
	deleteHeaderAllForms(dst, "anthropic-beta")
	if setBeta {
		setHeaderRaw(dst, "anthropic-beta", beta)
	}
	if versions := anthropicProtocolHeaderValues(client, "anthropic-version"); len(versions) > 0 {
		deleteHeaderAllForms(dst, "anthropic-version")
		for _, version := range versions {
			addHeaderRaw(dst, "anthropic-version", version)
		}
	}
}

// syncOwnedAnthropicBillingHeaderVersion synchronizes only the gateway-owned
// leading MICRO billing block. Call only after MICRO injection was performed;
// customer blocks with a similar text prefix remain untouched.
func syncOwnedAnthropicBillingHeaderVersion(body []byte, userAgent string) []byte {
	version := ExtractCLIVersion(userAgent)
	first := gjson.GetBytes(body, "system.0.text")
	if version == "" || first.Type != gjson.String || !strings.HasPrefix(first.Str, "x-anthropic-billing-header") {
		return body
	}
	replacement := "cc_version=" + version
	text := ccVersionWithFingerprintInBillingRe.ReplaceAllString(first.Str, replacement+"."+computeClaudeCodeFingerprint(body, version))
	text = ccVersionInBillingRe.ReplaceAllString(text, replacement)
	if text == first.Str {
		return body
	}
	updated, err := sjson.SetBytes(body, "system.0.text", text)
	if err != nil {
		return body
	}
	return updated
}
