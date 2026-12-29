package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"regexp"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// These flags belong exclusively to API channels managed by AnyToken.
// Never infer a policy from the group: it can also schedule subscriptions.
type channelForwarding map[string]any

const channelProtocolBlocked = "anytoken_protocol_blocked"

func managedForwarding(a *Account) channelForwarding {
	if a == nil || !a.IsOpenAIApiKey() || !strings.HasPrefix(a.Name, "AT-CHANNEL-") {
		return nil
	}
	m, _ := a.Extra["anytoken_forwarding"].(map[string]any)
	return m
}

func (p channelForwarding) on(key string) bool { return p[key] == true }

func (p channelForwarding) protocol(a *Account, inbound, selected string) string {
	if p == nil || p.on("autoConvert") {
		return selected
	}
	if a.Extra["openai_responses_mode"] == "auto" {
		return inbound
	}
	if selected != inbound {
		return channelProtocolBlocked
	}
	return inbound
}

func channelProtocolError(c *gin.Context) error {
	err := errors.New("channel protocol mismatch: automatic conversion is disabled")
	c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": gin.H{"type": "invalid_request_error", "message": err.Error()}})
	return err
}

var channelHeaderName = regexp.MustCompile("^x-[a-z0-9][a-z0-9-]{0,60}$")
var channelForbiddenHeader = regexp.MustCompile("auth|cookie|token|key|secret|session|credential|signature|forward|proxy|internal|admin|anytoken|real-ip|client-ip|original|rewrite|method-override|host|ssl|cert|connection|transfer|upgrade|content-length|encoding|remote|user-id|tenant|organization|project")

func (p channelForwarding) headers(c *gin.Context, req *http.Request) {
	if p == nil || c == nil || c.Request == nil {
		return
	}
	// Remove optional client headers copied by the compatibility layer.
	for k := range req.Header {
		n := strings.ToLower(k)
		if openaiAllowedHeaders[n] && n != "content-type" {
			req.Header.Del(k)
		}
	}
	if !p.on("requestHeaders") {
		return
	}
	list, _ := p["headers"].(string)
	if len(list) > 1024 || strings.Count(list, ",") >= 16 {
		return
	}
	for _, field := range strings.Split(list, ",") {
		name := strings.ToLower(strings.TrimSpace(field))
		if name != "openai-beta" && (!channelHeaderName.MatchString(name) || channelForbiddenHeader.MatchString(name)) {
			continue
		}
		values := c.Request.Header.Values(name)
		if len(values) == 1 && len(values[0]) <= 4096 {
			req.Header.Set(name, values[0])
		}
	}
}

// Only add explicit administrator content, once, to the final wire protocol.
func (p channelForwarding) addPrompt(body []byte, chat bool) ([]byte, error) {
	if !p.on("injectPrompt") {
		return body, nil
	}
	prompt, _ := p["prompt"].(string)
	if strings.TrimSpace(prompt) == "" {
		return body, nil
	}
	if !chat {
		old := gjson.GetBytes(body, "instructions")
		if old.Exists() && old.Type != gjson.String && old.Type != gjson.Null {
			return nil, errors.New("invalid instructions")
		}
		if old.String() != "" {
			prompt = old.String() + "\n\n" + prompt
		}
		return sjson.SetBytes(body, "instructions", prompt)
	}
	messages := gjson.GetBytes(body, "messages")
	if !messages.IsArray() {
		return nil, errors.New("missing chat messages")
	}
	head, err := json.Marshal(map[string]string{"role": "system", "content": prompt})
	if err != nil {
		return nil, err
	}
	tail := strings.TrimSpace(messages.Raw[1 : len(messages.Raw)-1])
	if tail != "" {
		tail = "," + tail
	}
	return sjson.SetRawBytes(body, "messages", []byte("["+string(head)+tail+"]"))
}

var channelSensitiveError = regexp.MustCompile("(?i)https?://|bearer|api[-_ ]?key|authorization|secret|password|\\btoken\\b|access_token|refresh_token|sk-|[a-z0-9_-]{40,}|[a-z0-9._%+-]+@[a-z0-9.-]+")
var channelErrorField = regexp.MustCompile("^[a-zA-Z0-9_.\\[\\]-]{1,80}$")

// Called only after existing failover, quota and account state handling.
func (p channelForwarding) errorDetail(a *Account, status int, body []byte) (int, gin.H) {
	originalStatus := status
	msg := "Upstream request failed"
	if managedAzureAccount(a) && p.on("upstreamErrors") {
		if status == 429 {
			msg = "Azure rate limit exceeded. Retry later."
		}
		if status == 400 && (gjson.GetBytes(body, "error.code").String() == "content_filter" || gjson.GetBytes(body, "response.error.code").String() == "content_filter") {
			msg = "Azure content filter rejected the request."
		}
	}
	detail := gin.H{"type": "upstream_error"}
	if status == 401 || status == 403 || status >= 500 {
		status = http.StatusBadGateway
	} else if p.on("upstreamErrors") {
		secret := a.GetCredential("api_key")
		prefix := "error."
		if gjson.GetBytes(body, "response.error").IsObject() {
			prefix = "response.error."
		} else if !gjson.GetBytes(body, "error").IsObject() && gjson.GetBytes(body, "type").String() == "error" {
			prefix = ""
		}
		for _, field := range []string{"type", "code", "param", "message"} {
			v := gjson.GetBytes(body, prefix+field)
			if v.Type != gjson.String {
				continue
			}
			value := strings.TrimSpace(v.String())
			if value == "" || len(value) > 512 || channelSensitiveError.MatchString(value) || containsChannelSecret(value, secret) {
				continue
			}
			if field == "message" {
				msg = value
			} else if channelErrorField.MatchString(value) {
				detail[field] = value
			}
		}
	}
	if status >= 400 && status <= 599 {
		if v, ok := azurePolicy(a).rules("statusMap")[strconv.Itoa(originalStatus)].(float64); ok && v >= 400 && v <= 599 {
			status = int(v)
		}
	}
	detail["message"] = msg
	return status, detail
}

func (p channelForwarding) clientError(c *gin.Context, a *Account, status int, body []byte) error {
	return p.writeError(c, a, status, body, nil)
}

func (p channelForwarding) writeError(c *gin.Context, a *Account, status int, body []byte, writer compatErrorWriter) error {
	MarkResponseCommitted(c)
	if status == http.StatusUnauthorized {
		c.Writer.Header().Del("WWW-Authenticate")
		c.Writer.Header().Del("Retry-After")
		c.Header("X-Should-Retry", "false")
	}
	status, detail := p.errorDetail(a, status, body)
	if writer != nil {
		writer(c, status, detail["type"].(string), detail["message"].(string))
		return fmt.Errorf("managed channel request failed: %d", status)
	}
	c.JSON(status, gin.H{"error": detail})
	return fmt.Errorf("managed channel request failed: %d", status)
}

// Keep the original event for accounting and failover. Only the client copy is redacted.
func (p channelForwarding) streamError(a *Account, event string, body []byte, publicModel string) []byte {
	if p == nil {
		return body
	}
	detail := p.streamDetail(a, body)
	out := gin.H{"error": detail}
	switch event {
	case "response.failed":
		response := gin.H{"status": "failed", "object": "response", "error": detail, "output": []any{}}
		frame := gjson.GetBytes(body, "response")
		for _, key := range []string{"id", "model", "created_at", "usage"} {
			if value := frame.Get(key); value.Exists() && gjson.Valid(value.Raw) {
				response[key] = json.RawMessage(value.Raw)
			}
		}
		if !p.on("responseBody") {
			response["model"] = publicModel
		}
		out = gin.H{"type": event, "response": response, "sequence_number": 0}
	case "error":
		out = gin.H{"type": event, "message": detail["message"], "code": "upstream_error"}
		if code, ok := detail["code"]; ok {
			out["code"] = code
		}
	}
	if seq := gjson.GetBytes(body, "sequence_number"); seq.Type == gjson.Number && seq.Int() >= 0 {
		out["sequence_number"] = seq.Int()
	}
	data, _ := json.Marshal(out)
	return data
}

// Keep error disclosure independent of the upstream transport and global passthrough rules.
func (p channelForwarding) streamDetail(a *Account, payload []byte) gin.H {
	status := http.StatusBadGateway
	if channelInputError(payload) {
		status = http.StatusBadRequest
	}
	_, detail := p.errorDetail(a, status, payload)
	return detail
}

func compatStreamFailureRule(c *gin.Context, a *Account, payload []byte, message string) (int, string, string, bool) {
	if p := managedForwarding(a); p != nil {
		detail := p.streamDetail(a, payload)
		return http.StatusBadGateway, detail["type"].(string), detail["message"].(string), true
	}
	return applyOpenAIStreamFailedErrorPassthroughRule(c, a.Platform, payload, message)
}

// Some compatible endpoints send a structured failure with HTTP 200. Keep
// the original bytes for usage accounting, never pass through the error object.
func (p channelForwarding) failureJSON(a *Account, body []byte, publicModel string) []byte {
	if p == nil {
		return body
	}
	root := gjson.ParseBytes(body)
	if root.Get("error").Type == gjson.Null && root.Get("type").String() != "error" && root.Get("status").String() != "failed" {
		return body
	}
	if root.Get("object").String() == "response" || root.Get("status").String() == "failed" {
		frame := p.streamError(a, "response.failed", append(append([]byte(`{"response":`), body...), '}'), publicModel)
		return []byte(gjson.GetBytes(frame, "response").Raw)
	}
	return p.streamError(a, "", body, publicModel)
}

// A failed SSE frame does not have an HTTP status. Unknown failures and
// provider/authentication failures must not disclose their message.
func channelInputError(body []byte) bool {
	safe := false
	for _, prefix := range []string{"", "response.", "error.", "response.error."} {
		for _, key := range []string{"status", "status_code", "http_status", "http_status_code", "code"} {
			n := gjson.GetBytes(body, prefix+key).Int()
			if n == 401 || n == 403 || n >= 500 {
				return false
			}
		}
		for _, key := range []string{"type", "code"} {
			value := strings.ToLower(gjson.GetBytes(body, prefix+key).String())
			if channelPrivateError.MatchString(value) {
				return false
			}
			switch value {
			case "invalid_request_error", "invalid_request", "bad_request", "invalid_argument", "invalid_parameter", "bad_input", "bad_field", "content_filter", "context_length_exceeded", "context_limit", "unsupported_parameter", "missing_required_parameter":
				safe = true
			}
		}
	}
	return safe
}

var channelPrivateError = regexp.MustCompile("server|internal|auth|forbidden|permission|api_key|access_denied|overload|unavailable")

type channelProtocolKey struct{}

// RequiredCapability can be Chat for a Responses request. Carry the actual
// incoming wire protocol independently through sticky, legacy and scored routing.
func WithChannelProtocol(ctx context.Context, protocol string) context.Context {
	return context.WithValue(ctx, channelProtocolKey{}, protocol)
}
func channelAccepts(ctx context.Context, a *Account) bool {
	p := managedForwarding(a)
	if a == nil {
		return false
	}
	if ctx != nil {
		incoming, _ := ctx.Value(channelProtocolKey{}).(string)
		ep := a.GetCredential("anytoken_azure_endpoint")
		if strings.HasPrefix(incoming, "azure:") {
			return managedAzureAccount(a) && ep == strings.TrimPrefix(incoming, "azure:")
		}
		if incoming == "embeddings" {
			return !managedAzureAccount(a) || ep == "embeddings"
		}
		if managedAzureAccount(a) && ep != "" && ep != "responses" && ep != "chat_completions" {
			return false
		}
	}
	if p == nil || ctx == nil || p.on("autoConvert") {
		return true
	}
	inbound, _ := ctx.Value(channelProtocolKey{}).(string)
	if inbound == "" {
		return true
	}
	mode, _ := a.Extra["openai_responses_mode"].(string)
	switch inbound {
	case APIProtocolResponses:
		return mode == "auto" || mode == "force_responses"
	case APIProtocolChatCompletions:
		return mode == "auto" || mode == "force_chat_completions"
	default:
		return false
	}
}

func (s *OpenAIGatewayService) channelBridgeAllowed(a *Account) bool {
	if s == nil || s.cfg == nil {
		return false
	}
	ws := s.cfg.Gateway.OpenAIWS
	return ws.Enabled && ws.APIKeyEnabled && !ws.ForceHTTP && a.ResolveOpenAIResponsesWebSocketV2Mode(OpenAIWSIngressModeOff) == OpenAIWSIngressModeHTTPBridge
}

func (a *Account) ManagedChannel() bool { return managedForwarding(a) != nil }

// A connection owns a snapshot of credentials, model mapping and permissions.
// When any of them changes, require a new handshake instead of reusing it.
func (s *OpenAIGatewayService) channelTurnAllowed(ctx context.Context, a *Account, groupID int64, model string) bool {
	if !a.ManagedChannel() {
		return true
	}
	if s.accountRepo == nil {
		return false
	}
	current, err := s.accountRepo.GetByID(ctx, a.ID)
	if err != nil || current == nil || !current.ManagedChannel() || !current.IsSchedulable() || !s.channelBridgeAllowed(current) {
		return false
	}
	var group *int64
	if groupID > 0 {
		group = &groupID
	}
	for _, key := range []string{"api_key", "base_url", "tenant_id", "client_id", "client_secret", "anytoken_azure_auth", "anytoken_azure_api_version", "anytoken_azure_endpoint"} {
		if current.GetCredential(key) != a.GetCredential(key) {
			return false
		}
	}
	return openAIStickyAccountMatchesGroup(current, group) && current.IsModelSupported(model) &&
		current.Extra["openai_responses_mode"] == a.Extra["openai_responses_mode"] &&
		reflect.DeepEqual(managedForwarding(current), managedForwarding(a)) &&
		reflect.DeepEqual(current.GetModelMapping(), a.GetModelMapping()) && current.Concurrency == a.Concurrency
}

// The original body is retained for internal diagnostics and retry decisions.
// Only the safe copy below may be rendered after exhausting failover.
type ChannelFailure struct {
	Status        int
	Type, Message string
}

func (e *UpstreamFailoverError) ForChannel(a *Account) *UpstreamFailoverError {
	p := managedForwarding(a)
	if e == nil || p == nil {
		return e
	}
	copyErr := *e
	status := e.StatusCode
	if status < 400 || status > 599 {
		status = http.StatusBadGateway
	}
	body := e.ResponseBody
	if e.StreamFailedFrame != nil {
		body = e.StreamFailedFrame.Payload
		if !channelInputError(body) {
			status = http.StatusBadGateway
		}
	}
	status, detail := p.errorDetail(a, status, body)
	copyErr.ChannelFailure = &ChannelFailure{Status: status, Type: detail["type"].(string), Message: detail["message"].(string)}
	return &copyErr
}

func containsChannelSecret(v, secret string) bool {
	for _, k := range strings.Split(secret, "\n") {
		if k != "" && strings.Contains(v, k) {
			return true
		}
	}
	return false
}
