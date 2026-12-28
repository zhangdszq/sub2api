package service

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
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
	msg := "Upstream request failed"
	detail := gin.H{"type": "upstream_error"}
	if status == 401 || status == 403 || status >= 500 {
		status = http.StatusBadGateway
	} else if p.on("upstreamErrors") {
		secret := a.GetCredential("api_key")
		for _, field := range []string{"type", "code", "param", "message"} {
			v := gjson.GetBytes(body, "error."+field)
			if v.Type != gjson.String {
				continue
			}
			value := strings.TrimSpace(v.String())
			if value == "" || len(value) > 512 || channelSensitiveError.MatchString(value) || (secret != "" && strings.Contains(value, secret)) {
				continue
			}
			if field == "message" {
				msg = value
			} else if channelErrorField.MatchString(value) {
				detail[field] = value
			}
		}
	}
	detail["message"] = msg
	return status, detail
}

func (p channelForwarding) clientError(c *gin.Context, a *Account, status int, body []byte) error {
	status, detail := p.errorDetail(a, status, body)
	c.JSON(status, gin.H{"error": detail})
	return fmt.Errorf("managed channel request failed: %d", status)
}

// Keep the original event for accounting and failover. Only the client copy is redacted.
func (p channelForwarding) streamError(a *Account, event string, body []byte) []byte {
	if p == nil {
		return body
	}
	if event == "response.failed" {
		body = []byte(gjson.GetBytes(body, "response").Raw)
	}
	_, detail := p.errorDetail(a, 400, body)
	out := gin.H{"error": detail}
	switch event {
	case "response.failed":
		response := gin.H{"status": "failed", "object": "response", "error": detail}
		for _, key := range []string{"id", "model", "created_at", "usage"} {
			if value := gjson.GetBytes(body, key); value.Exists() && gjson.Valid(value.Raw) {
				response[key] = json.RawMessage(value.Raw)
			}
		}
		out = gin.H{"type": event, "response": response}
	case "error":
		out = gin.H{"type": event, "message": detail["message"], "code": "upstream_error"}
		if code, ok := detail["code"]; ok {
			out["code"] = code
		}
	}
	data, _ := json.Marshal(out)
	return data
}
