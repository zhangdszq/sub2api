package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	pkghttputil "github.com/Wei-Shaw/sub2api/internal/pkg/httputil"
	ws "github.com/coder/websocket"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Direct WS sessions use exactly the destination, deployment and identity validated
// by prepareAzureRequest. Never follow redirects carrying an Azure credential.
func azureDial(req *http.Request, proxy string) (*ws.Conn, *http.Response, error) {
	u := *req.URL
	if u.Scheme != "https" {
		return nil, nil, errors.New("Azure requires HTTPS")
	}
	u.Scheme = "wss"
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	if proxy != "" {
		p, err := url.Parse(proxy)
		if err != nil {
			return nil, nil, err
		}
		tr.Proxy = http.ProxyURL(p)
	}
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	headers := req.Header.Clone()
	for _, k := range []string{"Connection", "Upgrade", "Content-Length", "Content-Type", "Accept", "Accept-Encoding"} {
		headers.Del(k)
	}
	conn, res, err := ws.Dial(req.Context(), u.String(), &ws.DialOptions{HTTPClient: client, HTTPHeader: headers})
	if err == nil {
		conn.SetReadLimit(16 << 20)
	}
	return conn, res, err
}

// Delay reading until a successful upstream handshake. Only handshake failures
// can switch accounts. A live reader owns this client until connection close.
type azureCancelFrames struct{}
type azureFrame struct {
	body []byte
	err  error
}
type azureReader struct {
	mu      sync.Mutex
	started bool
	active  chan struct{}
	frames  chan azureFrame
	read    func() ([]byte, error)
	done    <-chan struct{}
}

func (r *azureReader) bind() (<-chan struct{}, func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ch := make(chan struct{})
	r.active = ch
	if !r.started {
		r.started = true
		go r.run()
	}
	return ch, func() {
		r.mu.Lock()
		if r.active == ch {
			r.active = nil
		}
		r.mu.Unlock()
	}
}
func (r *azureReader) cancel() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.active != nil {
		close(r.active)
		r.active = nil
	}
}
func (r *azureReader) run() {
	for {
		data, err := r.read()
		if err == nil && gjson.GetBytes(data, "type").String() == "response.cancel" {
			r.cancel()
			continue
		}
		select {
		case r.frames <- azureFrame{data, err}:
		case <-r.done:
			return
		}
		if err != nil {
			return
		}
	}
}

func azureResponsesSocket(req *http.Request, proxy string) (*http.Response, error) {
	data, err := azureReadBody(req)
	if err != nil {
		return nil, err
	}
	data, err = sjson.DeleteBytes(data, "stream")
	if err != nil {
		return nil, err
	}
	data, err = sjson.SetBytes(data, "type", "response.create")
	if err != nil {
		return nil, err
	}
	conn, res, err := azureDial(req, proxy)
	if err != nil {
		if res != nil && res.StatusCode >= 400 {
			return res, nil
		}
		return nil, errors.New("Azure WebSocket handshake failed")
	}
	attempt, release := pkghttputil.NewUpstreamAttemptContext(req.Context(), pkghttputil.DefaultUpstreamDrainTimeout)
	ctx, deadline := context.WithTimeout(attempt, 1800*time.Second)
	stop := func() { deadline(); release() }
	if err = conn.Write(ctx, ws.MessageText, data); err != nil {
		stop()
		conn.CloseNow()
		return nil, err
	}
	reader, writer := io.Pipe()
	unbind := func() {}
	if ctrl, ok := ctx.Value(azureCancelFrames{}).(*azureReader); ok {
		var cancelled <-chan struct{}
		cancelled, unbind = ctrl.bind()
		go func() {
			select {
			case <-ctx.Done():
			case <-cancelled:
				_ = conn.Write(ctx, ws.MessageText, []byte(`{"type":"response.cancel"}`))
			}
		}()
	}
	go func() {
		defer stop()
		defer conn.CloseNow()
		defer writer.Close()
		defer unbind()
		for {
			typ, msg, err := conn.Read(ctx)
			if err != nil || typ != ws.MessageText || !json.Valid(msg) {
				writer.CloseWithError(errors.New("Azure socket closed before terminal event"))
				return
			}
			var buf bytes.Buffer
			buf.WriteString("data: ")
			_ = json.Compact(&buf, msg)
			buf.WriteString("\n\n")
			if _, err = writer.Write(buf.Bytes()); err != nil {
				return
			}
			switch gjson.GetBytes(msg, "type").String() {
			case "response.completed", "response.incomplete", "response.failed", "response.canceled", "response.cancelled", "error":
				return
			}
		}
	}()
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: &azureCloseBody{reader, stop}}, nil
}

// A Realtime connection is one bounded, metered session. Limit it to one
// generation, ending on the first response.done. Renew authorization on reconnect.
func (s *OpenAIGatewayService) ForwardAzureRealtime(c *gin.Context, a *Account, model string) (*OpenAIForwardResult, error) {
	if !managedAzureAccount(a) || a.GetCredential("anytoken_azure_endpoint") != "realtime" || azurePolicy(a).number("perRequest") <= 0 {
		return nil, azureConfigurationError(c, "Azure Realtime requires a priced deployment")
	}
	if !strings.EqualFold(c.GetHeader("Upgrade"), "websocket") {
		return nil, errors.New("WebSocket required")
	}
	base, err := s.validateUpstreamBaseURL(a.GetOpenAIBaseURL())
	if err != nil {
		return nil, err
	}
	deployment := a.GetMappedModel(model)
	if !azureDeployment.MatchString(deployment) {
		return nil, errors.New("invalid deployment")
	}
	timeout := azurePolicy(a).number("timeoutSeconds")
	if timeout <= 0 || timeout > 1800 {
		timeout = 90
	}
	start := time.Now()
	ctx, end := context.WithTimeout(c.Request.Context(), time.Duration(timeout)*time.Second)
	defer end()
	req, err := http.NewRequestWithContext(ctx, "GET", base+"/realtime", strings.NewReader(`{"model":"`+deployment+`"}`))
	if err != nil {
		return nil, err
	}
	managedForwarding(a).headers(c, req)
	req, err = prepareAzureRequest(req, a, gatewayAzureCredential)
	if err != nil {
		return nil, err
	}
	if req.URL.Path == "/openai/v1/realtime" {
		q := req.URL.Query()
		q.Set("model", deployment)
		req.URL.RawQuery = q.Encode()
	}
	proxy := ""
	if a.Proxy != nil {
		proxy = a.Proxy.URL()
	}
	var upstream *ws.Conn
	res, err := azureRoundTrip(req, a, func(r *http.Request) (*http.Response, error) {
		conn, res, e := azureDial(r, proxy)
		if e != nil {
			if res != nil && res.StatusCode >= 400 {
				return res, nil
			}
			return nil, errors.New("Azure Realtime handshake failed")
		}
		upstream = conn
		return &http.Response{Body: http.NoBody, StatusCode: 101}, nil
	})
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if upstream == nil {
		body := s.readUpstreamErrorBody(res)
		msg := sanitizeUpstreamErrorMessage(extractUpstreamErrorMessage(body))
		if res.StatusCode == 429 || res.StatusCode >= 500 || s.shouldFailoverOpenAIUpstreamResponse(a, res.StatusCode, msg, body) {
			disable := s.handleOpenAIAccountUpstreamError(ctx, a, res.StatusCode, res.Header, body, deployment)
			return nil, s.newOpenAIAccountFailoverError(a, res.StatusCode, res.Header, body, msg, disable, false)
		}
		return nil, managedForwarding(a).clientError(c, a, res.StatusCode, body)
	}
	defer upstream.CloseNow()
	client, err := ws.Accept(c.Writer, c.Request, &ws.AcceptOptions{Subprotocols: []string{"realtime"}})
	if err != nil {
		return nil, err
	}
	defer client.CloseNow()
	client.SetReadLimit(4 << 20)
	go func() {
		defer end()
		generated := false
		for {
			typ, data, e := client.Read(ctx)
			if e != nil || typ != ws.MessageText || !json.Valid(data) {
				return
			}
			switch gjson.GetBytes(data, "type").String() {
			case "session.update":
				if !azureRealtimeUpdateAllowed(data) {
					return
				}
			case "response.create":
				if generated || gjson.GetBytes(data, "response.tools").Exists() || gjson.GetBytes(data, "response.prompt").Exists() || gjson.GetBytes(data, "response.input").Exists() {
					return
				}
				generated = true
			case "input_audio_buffer.append", "input_audio_buffer.commit", "input_audio_buffer.clear", "response.cancel", "conversation.item.create":
			default:
				return
			}
			if upstream.Write(ctx, typ, data) != nil {
				return
			}
		}
	}()
	result := &OpenAIForwardResult{Model: model, UpstreamModel: deployment, OpenAIWSMode: true, Stream: true}
	received, confirmedFailure := false, false
	for {
		typ, data, e := upstream.Read(ctx)
		if e != nil || typ != ws.MessageText {
			break
		}
		kind := gjson.GetBytes(data, "type").String()
		if strings.HasSuffix(kind, ".delta") {
			received = true
		}
		confirmedFailure = kind == "error" || (kind == "response.done" && gjson.GetBytes(data, "response.status").String() == "failed")
		if kind == "response.done" {
			result.ResponseID = gjson.GetBytes(data, "response.id").String()
			result.Usage, _ = extractOpenAIUsageFromJSONBytes(data)
			received = received || gjson.GetBytes(data, "response.status").String() == "completed" || len(gjson.GetBytes(data, "response.output").Array()) > 0
		}
		data = azureRealtimeFrame(a, kind, data, model)
		if client.Write(ctx, typ, data) != nil || kind == "response.done" || kind == "error" {
			break
		}
	}
	result.Usage.emptyFailure = confirmedFailure && !received
	result.Duration = time.Since(start)
	return result, nil
}

func azureRealtimeUpdateAllowed(data []byte) bool {
	session := gjson.GetBytes(data, "session")
	if !session.IsObject() {
		return false
	}
	for k, v := range session.Map() {
		switch k {
		case "type", "voice", "instructions", "modalities", "output_modalities", "input_audio_format", "output_audio_format", "temperature", "max_response_output_tokens":
		case "turn_detection":
			if v.Type != gjson.Null && v.Get("create_response").Type != gjson.False {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func azureRealtimeFrame(a *Account, kind string, data []byte, model string) []byte {
	p := managedForwarding(a)
	if kind == "error" || gjson.GetBytes(data, "error").IsObject() || gjson.GetBytes(data, "response.error").IsObject() || gjson.GetBytes(data, "response.status_details.error").IsObject() || (kind == "response.done" && gjson.GetBytes(data, "response.status").String() != "completed") {
		if detail := gjson.GetBytes(data, "response.status_details.error"); detail.IsObject() {
			data = []byte(`{"error":` + detail.Raw + `}`)
		}
		return p.streamError(a, "error", data, model)
	}
	if !p.on("responseBody") {
		for _, path := range []string{"model", "session.model", "response.model"} {
			if gjson.GetBytes(data, path).Exists() {
				data, _ = sjson.SetBytes(data, path, model)
			}
		}
	}
	return data
}
