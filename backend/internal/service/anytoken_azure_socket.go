package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	ws "github.com/coder/websocket"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
	"io"
	"net/http"
	"net/url"
	"strings"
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

type azureCancelFrames struct{ cancel <-chan struct{} }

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
	ctx, stop := context.WithCancel(req.Context())
	if err = conn.Write(ctx, ws.MessageText, data); err != nil {
		stop()
		conn.CloseNow()
		return nil, err
	}
	reader, writer := io.Pipe()
	if ctrl, ok := ctx.Value(azureCancelFrames{}).(azureCancelFrames); ok {
		go func() {
			select {
			case <-ctx.Done():
			case <-ctrl.cancel:
				_ = conn.Write(ctx, ws.MessageText, []byte(`{"type":"response.cancel"}`))
			}
		}()
	}
	go func() {
		defer stop()
		defer conn.CloseNow()
		defer writer.Close()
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
			case "response.completed", "response.incomplete", "response.failed", "response.cancelled", "error":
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
		return nil, managedForwarding(a).clientError(c, a, res.StatusCode, nil)
	}
	defer upstream.CloseNow()
	client, err := ws.Accept(c.Writer, c.Request, nil)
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
			case "response.create":
				if generated {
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
	received := false
	for {
		typ, data, e := upstream.Read(ctx)
		if e != nil || typ != ws.MessageText {
			break
		}
		kind := gjson.GetBytes(data, "type").String()
		if strings.HasSuffix(kind, ".delta") {
			received = true
		}
		if kind == "error" {
			data = managedForwarding(a).streamError(a, kind, data, model)
		}
		if kind == "response.done" {
			result.ResponseID = gjson.GetBytes(data, "response.id").String()
			result.Usage, _ = extractOpenAIUsageFromJSONBytes(data)
			received = received || gjson.GetBytes(data, "response.status").String() == "completed" || len(gjson.GetBytes(data, "response.output").Array()) > 0
		}
		if client.Write(ctx, typ, data) != nil || kind == "response.done" || kind == "error" {
			break
		}
	}
	result.Usage.emptyFailure = !received
	result.Duration = time.Since(start)
	return result, nil
}
