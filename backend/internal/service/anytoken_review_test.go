//go:build unit

package service

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	coderws "github.com/coder/websocket"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

type liveChannelRepo struct {
	AccountRepository
	current *Account
	reads   int
	revoke  bool
}

func (r *liveChannelRepo) GetByID(context.Context, int64) (*Account, error) {
	r.reads++
	if r.revoke && r.reads > 1 {
		return nil, ErrAccountNotFound
	}
	return r.current, nil
}

func reviewAccount() *Account {
	return &Account{ID: 75, Name: "AT-CHANNEL-test", Platform: PlatformOpenAI, Type: AccountTypeAPIKey, Status: StatusActive, Schedulable: true, Concurrency: 1,
		Credentials: map[string]any{"api_key": "fixture", "model_mapping": map[string]any{"public": "deployment"}},
		Extra:       map[string]any{"openai_responses_mode": "force_responses", "anytoken_forwarding": map[string]any{"responsesWebSocket": true, "requestBody": true, "responseBody": true, "upstreamErrors": true}}}
}

func TestManagedChannelSelectionAndRevocation(t *testing.T) {
	ctx := context.Background()
	a := reviewAccount()
	cfg := &config.Config{}
	cfg.Gateway.OpenAIWS.Enabled = true
	cfg.Gateway.OpenAIWS.APIKeyEnabled = true
	repo := &liveChannelRepo{current: reviewAccount()}
	svc := &OpenAIGatewayService{cfg: cfg, accountRepo: repo}
	require.True(t, svc.isOpenAIAccountTransportCompatible(a, OpenAIUpstreamTransportResponsesWebsocketV2Ingress))
	for _, mode := range []string{"force_responses", "force_chat_completions", "auto"} {
		a.Extra["openai_responses_mode"] = mode
		for _, prot := range []string{APIProtocolChatCompletions, APIProtocolAnthropic, APIProtocolResponses} {
			c := WithChannelProtocol(ctx, prot)
			want := prot != APIProtocolAnthropic && (mode == "auto" || prot == APIProtocolResponses && mode == "force_responses" || prot == APIProtocolChatCompletions && mode == "force_chat_completions")
			require.Equal(t, want, channelAccepts(c, a))
			require.True(t, channelAccepts(c, compatCyberOAuthAccount()))
			managedForwarding(a)["autoConvert"] = true
			require.True(t, channelAccepts(c, a))
			delete(managedForwarding(a), "autoConvert")
		}
	}
	a = reviewAccount()
	require.True(t, svc.channelTurnAllowed(ctx, a, 0, "public"))
	for _, change := range []func(*Account){
		func(a *Account) { a.Schedulable = false }, func(a *Account) { a.Status = "inactive" },
		func(a *Account) { a.Extra["quota_limit"] = float64(1); a.Extra["quota_used"] = float64(1) },
		func(a *Account) { managedForwarding(a)["responsesWebSocket"] = false },
		func(a *Account) { a.Credentials["model_mapping"] = map[string]any{"public": "rotated"} },
		func(a *Account) { a.Credentials["api_key"] = "rotated" }, func(a *Account) { a.GroupIDs = []int64{7} },
	} {
		repo.current = reviewAccount()
		change(repo.current)
		require.False(t, svc.channelTurnAllowed(ctx, a, 0, "public"))
	}
}

func TestManagedChannelIngressRechecksEveryTurn(t *testing.T) {
	a := reviewAccount()
	cfg := &config.Config{}
	cfg.Gateway.OpenAIWS.Enabled = true
	cfg.Gateway.OpenAIWS.APIKeyEnabled = true
	cfg.Gateway.OpenAIWS.ReadTimeoutSeconds = 3
	cfg.Gateway.OpenAIWS.WriteTimeoutSeconds = 3
	repo := &liveChannelRepo{current: reviewAccount(), revoke: true}
	up := &httpUpstreamRecorder{resp: &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"text/event-stream"}},
		Body: io.NopCloser(strings.NewReader("data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_turn\",\"output\":[],\"usage\":{\"input_tokens\":4,\"output_tokens\":2}}}\n\n"))}}
	svc := &OpenAIGatewayService{cfg: cfg, httpUpstream: up, accountRepo: repo, cache: &stubGatewayCache{}, toolCorrector: NewCodexToolCorrector()}
	done := make(chan error, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := coderws.Accept(w, r, nil)
		if err != nil {
			done <- err
			return
		}
		defer conn.CloseNow()
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = r
		r.Header.Set(openAIWSTurnMetadataHeader, "private")
		_, first, err := conn.Read(r.Context())
		if err != nil {
			done <- err
			return
		}
		done <- svc.ProxyResponsesWebSocketFromClient(r.Context(), c, conn, a, "fixture", first, &OpenAIWSIngressHooks{
			MapRequestModel: func(_ int, _ string) (string, error) { return "public", nil },
		})
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, _, err := coderws.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http"), nil)
	require.NoError(t, err)
	defer client.CloseNow()
	frame := []byte(`{"type":"response.create","model":"department-alias","input":"hello","parallel_tool_calls":true,"reasoning":{"effort":"none"}}`)
	require.NoError(t, client.Write(ctx, coderws.MessageText, frame))
	_, reply, err := client.Read(ctx)
	if err != nil {
		select {
		case cause := <-done:
			t.Fatalf("ingress: %v", cause)
		default:
			t.Fatal(err)
		}
	}
	require.Equal(t, "response.completed", gjson.GetBytes(reply, "type").String())
	require.NoError(t, client.Write(ctx, coderws.MessageText, frame))
	select {
	case cause := <-done:
		require.ErrorContains(t, cause, "authorization changed")
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	require.Equal(t, 2, repo.reads)
	require.Equal(t, "deployment", gjson.GetBytes(up.lastBody, "model").String())
	require.True(t, gjson.GetBytes(up.lastBody, "parallel_tool_calls").Bool())
	require.NotContains(t, string(up.lastBody), "private")
	require.Equal(t, "none", gjson.GetBytes(up.lastBody, "reasoning.effort").String())
}

func TestManagedChannelRejectsPrivateStreamFailures(t *testing.T) {
	a := reviewAccount()
	p := managedForwarding(a)
	for _, payload := range []string{
		`{"type":"error","code":"server_error","message":"internal detail"}`,
		`{"type":"error","status":401,"code":"bad_input","message":"internal detail"}`,
		`{"type":"error","error":{"type":"invalid_request_error","status":500,"message":"internal detail"}}`,
		`{"type":"response.failed","response":{"error":{"type":"authentication_error","message":"internal detail"}}}`,
	} {
		require.Equal(t, "Upstream request failed", p.streamDetail(a, []byte(payload))["message"])
	}
	body := []byte(`{"model":"public","input":"hello","stream":true}`)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest("POST", "/v1/responses", bytes.NewReader(body))
	wire := "data: " + `{"type":"response.output_text.delta","delta":"hello"}` + "\n\n" + "data: " + `{"type":"response.failed","sequence_number":2,"response":{"id":"resp_1","status":"failed","model":"deployment","error":{"code":"context_length_exceeded","message":"invalid input"},"usage":{"input_tokens":12,"output_tokens":3}}}` + "\n\n"
	up := &httpUpstreamRecorder{resp: &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(wire))}}
	svc := &OpenAIGatewayService{cfg: rawChatCompletionsTestConfig(), httpUpstream: up, toolCorrector: NewCodexToolCorrector()}
	_, _ = svc.Forward(context.Background(), c, a, body)
	require.Contains(t, rec.Body.String(), `"input_tokens":12`)
	require.Contains(t, rec.Body.String(), `"sequence_number":2`)
}

func TestManagedChannelWSFailedEvent(t *testing.T) {
	for _, tc := range []struct{ status, want string }{
		{"400", "invalid input"}, {"401", "Upstream request failed"}, {"500", "Upstream request failed"},
	} {
		raw := []byte(`{"type":"error","code":"bad_input","status":` + tc.status + `,"message":"invalid input","sequence_number":9}`)
		wire := "data: " + `{"type":"response.created","response":{"id":"resp_test","status":"in_progress"}}` + "\n\ndata: " + string(raw) + "\n\n"
		up := &httpUpstreamRecorder{resp: &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(wire))}}
		svc := &OpenAIGatewayService{cfg: &config.Config{}, httpUpstream: up}
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodGet, "/v1/responses", nil)
		payload := []byte(`{"type":"response.create","model":"public","input":"hi"}`)
		var final []byte
		a := reviewAccount()
		_, err := svc.proxyOpenAIWSHTTPBridgeTurn(context.Background(), c, a, "fixture", payload, len(payload), "public", "", "", "", "", 2, func(data []byte) error {
			final = append([]byte(nil), data...)
			return nil
		})
		require.Error(t, err)
		require.Equal(t, "response.failed", gjson.GetBytes(final, "type").String(), string(final))
		require.Equal(t, tc.want, gjson.GetBytes(final, "response.error.message").String())
		require.Equal(t, int64(9), gjson.GetBytes(final, "sequence_number").Int())
		if tc.status == "400" {
			require.Equal(t, "bad_input", gjson.GetBytes(final, "response.error.code").String())
		}
		safe := managedForwarding(a).streamError(a, "", raw, "public")
		require.Equal(t, int64(9), openAIResponsesFailedSequenceNumber(safe))
		for _, status := range []int{0, 401, 403, 500} {
			fail := (&UpstreamFailoverError{StatusCode: status, StreamFailedFrame: &OpenAIStreamFailedFrame{Payload: raw}}).ForChannel(a)
			require.Equal(t, "Upstream request failed", fail.ChannelFailure.Message)
		}
	}
}
