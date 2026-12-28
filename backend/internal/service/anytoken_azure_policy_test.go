//go:build unit

package service

import (
	"context"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func azureFixture(options map[string]any) *Account {
	a := reviewAccount()
	a.Credentials["base_url"] = "https://fixture.openai.azure.com/openai/v1"
	a.Credentials["anytoken_azure_auth"] = "api_key"
	a.Credentials["anytoken_azure_api_version"] = "2025-04-01-preview"
	a.Credentials["api_key"] = "first-fixture-key\nsecond-fixture-key"
	managedForwarding(a)["azure"] = options
	return a
}
func TestAnyTokenAzurePathsAndRotation(t *testing.T) {
	const base = "https://fixture.openai.azure.com/openai/v1/"
	for _, test := range []struct{ endpoint, want string }{
		{"responses", "/openai/v1/responses?api-version=preview"},
		{"responses/compact", "/openai/v1/responses/compact?api-version=preview"},
		{"chat/completions", "/openai/deployments/deploy.1/chat/completions?api-version=2025-04-01-preview"},
		{"embeddings", "/openai/deployments/deploy.1/embeddings?api-version=2025-04-01-preview"},
		{"realtime", "/openai/realtime?api-version=2025-04-01-preview&deployment=deploy.1"},
	} {
		t.Run(test.endpoint, func(t *testing.T) {
			a := azureFixture(map[string]any{"responsesVersion": "preview", "parameters": `{"temperature":0.3}`, "fixedHeaders": `{"X-Client":"abc"}`})
			req, _ := http.NewRequest("POST", base+test.endpoint, strings.NewReader(`{"model":"deploy.1","prompt":"hi"}`))
			req.Header.Set("Authorization", "Bearer department")
			out, err := prepareAzureRequest(req, a, nil)
			require.NoError(t, err)
			require.Equal(t, test.want, out.URL.RequestURI())
			var keys []string
			resp, err := azureRoundTrip(out, a, func(req *http.Request) (*http.Response, error) {
				keys = append(keys, req.Header.Get("api-key"))
				require.NotContains(t, keys[len(keys)-1], "\n")
				require.Empty(t, req.Header.Get("Authorization"))
				require.Equal(t, "abc", req.Header.Get("X-Client"))
				data, err := io.ReadAll(req.Body)
				require.NoError(t, err)
				require.Equal(t, "deploy.1", gjson.GetBytes(data, "model").String())
				if test.endpoint == "chat/completions" || test.endpoint == "responses" {
					require.Equal(t, 0.3, gjson.GetBytes(data, "temperature").Float())
				}
				status := 200
				if len(keys) == 1 {
					status = 429
				}
				return &http.Response{StatusCode: status, Body: http.NoBody}, nil
			})
			require.NoError(t, err)
			defer resp.Body.Close()
			require.Equal(t, 200, resp.StatusCode)
			require.ElementsMatch(t, []string{"first-fixture-key", "second-fixture-key"}, keys)
		})
	}
}
func TestAnyTokenAzureAccountingAndErrors(t *testing.T) {
	a := azureFixture(map[string]any{"waiveEmptyFailure": true, "bingPerThousand": 14.0, "statusMap": `{"400":422}`})
	for _, body := range []string{
		`{"usage":{"input_tokens":3},"tool_usage":{"web_search":{"num_requests":2}}}`,
		`{"response":{"usage":{"input_tokens":3},"tool_usage":{"web_search":{"num_requests":2}}}}`,
	} {
		u, ok := extractOpenAIUsageFromJSONBytes([]byte(body))
		require.True(t, ok)
		cost := adjustAzureCost(a, u, &CostBreakdown{TotalCost: 1, ActualCost: 2}, 2)
		require.InDelta(t, 1.028, cost.TotalCost, 1e-9)
		require.InDelta(t, 2.056, cost.ActualCost, 1e-9)
	}
	u, ok := extractOpenAIUsageFromJSONBytes([]byte(`{"status":"failed","usage":{"input_tokens":2}}`))
	require.True(t, ok)
	require.Zero(t, adjustAzureCost(a, u, &CostBreakdown{TotalCost: 1}, 1).TotalCost)
	status, detail := managedForwarding(a).errorDetail(a, 400, []byte(`{"error":{"code":"content_filter","message":"https://aka.ms/demo"}}`))
	require.Equal(t, 422, status)
	require.Contains(t, detail["message"], "content filter")
	_, detail = managedForwarding(a).errorDetail(a, 400, []byte(`{"error":{"message":"second-fixture-key"}}`))
	require.NotContains(t, detail["message"], "fixture")
	ctx := context.Background()
	svc := &OpenAIGatewayService{}
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Set("api_key", &APIKey{})
	require.Error(t, svc.requireAzurePrice(ctx, c, a, []byte(`{"model":"gpt-ada"}`)))
	require.Equal(t, 503, c.Writer.Status())
	azurePolicy(a)["perRequest"] = 0.2
	require.True(t, svc.azurePriceAllowed(ctx, c, a, "gpt-ada"))
	a.Credentials["anytoken_azure_endpoint"] = "audio_speech"
	require.True(t, channelAccepts(WithChannelProtocol(ctx, "azure:audio_speech"), a))
	require.False(t, channelAccepts(WithChannelProtocol(ctx, "embeddings"), a))
	require.False(t, channelAccepts(WithChannelProtocol(ctx, APIProtocolChatCompletions), a))
	require.False(t, channelAccepts(WithChannelProtocol(ctx, "azure:audio_speech"), reviewAccount()))
}

func TestAnyTokenAzureReview(t *testing.T) {
	a := azureFixture(map[string]any{"perRequest": 0.75, "bingPerThousand": 15.0, "responsesVersion": "v1", "parameters": `{"verbosity":"low","reasoning_effort":"high"}`})
	req, _ := http.NewRequest("POST", a.GetOpenAIBaseURL()+"/responses", strings.NewReader(`{"model":"deployment","text":{"format":{"type":"text"}}}`))
	r, err := prepareAzureRequest(req, a, nil)
	require.NoError(t, err)
	require.Equal(t, "/openai/v1/responses", r.URL.RequestURI())
	body, _ := io.ReadAll(r.Body)
	require.Equal(t, "high", gjson.GetBytes(body, "reasoning.effort").String())
	require.Equal(t, "low", gjson.GetBytes(body, "text.verbosity").String())
	require.Equal(t, "text", gjson.GetBytes(body, "text.format.type").String())
	require.False(t, gjson.GetBytes(body, "reasoning_effort").Exists())
	require.InDelta(t, 1.59, azureInflightEstimate([]Account{*a}, "public", 0, 3, 2), 1e-8)
	require.Equal(t, 0.0, azureInflightEstimate([]Account{*a}, "other", 0, 3, 2))
	require.False(t, azureSearchPriced(azureFixture(nil), []byte(`{"web_search_options":{}}`)))
	require.Equal(t, 2, AzureSearchLimit([]byte(`{"tools":[{"type":"web_search"}],"max_tool_calls":2}`)))
	for _, raw := range []string{`{"type":"response.failed","response":{"output":[]}}`, `{"type":"response.failed","response":{"usage":{"input_tokens":0}}}`} {
		u := OpenAIUsage{InputTokens: 19}
		parseOpenAIWSResponseUsageFromCompletedEvent([]byte(raw), &u)
		require.True(t, u.emptyFailure)
		require.EqualValues(t, 19, u.InputTokens)
	}
	u := OpenAIUsage{}
	parseOpenAIWSResponseUsageFromCompletedEvent([]byte(`{"type":"response.completed","response":{"tool_usage":{"web_search":{"num_requests":3}},"usage":{"input_tokens":10}}}`), &u)
	require.EqualValues(t, 3, preserveAzureUsage(OpenAIUsage{InputTokens: 10}, u).bingRequests)
	require.True(t, azureRealtimeUpdateAllowed([]byte(`{"session":{"voice":"fixture","turn_detection":null}}`)))
	require.False(t, azureRealtimeUpdateAllowed([]byte(`{"session":{"tools":[{}]}}`)))
	require.True(t, channelInputError([]byte(`{"type":"response.failed","response":{"error":{"code":"content_filter"}}}`)))
}

func TestAnyTokenAzureCancellationScopedToCurrentTurn(t *testing.T) {
	reader := &azureReader{started: true}
	reader.cancel()
	cancelFirst, unbind := reader.bind()
	reader.cancel()
	reader.cancel()
	select {
	case <-cancelFirst:
	default:
		t.Fatal("first turn did not receive cancellation")
	}
	unbind()
	reader.cancel()
	next, stop := reader.bind()
	defer stop()
	select {
	case <-next:
		t.Fatal("old cancellation reached the next request")
	default:
	}
}

func TestAnyTokenAzureRealtimeFailedFrame(t *testing.T) {
	a := azureFixture(nil)
	managedForwarding(a)["upstreamErrors"] = false
	managedForwarding(a)["responseBody"] = false
	data := azureRealtimeFrame(a, "response.done", []byte(`{"type":"response.done","response":{"status":"failed","model":"secret-deploy","status_details":{"error":{"message":"private detail"}}}}`), "public")
	require.NotContains(t, string(data), "private detail")
	require.NotContains(t, string(data), "secret-deploy")
	require.Equal(t, "error", gjson.GetBytes(data, "type").String())
	data = azureRealtimeFrame(a, "session.created", []byte(`{"type":"session.created","session":{"model":"secret-deploy"}}`), "public")
	require.Equal(t, "public", gjson.GetBytes(data, "session.model").String())
}

func TestAnyTokenAzureWSUsageGateAndSettlement(t *testing.T) {
	a := azureFixture(map[string]any{"waiveEmptyFailure": true, "perRequest": 0.5, "bingPerThousand": 15.0})
	for _, tc := range []struct {
		name, raw string
		empty     bool
		bing      int64
		wantCost  float64
	}{
		{"failed_without_usage", `{"type":"response.failed","response":{"output":[]}}`, true, 0, 0},
		{"failed_with_output", `{"type":"response.failed","response":{"output":[{"type":"message"}]}}`, false, 0, 0.5},
		{"nested_tool_usage_only", `{"type":"response.completed","response":{"tool_usage":{"web_search":{"num_requests":2}}}}`, false, 2, 0.53},
		{"top_level_tool_usage_only", `{"type":"response.done","tool_usage":{"web_search":{"num_requests":3}}}`, false, 3, 0.545},
		{"failed_after_search", `{"type":"response.failed","response":{"output":[],"tool_usage":{"web_search":{"num_requests":1}}}}`, true, 1, 0.515},
	} {
		t.Run(tc.name, func(t *testing.T) {
			usage := OpenAIUsage{InputTokens: 17}
			data := []byte(tc.raw)
			event, _, _ := parseOpenAIWSEventEnvelope(data)
			require.True(t, openAIWSMessageShouldParseUsage(event, data))
			parseOpenAIWSResponseUsageFromCompletedEvent(data, &usage)
			require.Equal(t, tc.empty, usage.emptyFailure)
			require.Equal(t, tc.bing, usage.bingRequests)
			require.Equal(t, 17, usage.InputTokens)
			require.InDelta(t, tc.wantCost, adjustAzureCost(a, usage, nil, 1).ActualCost, 1e-9)
		})
	}
	require.False(t, openAIWSMessageShouldParseUsage("response.output_text.delta", []byte(`{"tool_usage":{}}`)))
	require.False(t, openAIWSMessageShouldParseUsage("response.completed", []byte(`{"type":"response.completed"}`)))
}
