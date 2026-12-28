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
