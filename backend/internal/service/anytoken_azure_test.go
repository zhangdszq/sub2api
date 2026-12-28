//go:build unit

package service

import (
	"bytes"
	"context"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestAnyTokenVoyagerGPTAda(t *testing.T) {
	sub := &Account{Type: AccountTypeOAuth, Platform: PlatformOpenAI}
	require.False(t, sub.IsModelSupported("gpt-ada"))
	require.False(t, sub.IsModelSupported("GPT-Ada"))
	require.True(t, sub.IsModelSupported("gpt-5.1"))
	for _, tc := range []struct{ mode, endpoint, request, response string }{
		{"force_responses", "responses", `{"model":"gpt-ada","input":"hello","reasoning":{"effort":"high"},"stream":false}`, `{"id":"resp_1","status":"completed","model":"gpt-ada","output":[],"usage":{"input_tokens":4,"output_tokens":1}}`},
		{"force_chat_completions", "chat/completions", `{"model":"gpt-ada","messages":[{"role":"user","content":"hi"}],"stream":false}`, `{"id":"chatcmpl_1","object":"chat.completion","model":"gpt-ada","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":4,"completion_tokens":1,"total_tokens":5}}`},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			body := []byte(tc.request)
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/"+tc.endpoint, bytes.NewReader(body))
			c.Request.Header.Set("Content-Type", "application/json")
			c.Request.Header.Set("Authorization", "Bearer department-key")
			upstream := &httpUpstreamRecorder{resp: newJSONResponse(200, tc.response)}
			upstream.resp.Header.Set("Content-Type", "application/json")
			svc := &OpenAIGatewayService{cfg: &config.Config{}, httpUpstream: upstream}
			account := &Account{ID: 7, Name: "AT-CHANNEL-t9", Platform: PlatformOpenAI, Type: AccountTypeAPIKey,
				Credentials: map[string]any{"base_url": "https://t9-fixture.openai.azure.com/openai/v1", "api_key": "resource-key", "anytoken_azure_auth": "api_key",
					"openai_capabilities": []any{"chat_completions"}, "model_mapping": map[string]any{"gpt-ada": "Voyager-T9-prod"}},
				Extra: map[string]any{"openai_responses_mode": tc.mode}}
			require.True(t, account.IsModelSupported("gpt-ada"))
			require.False(t, account.SupportsOpenAIEndpointCapability(OpenAIEndpointCapabilityEmbeddings))
			var result *OpenAIForwardResult
			var err error
			if tc.endpoint == "responses" {
				result, err = svc.Forward(context.Background(), c, account, body)
			} else {
				result, err = svc.ForwardAsChatCompletions(context.Background(), c, account, body, "", "")
			}
			require.NoError(t, err)
			require.Equal(t, "https://t9-fixture.openai.azure.com/openai/v1/"+tc.endpoint, upstream.lastReq.URL.String())
			require.Empty(t, upstream.lastReq.Header.Values("Authorization"))
			require.Equal(t, []string{"resource-key"}, upstream.lastReq.Header.Values("api-key"))
			require.True(t, HTTPUpstreamRedirectsDisabled(upstream.lastReq.Context()))
			if tc.endpoint == "responses" {
				require.Equal(t, "high", gjson.GetBytes(upstream.lastBody, "reasoning.effort").String())
			}
			require.Equal(t, "Voyager-T9-prod", gjson.GetBytes(upstream.lastBody, "model").String())
			require.Equal(t, "gpt-ada", result.Model)
			require.Equal(t, "Voyager-T9-prod", result.UpstreamModel)
			require.EqualValues(t, 4, result.Usage.InputTokens)
			require.EqualValues(t, 1, result.Usage.OutputTokens)
		})
	}
}

type testAzureCredential struct {
	calls  int
	scopes []string
}

func (c *testAzureCredential) GetToken(ctx context.Context, opts policy.TokenRequestOptions) (azcore.AccessToken, error) {
	c.calls++
	c.scopes = opts.Scopes
	return azcore.AccessToken{Token: "temporary-token", ExpiresOn: time.Now().Add(time.Hour)}, nil
}

func TestAnyTokenAzureEntra(t *testing.T) {
	const base = "https://fixture.openai.azure.com/openai/v1"
	a := &Account{Name: "AT-CHANNEL-fixture", Type: AccountTypeAPIKey, Platform: PlatformOpenAI,
		Credentials: map[string]any{"base_url": base, "api_key": "anytoken-entra-managed", "anytoken_azure_auth": "entra", "anytoken_azure_api_version": "2025-04-01-preview"}}
	req, _ := http.NewRequest("POST", base+"/responses", nil)
	req.Header.Set("api-key", "invalid")
	cred := &testAzureCredential{}
	provider := func() (azcore.TokenCredential, error) { return cred, nil }
	t.Setenv("ANYTOKEN_AZURE_ENTRA_HOSTS", "another.openai.azure.com")
	_, err := prepareAzureRequest(req, a, provider)
	require.Error(t, err)
	require.Zero(t, cred.calls)
	t.Setenv("ANYTOKEN_AZURE_ENTRA_HOSTS", "fixture.openai.azure.com")
	out, err := prepareAzureRequest(req, a, provider)
	require.NoError(t, err)
	require.Equal(t, "https://fixture.openai.azure.com/openai/responses?api-version=2025-04-01-preview", out.URL.String())
	require.Equal(t, "Bearer temporary-token", out.Header.Get("Authorization"))
	require.Empty(t, out.Header.Values("api-key"))
	require.Equal(t, []string{"https://cognitiveservices.azure.com/.default"}, cred.scopes)
	require.Empty(t, req.Header.Get("Authorization"))
	require.True(t, HTTPUpstreamRedirectsDisabled(out.Context()))
	a.Credentials["anytoken_azure_api_version"] = "2025-01-01&x=y"
	_, err = prepareAzureRequest(req, a, provider)
	require.Error(t, err)
	require.Equal(t, 1, cred.calls)
}
