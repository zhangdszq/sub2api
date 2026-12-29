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
			c.Set("api_key", &APIKey{ID: 1})
			account := &Account{ID: 7, Name: "AT-CHANNEL-t9", Platform: PlatformOpenAI, Type: AccountTypeAPIKey,
				Credentials: map[string]any{"base_url": "https://t9-fixture.openai.azure.com/openai/v1", "api_key": "resource-key", "anytoken_azure_auth": "api_key",
					"openai_capabilities": []any{"chat_completions"}, "model_mapping": map[string]any{"gpt-ada": "Voyager-T9-prod"}},
				Extra: map[string]any{"openai_responses_mode": tc.mode, "anytoken_forwarding": map[string]any{"requestBody": true, "responseBody": true, "azure": map[string]any{"perRequest": 0.01}}}}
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

type unavailableAzureCredential struct{}

func (unavailableAzureCredential) GetToken(context.Context, policy.TokenRequestOptions) (azcore.AccessToken, error) {
	return azcore.AccessToken{}, context.DeadlineExceeded
}
func TestAnyTokenAzureCatalogAndCancellation(t *testing.T) {
	const base = "https://fixture.openai.azure.com/openai/v1"
	a := &Account{Name: "AT-CHANNEL-fixture", Type: AccountTypeAPIKey, Platform: PlatformOpenAI, Credentials: map[string]any{"base_url": base, "api_key": "anytoken-entra-managed", "anytoken_azure_auth": "entra", "anytoken_azure_api_version": "2025-04-01-preview", "model_mapping": map[string]any{"gpt-ada": "Voyager-T9-prod"}}}
	s := &OpenAIGatewayService{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, codex := range []bool{true, false} {
		var m *OpenAIModelsResponse
		var err error
		if codex {
			m, err = s.FetchCodexModelsManifest(ctx, a, "", "")
		} else {
			m, err = s.FetchOpenAIModelsList(ctx, a)
		}
		require.NoError(t, err)
		b, err := projectAccountModelsBody(m.Body, a, nil, codex)
		require.NoError(t, err)
		require.Contains(t, string(b), "gpt-ada")
		require.NotContains(t, string(b), "Voyager-T9-prod")
	}
	_, err := buildOpenAIAPIKeyModelsRequest(ctx, a, nil)
	require.Error(t, err)
	req, _ := http.NewRequestWithContext(ctx, "POST", base+"/responses", nil)
	t.Setenv("ANYTOKEN_AZURE_ENTRA_HOSTS", "fixture.openai.azure.com")
	provider := func() (azcore.TokenCredential, error) { return unavailableAzureCredential{}, nil }
	_, err = prepareAzureRequest(req, a, provider)
	require.Error(t, err)
	require.Equal(t, upstreamTransportTransient, classifyUpstreamTransportError(err))
	cancel()
	_, err = prepareAzureRequest(req, a, provider)
	require.True(t, isClientCanceledTransportError(ctx, err))
}

func TestAnyTokenAzureUsageSKU(t *testing.T) {
	a := &Account{ID: 7, Name: "AT-CHANNEL-test", Type: AccountTypeAPIKey, Platform: PlatformOpenAI, Credentials: map[string]any{"anytoken_azure_auth": "api_key"}}
	repo := &openAIRecordUsageLogRepoStub{inserted: true}
	s := newOpenAIRecordUsageServiceWithBillingRepoForTest(repo, &openAIRecordUsageBillingRepoStub{}, &openAIRecordUsageUserRepoStub{}, &openAIRecordUsageSubRepoStub{}, nil)
	s.billingService = NewBillingService(&config.Config{}, &PricingService{pricingData: map[string]*LiteLLMModelPricing{"gpt-ada": {InputCostPerToken: 0.001, OutputCostPerToken: 0.002}, "gpt-ada-deployment": {InputCostPerToken: 0.5}}})
	ch := &Channel{ID: 1, Status: StatusActive, AccountStatsPricingRules: []AccountStatsPricingRule{{AccountIDs: []int64{a.ID}, Pricing: []ChannelModelPricing{{Platform: a.Platform, Models: []string{"gpt-ada"}, BillingMode: BillingModeToken, InputPrice: float64Ptr(0.01)}}}}}
	s.channelService = newTestChannelServiceForStats(t, ch, 10, a.Platform)
	s.resolver = NewModelPricingResolver(s.channelService, s.billingService)
	gid := int64(10)
	r := &OpenAIForwardResult{RequestID: "req-azure", Model: "gpt-ada", UpstreamModel: "gpt-ada-deployment"}
	r.Usage.InputTokens = 4
	require.NoError(t, s.RecordUsage(context.Background(), &OpenAIRecordUsageInput{Result: r, Account: a, User: &User{ID: 601}, APIKey: &APIKey{ID: 501, GroupID: &gid, Group: &Group{ID: gid, Platform: a.Platform, RateMultiplier: 1}}}))
	require.InDelta(t, 0.004, repo.lastLog.TotalCost, 1e-12)
	require.NotNil(t, repo.lastLog.AccountStatsCost)
	require.InDelta(t, 0.04, *repo.lastLog.AccountStatsCost, 1e-12)
}

func TestAnyTokenAzureWSCompatibility(t *testing.T) {
	cfg := &config.Config{}
	ws := &cfg.Gateway.OpenAIWS
	ws.Enabled, ws.APIKeyEnabled, ws.ResponsesWebsocketsV2 = true, true, true
	svc := &OpenAIGatewayService{cfg: cfg}
	for _, auth := range []string{"api_key", "entra"} {
		for _, protocol := range []string{"force_chat_completions", "force_responses", ""} {
			a := &Account{Name: "AT-CHANNEL-azure", Type: AccountTypeAPIKey, Platform: PlatformOpenAI, Concurrency: 1,
				Credentials: map[string]any{"anytoken_azure_auth": auth}, Extra: map[string]any{"openai_responses_mode": protocol, "openai_apikey_responses_websockets_v2_enabled": true}}
			for _, v2 := range []bool{false, true} {
				ws.ModeRouterV2Enabled = v2
				for _, mode := range []string{"off", "ctx_pool", "passthrough", "http_bridge"} {
					a.Extra["openai_apikey_responses_websockets_v2_mode"] = mode
					require.Equal(t, OpenAIUpstreamTransportHTTPSSE, NewOpenAIWSProtocolResolver(cfg).Resolve(a).Transport)
					require.False(t, svc.isOpenAIAccountTransportCompatible(a, OpenAIUpstreamTransportResponsesWebsocketV2))
					require.Equal(t, v2 && protocol == "force_responses" && mode != "off", svc.isOpenAIAccountTransportCompatible(a, OpenAIUpstreamTransportResponsesWebsocketV2Ingress))
					_, err := svc.buildOpenAIResponsesWSURL(a)
					require.Error(t, err)
				}
			}
		}
	}
}

func TestAnyTokenSupplierAzureIdentity(t *testing.T) {
	const base = "https://fixture.openai.azure.com/openai/v1"
	a := &Account{Name: "AT-CHANNEL-offer", Type: AccountTypeAPIKey, Platform: PlatformOpenAI,
		Credentials: map[string]any{"base_url": base, "api_key": "anytoken-entra-managed", "anytoken_azure_auth": "supplier_entra"}}
	req, _ := http.NewRequest("POST", base+"/responses", nil)
	t.Setenv("ANYTOKEN_AZURE_ENTRA_HOSTS", "fixture.openai.azure.com")
	_, err := prepareAzureRequest(req, a, func() (azcore.TokenCredential, error) { t.Fatal("platform identity used"); return nil, nil })
	require.Error(t, err)
	a.Credentials["tenant_id"] = "00000000-0000-0000-0000-000000000001"
	a.Credentials["client_id"] = "00000000-0000-0000-0000-000000000002"
	a.Credentials["client_secret"] = "supplier-fixture-secret"
	first, err := supplierAzureCredential(a)
	require.NoError(t, err)
	next, err := supplierAzureCredential(a)
	require.NoError(t, err)
	require.Same(t, first, next)
	a.Credentials["client_secret"] = "supplier-rotated-secret"
	rotated, err := supplierAzureCredential(a)
	require.NoError(t, err)
	require.NotSame(t, first, rotated)
	a.Name = "AT-CHANNEL-other"
	other, err := supplierAzureCredential(a)
	require.NoError(t, err)
	require.NotSame(t, rotated, other)
}
