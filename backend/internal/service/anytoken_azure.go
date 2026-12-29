package service

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	cache "github.com/patrickmn/go-cache"
)

// A single gateway identity. Reuse the SDK credential for token caching and refresh.
// Do not fall back to a developer's local CLI identity on a server.
var gatewayAzureCredential = sync.OnceValues(func() (azcore.TokenCredential, error) {
	if os.Getenv("AZURE_FEDERATED_TOKEN_FILE") != "" {
		return azidentity.NewWorkloadIdentityCredential(nil)
	}
	if os.Getenv("AZURE_CLIENT_SECRET") != "" || os.Getenv("AZURE_CLIENT_CERTIFICATE_PATH") != "" {
		return azidentity.NewEnvironmentCredential(nil)
	}
	options := &azidentity.ManagedIdentityCredentialOptions{}
	if id := os.Getenv("AZURE_CLIENT_ID"); id != "" {
		options.ID = azidentity.ClientID(id)
	}
	return azidentity.NewManagedIdentityCredential(options)
})

func managedAzureAccount(a *Account) bool {
	return a != nil && a.IsOpenAIApiKey() && strings.HasPrefix(a.Name, "AT-CHANNEL-") && a.GetCredential("anytoken_azure_auth") != ""
}

var azureDateVersion = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}(-preview)?$`)

func allowedEntraResource(host string) bool {
	for _, entry := range strings.Split(os.Getenv("ANYTOKEN_AZURE_ENTRA_HOSTS"), ",") {
		if host != "" && strings.EqualFold(host, strings.TrimSpace(entry)) {
			return true
		}
	}
	return false
}

// Check the final destination just before transport. The gateway's independent
// allowlist prevents a channel edit from borrowing its identity for another resource.
func prepareAzureRequest(req *http.Request, a *Account, credential func() (azcore.TokenCredential, error)) (*http.Request, error) {
	if !managedAzureAccount(a) {
		return req, nil
	}
	u := req.URL
	host := strings.ToLower(u.Hostname())
	if u.Scheme != "https" || u.User != nil || u.Port() != "" ||
		!(strings.HasSuffix(host, ".openai.azure.com") || strings.HasSuffix(host, ".services.ai.azure.com") || strings.HasSuffix(host, ".cognitiveservices.azure.com")) ||
		a.GetOpenAIBaseURL() != "https://"+u.Host+"/openai/v1" ||
		(req.Host != "" && req.Host != u.Host) || !strings.HasPrefix(u.Path, "/openai/v1/") {
		return nil, errors.New("invalid Azure OpenAI destination")
	}
	req = req.Clone(WithHTTPUpstreamRedirectsDisabled(req.Context()))
	if err := configureAzureRoute(req, a); err != nil {
		return nil, err
	}
	req.Header.Del("Authorization")
	req.Header.Del("api-key")
	switch a.GetCredential("anytoken_azure_auth") {
	case "api_key":
		key := a.GetCredential("api_key")
		if key == "" || key == "anytoken-entra-managed" {
			return nil, errors.New("missing Azure resource key")
		}
		req.Header.Set("api-key", key)
	case "entra", "supplier_entra":
		var cred azcore.TokenCredential
		var err error
		if a.GetCredential("anytoken_azure_auth") == "supplier_entra" {
			// A missing supplier credential must never fall back to a gateway identity.
			cred, err = supplierAzureCredential(a)
		} else {
			if !allowedEntraResource(host) {
				return nil, errors.New("Azure resource not authorized for gateway identity")
			}
			cred, err = azureCredentialForResource(host, credential)
		}
		if err != nil {
			return nil, errors.New("Azure gateway identity unavailable")
		}
		ctx, cancel := context.WithTimeout(req.Context(), 15*time.Second)
		defer cancel()
		token, err := cred.GetToken(ctx, policy.TokenRequestOptions{Scopes: []string{"https://cognitiveservices.azure.com/.default"}})
		if err != nil || token.Token == "" || !token.ExpiresOn.After(time.Now()) {
			if parentErr := req.Context().Err(); parentErr != nil {
				return nil, parentErr
			}
			return nil, errors.New("Azure identity token unavailable")
		}
		req.Header.Set("Authorization", "Bearer "+token.Token)
	default:
		return nil, errors.New("unsupported Azure authentication mode")
	}
	return req, nil
}

// Optional per-resource service principals. Bind credentials to a configured
// resource host on the server, never accept a client-supplied login endpoint.
var resourceAzureCredentials sync.Map

func azureCredentialForResource(host string, fallback func() (azcore.TokenCredential, error)) (azcore.TokenCredential, error) {
	raw := os.Getenv("ANYTOKEN_AZURE_ENTRA_PROFILES")
	if raw == "" {
		return fallback()
	}
	var profiles map[string]struct{ TenantID, ClientID, ClientSecret string }
	if json.Unmarshal([]byte(raw), &profiles) != nil {
		return nil, errors.New("invalid Azure identity profiles")
	}
	profile, found := profiles[host]
	if !found {
		return fallback()
	}
	if profile.TenantID == "" || profile.ClientID == "" || profile.ClientSecret == "" {
		return nil, errors.New("incomplete Azure identity profile")
	}
	result, _ := resourceAzureCredentials.LoadOrStore(host, sync.OnceValues(func() (azcore.TokenCredential, error) {
		return azidentity.NewClientSecretCredential(profile.TenantID, profile.ClientID, profile.ClientSecret, nil)
	}))
	return result.(func() (azcore.TokenCredential, error))()
}

var supplierAzureCredentials = cache.New(time.Hour, 5*time.Minute)
var supplierAzureGUID = regexp.MustCompile(`(?i)^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

func supplierAzureCredential(a *Account) (azcore.TokenCredential, error) {
	tenant, client, secret := a.GetCredential("tenant_id"), a.GetCredential("client_id"), a.GetCredential("client_secret")
	if !supplierAzureGUID.MatchString(tenant) || !supplierAzureGUID.MatchString(client) || len(secret) < 12 {
		return nil, errors.New("invalid supplier identity")
	}
	binding := strings.Join([]string{a.Name, a.GetOpenAIBaseURL(), tenant, client, secret}, "\x00")
	key := fmt.Sprintf("%x", sha256.Sum256([]byte(binding)))
	if v, ok := supplierAzureCredentials.Get(key); ok {
		return v.(azcore.TokenCredential), nil
	}
	cred, err := azidentity.NewClientSecretCredential(tenant, client, secret, nil)
	if err != nil {
		return nil, err
	}
	supplierAzureCredentials.SetDefault(key, cred)
	return cred, nil
}
