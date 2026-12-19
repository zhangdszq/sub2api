package service

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// No proxy or redirect may see an internal credential. Connections are pooled.
var dualAuthorityClient = &http.Client{
	Transport:     &http.Transport{Proxy: nil, MaxIdleConns: 32, MaxIdleConnsPerHost: 8, IdleConnTimeout: 30 * time.Second, TLSHandshakeTimeout: 300 * time.Millisecond},
	Timeout:       500 * time.Millisecond,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// An authority failure must only disable the optional transform. The caller is
// responsible for resolving and retaining the original authenticated ZERO mode.
func dualAnchorAuthorityAllows(ctx context.Context, cfg dualAnchorConfig, id dualAnchorIdentity, client *http.Client) bool {
	if ctx == nil {
		return false
	}
	base, err := url.Parse(cfg.authorityURL)
	if err != nil || base == nil || base.Scheme != "https" || base.Hostname() == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" || (base.Path != "" && base.Path != "/") || strings.TrimSpace(cfg.namespace) == "" || cfg.namespace != strings.TrimSpace(cfg.namespace) || id.key <= 0 || id.user <= 0 {
		return false
	}
	bridge := strings.TrimSpace(os.Getenv(anyTokenBridgeTokenEnv))
	issuer := strings.TrimSpace(os.Getenv("ANYTOKEN_DUAL_ANCHOR_AUTHORITY_TOKEN"))
	if bridge == "" || issuer == "" || bridge == issuer {
		return false
	}
	base.Path = "/api/internal/dual-anchor-policy"
	query := url.Values{"namespace": {cfg.namespace}, "userId": {strconv.FormatInt(id.user, 10)}, "keyId": {strconv.FormatInt(id.key, 10)}}
	base.RawQuery = query.Encode()
	requestCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, base.String(), nil)
	if err != nil {
		return false
	}
	req.Header.Set("X-AnyToken-Bridge-Token", bridge)
	req.Header.Set("X-AnyToken-Dual-Authority-Token", issuer)
	if client == nil {
		client = dualAuthorityClient
	}
	// Even an injected test client must not follow credential-bearing redirects.
	localClient := *client
	localClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := localClient.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
	if err != nil || len(data) > 4096 {
		return false
	}
	var parsed struct {
		Allow *bool `json:"allow"`
	}
	if json.Unmarshal(data, &parsed) != nil || parsed.Allow == nil {
		return false
	}
	return *parsed.Allow
}
