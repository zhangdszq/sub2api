//go:build unit

package service

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/antigravity"
	infraerrors "github.com/Wei-Shaw/sub2api/internal/pkg/errors"
	"github.com/Wei-Shaw/sub2api/internal/pkg/oauth"
	"github.com/stretchr/testify/require"
)

type oauthExchangeProxyRepo struct {
	ProxyRepository
	proxies map[int64]*Proxy
	err     error
}

func (r *oauthExchangeProxyRepo) GetByID(_ context.Context, id int64) (*Proxy, error) {
	if r.err != nil {
		return nil, r.err
	}
	if p, ok := r.proxies[id]; ok {
		return p, nil
	}
	return nil, ErrProxyNotFound
}

// recordingClaudeOAuthClient 记录是否真的发起了换码请求；查不到代理时绝不能发起。
type recordingClaudeOAuthClient struct {
	ClaudeOAuthClient
	exchangeCalls int
	proxyURL      string
}

func (c *recordingClaudeOAuthClient) ExchangeCodeForToken(_ context.Context, _, _, _, proxyURL string, _ bool) (*oauth.TokenResponse, error) {
	c.exchangeCalls++
	c.proxyURL = proxyURL
	return &oauth.TokenResponse{AccessToken: "at", ExpiresIn: 3600}, nil
}

func requireProxyNotFound(t *testing.T, err error) {
	t.Helper()
	code, status := infraerrors.ToHTTP(err)
	require.Equal(t, http.StatusBadRequest, code)
	require.Equal(t, "PROXY_NOT_FOUND", status.Reason)
}

func TestClaudeOAuthExchangeCode_UnknownProxyIDIsRejected(t *testing.T) {
	client := &recordingClaudeOAuthClient{}
	svc := NewOAuthService(&oauthExchangeProxyRepo{}, client)
	t.Cleanup(svc.Stop)
	svc.sessionStore.Set("sid", &oauth.OAuthSession{State: "st", CodeVerifier: "cv", Scope: oauth.ScopeOAuth, CreatedAt: time.Now()})
	missing := int64(404)

	_, err := svc.ExchangeCode(context.Background(), &ExchangeCodeInput{SessionID: "sid", Code: "code", ProxyID: &missing})

	requireProxyNotFound(t, err)
	require.Zero(t, client.exchangeCalls, "must not fall back to a direct connection")
	_, stillThere := svc.sessionStore.Get("sid")
	require.True(t, stillThere, "a rejected exchange keeps the session for a corrected retry")
}

func TestClaudeOAuthExchangeCode_KnownProxyIsUsed(t *testing.T) {
	client := &recordingClaudeOAuthClient{}
	repo := &oauthExchangeProxyRepo{proxies: map[int64]*Proxy{7: {ID: 7, Protocol: "http", Host: "10.0.0.7", Port: 3128}}}
	svc := NewOAuthService(repo, client)
	t.Cleanup(svc.Stop)
	svc.sessionStore.Set("sid", &oauth.OAuthSession{State: "st", CodeVerifier: "cv", Scope: oauth.ScopeOAuth, CreatedAt: time.Now()})
	proxyID := int64(7)

	_, err := svc.ExchangeCode(context.Background(), &ExchangeCodeInput{SessionID: "sid", Code: "code", ProxyID: &proxyID})

	require.NoError(t, err)
	require.Equal(t, "http://10.0.0.7:3128", client.proxyURL)
}

func TestAntigravityOAuthExchangeCode_UnknownProxyIDIsRejected(t *testing.T) {
	svc := NewAntigravityOAuthService(&oauthExchangeProxyRepo{})
	t.Cleanup(svc.Stop)
	svc.sessionStore.Set("sid", &antigravity.OAuthSession{State: "st", CodeVerifier: "cv", CreatedAt: time.Now()})
	missing := int64(404)

	_, err := svc.ExchangeCode(context.Background(), &AntigravityExchangeCodeInput{SessionID: "sid", State: "st", Code: "code", ProxyID: &missing})

	requireProxyNotFound(t, err)
}

func TestResolveOAuthExchangeProxyURL_LookupFailureIsNotReportedAsMissing(t *testing.T) {
	t.Parallel()
	id := int64(5)
	_, err := resolveOAuthExchangeProxyURL(context.Background(), &oauthExchangeProxyRepo{err: errors.New("db down")}, &id, "")
	require.Error(t, err)
	require.NotEqual(t, "PROXY_NOT_FOUND", infraerrors.Reason(err))

	got, err := resolveOAuthExchangeProxyURL(context.Background(), nil, nil, "socks5h://session:1080")
	require.NoError(t, err)
	require.Equal(t, "socks5h://session:1080", got, "no proxy_id keeps the session proxy")
}
