//go:build unit

package service

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	infraerrors "github.com/Wei-Shaw/sub2api/internal/pkg/errors"
	"github.com/stretchr/testify/require"
)

// closedLocalPort 返回一个刚释放、当前无人监听的本地端口，用来制造确定的"代理连接被拒"。
func closedLocalPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := ln.Addr().(*net.TCPAddr).Port
	require.NoError(t, ln.Close())
	return port
}

func deadLocalProxy(t *testing.T) *Proxy {
	return &Proxy{ID: 9, Protocol: "http", Host: "127.0.0.1", Port: closedLocalPort(t), Status: StatusActive}
}

func TestIsUpstreamTransportFailure(t *testing.T) {
	t.Parallel()
	proxyConnect := &url.Error{Op: "Get", URL: "https://api.anthropic.com/api/oauth/usage", Err: &net.OpError{
		Op: "proxyconnect", Net: "tcp", Err: errors.New("connect: connection refused"),
	}}
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"proxyconnect url error", proxyConnect, true},
		{"wrapped proxyconnect", fmt.Errorf("request failed: %w", proxyConnect), true},
		{"deadline", context.DeadlineExceeded, true},
		{"tls dialer 407", errors.New("proxy CONNECT failed: 407 Proxy Authentication Required"), true},
		{"socks dialer", errors.New("socks connect tcp 1.2.3.4:1080->api.anthropic.com:443: unknown error"), true},
		{"client cancel", &url.Error{Op: "Get", URL: "https://x", Err: context.Canceled}, false},
		{"bad proxy url", &url.Error{Op: "parse", URL: "://bad", Err: errors.New("missing protocol scheme")}, false},
		{"upstream http error", infraerrors.New(http.StatusInternalServerError, "UPSTREAM_ERROR", "API returned status 500"), false},
		{"decode error", errors.New("decode response failed: invalid character"), false},
	}
	for _, tc := range cases {
		require.Equal(t, tc.want, IsUpstreamTransportFailure(tc.err), tc.name)
	}
}

func TestNewUsageTransportError_ContractShape(t *testing.T) {
	t.Parallel()
	raw := fmt.Errorf("dial: %w", context.DeadlineExceeded)
	err := NewUsageTransportError(raw)

	code, status := infraerrors.ToHTTP(err)
	require.Equal(t, http.StatusBadGateway, code)
	require.Equal(t, "UPSTREAM_TRANSPORT_ERROR", status.Reason)
	require.Equal(t, "upstream transport error (proxy/network): "+raw.Error(), status.Message)
	require.ErrorIs(t, err, context.DeadlineExceeded, "cause must stay inspectable for cache decisions")

	require.Equal(t, status.Message, batchUsageErrorMessage(err))
	httpErr := infraerrors.New(http.StatusInternalServerError, "UPSTREAM_ERROR", "API returned status 401: nope")
	require.Equal(t, httpErr.Error(), batchUsageErrorMessage(httpErr), "HTTP errors keep their old batch text")
}

func openAIAccountBehindDeadProxy(t *testing.T, id int64) Account {
	proxy := deadLocalProxy(t)
	return Account{
		ID:          id,
		Platform:    PlatformOpenAI,
		Type:        AccountTypeOAuth,
		Credentials: map[string]any{"access_token": "at"},
		ProxyID:     &proxy.ID,
		Proxy:       proxy,
	}
}

func TestAccountUsageService_GetOpenAIUsage_ProxyFailureReturnsTransportError(t *testing.T) {
	t.Parallel()
	account := openAIAccountBehindDeadProxy(t, 8101)
	svc := &AccountUsageService{usageLogRepo: &usageBatchLogRepoStub{}}

	usage, err := svc.getOpenAIUsage(context.Background(), &account, true)

	require.Nil(t, usage)
	code, status := infraerrors.ToHTTP(err)
	require.Equal(t, http.StatusBadGateway, code)
	require.Equal(t, UsageTransportErrorReason, status.Reason)
	require.True(t, strings.HasPrefix(status.Message, UsageTransportErrorPrefix), status.Message)
	require.Contains(t, status.Message, "127.0.0.1:"+strconv.Itoa(account.Proxy.Port))
}

func TestAccountUsageService_GetUsageBatch_ProxyFailureUsesContractMessage(t *testing.T) {
	t.Parallel()
	repo := &stubOpenAIAccountRepo{accounts: []Account{openAIAccountBehindDeadProxy(t, 8102)}}
	svc := &AccountUsageService{accountRepo: repo, usageLogRepo: &usageBatchLogRepoStub{}, cache: NewUsageCache()}

	usageByAccount, errorsByAccount, err := svc.GetUsageBatch(context.Background(), []int64{8102}, true)

	require.NoError(t, err)
	require.Nil(t, usageByAccount[8102])
	require.True(t, strings.HasPrefix(errorsByAccount[8102], UsageTransportErrorPrefix), errorsByAccount[8102])
	require.Contains(t, strings.ToLower(errorsByAccount[8102]), "connection refused")
}
