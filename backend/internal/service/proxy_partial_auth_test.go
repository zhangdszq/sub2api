//go:build unit

package service

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/pkg/httpclient"
	"github.com/stretchr/testify/require"
)

func TestProxyURL_PartialCredentialsAndIPv6Hosts(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		proxy Proxy
		want  string
	}{
		{"username only", Proxy{Protocol: "http", Host: "proxy.example.com", Port: 8080, Username: "token"}, "http://token@proxy.example.com:8080"},
		{"password only", Proxy{Protocol: "http", Host: "proxy.example.com", Port: 8080, Password: "secret"}, "http://:secret@proxy.example.com:8080"},
		{"socks username only", Proxy{Protocol: "socks5", Host: "socks.example.com", Port: 1080, Username: "token"}, "socks5://token@socks.example.com:1080"},
		{"bare ipv6", Proxy{Protocol: "http", Host: "2001:db8::1", Port: 3128}, "http://[2001:db8::1]:3128"},
		{"bracketed ipv6", Proxy{Protocol: "http", Host: "[2001:db8::1]", Port: 3128}, "http://[2001:db8::1]:3128"},
		{"bracketed ipv6 with auth", Proxy{Protocol: "socks5", Host: "[::1]", Port: 1080, Username: "u", Password: "p"}, "socks5://u:p@[::1]:1080"},
	}
	for _, tc := range cases {
		require.Equal(t, tc.want, tc.proxy.URL(), tc.name)
		parsed, err := url.Parse(tc.proxy.URL())
		require.NoError(t, err, tc.name)
		require.Equal(t, strconv.Itoa(tc.proxy.Port), parsed.Port(), tc.name)
	}
}

// TestProxyURL_PartialCredentialsReachOutboundRequest 确认只有用户名 / 只有密码的代理在真实出站时
// 带上 Proxy-Authorization（HTTP 代理收到的就是网关实际发出的认证头）。
func TestProxyURL_PartialCredentialsReachOutboundRequest(t *testing.T) {
	cases := []struct {
		name     string
		username string
		password string
	}{
		{"username only", "token-only", ""},
		{"password only", "", "secret-only"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotAuth := make(chan string, 1)
			proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotAuth <- r.Header.Get("Proxy-Authorization")
				w.WriteHeader(http.StatusNoContent)
			}))
			defer proxySrv.Close()
			proxyAddr, err := url.Parse(proxySrv.URL)
			require.NoError(t, err)
			port, err := strconv.Atoi(proxyAddr.Port())
			require.NoError(t, err)
			proxy := Proxy{Protocol: "http", Host: proxyAddr.Hostname(), Port: port, Username: tc.username, Password: tc.password}

			client, err := httpclient.GetClient(httpclient.Options{ProxyURL: proxy.URL(), AllowPrivateHosts: true})
			require.NoError(t, err)
			resp, err := client.Get("http://upstream.invalid/usage")
			require.NoError(t, err)
			_ = resp.Body.Close()

			want := "Basic " + base64.StdEncoding.EncodeToString([]byte(tc.username+":"+tc.password))
			require.Equal(t, want, <-gotAuth)
		})
	}
}
