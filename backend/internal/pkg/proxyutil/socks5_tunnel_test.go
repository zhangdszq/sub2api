package proxyutil_test

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/Wei-Shaw/sub2api/internal/pkg/proxyutil"
	"github.com/Wei-Shaw/sub2api/internal/pkg/tlsfingerprint"
)

type dialResult struct {
	conn net.Conn
	err  error
}

// The loopback peer acknowledges no protocol bytes until the test explicitly
// tells it to. The destination is never contacted.
func beginSOCKS5Dial(t *testing.T, ctx context.Context, customTLS bool) (net.Conn, <-chan dialResult) {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	require.NoError(t, listener.SetDeadline(time.Now().Add(3*time.Second)))

	proxyURL := &url.URL{Scheme: "socks5h", Host: listener.Addr().String()}
	transport := &http.Transport{}
	require.NoError(t, proxyutil.ConfigureTransportProxy(transport, proxyURL))
	dial := transport.DialContext
	if customTLS {
		dial = tlsfingerprint.NewSOCKS5ProxyDialer(nil, proxyURL).DialTLSContext
	}
	result := make(chan dialResult, 1)
	go func() {
		conn, err := dial(ctx, "tcp", "127.0.0.1:443")
		result <- dialResult{conn, err}
	}()
	peer, err := listener.Accept()
	require.NoError(t, err)
	t.Cleanup(func() { peer.Close() })
	require.NoError(t, peer.SetDeadline(time.Now().Add(3*time.Second)))
	var greeting [3]byte
	_, err = io.ReadFull(peer, greeting[:])
	require.NoError(t, err)
	require.Equal(t, [3]byte{5, 1, 0}, greeting)
	return peer, result
}

func acceptSOCKS5Tunnel(t *testing.T, peer net.Conn) {
	t.Helper()
	_, err := peer.Write([]byte{5, 0})
	require.NoError(t, err)
	var connect [10]byte
	_, err = io.ReadFull(peer, connect[:])
	require.NoError(t, err)
	require.Equal(t, [10]byte{5, 1, 0, 1, 127, 0, 0, 1, 1, 187}, connect)
	_, err = peer.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
	require.NoError(t, err)
}

func TestSOCKS5StalledNegotiationClosesProxyConnection(t *testing.T) {
	for _, tc := range []struct {
		name      string
		customTLS bool
		deadline  bool
	}{
		{"plain_cancel", false, false},
		{"plain_deadline", false, true},
		{"custom_tls_cancel", true, false},
		{"custom_tls_deadline", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var ctx context.Context
			var cancel context.CancelFunc
			if tc.deadline {
				ctx, cancel = context.WithTimeout(t.Context(), 300*time.Millisecond)
			} else {
				ctx, cancel = context.WithCancel(t.Context())
			}
			defer cancel()
			peer, result := beginSOCKS5Dial(t, ctx, tc.customTLS)
			if !tc.deadline {
				cancel()
			}
			_, err := peer.Read(make([]byte, 1))
			require.ErrorIs(t, err, io.EOF, "the stalled proxy socket must close")
			dialErr := (<-result).err
			if tc.deadline {
				var timeout net.Error
				require.ErrorAs(t, dialErr, &timeout)
				require.True(t, timeout.Timeout())
			} else {
				require.ErrorIs(t, dialErr, context.Canceled)
			}
		})
	}
}

func TestSOCKS5TLSHandshakeCancellationClosesTunnel(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	peer, result := beginSOCKS5Dial(t, ctx, true)
	acceptSOCKS5Tunnel(t, peer)
	_, err := io.ReadFull(peer, make([]byte, 1))
	require.NoError(t, err)
	cancel()
	_, err = io.Copy(io.Discard, peer)
	require.NoError(t, err, "TLS cancellation must close the tunnel")
	require.Error(t, (<-result).err)
}

func TestSOCKS5EstablishedTunnelOutlivesDialDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	peer, result := beginSOCKS5Dial(t, ctx, false)
	acceptSOCKS5Tunnel(t, peer)
	res := <-result
	require.NoError(t, res.err)
	defer res.conn.Close()

	<-ctx.Done()
	_, err := peer.Write([]byte("ok"))
	require.NoError(t, err)
	var response [2]byte
	_, err = io.ReadFull(res.conn, response[:])
	require.NoError(t, err)
	require.Equal(t, "ok", string(response[:]))
}

// net/http detaches the original request deadline while dialing a pooled
// connection. Exercise the actual 10s default with a deadline-free dial context.
func TestSOCKS5SetupTimeoutWithoutCallerDeadline(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the default SOCKS5 setup timeout")
	}
	for _, tc := range []struct {
		name      string
		customTLS bool
	}{
		{"stalled_socks_negotiation", false},
		{"stalled_tls_handshake", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			peer, result := beginSOCKS5Dial(t, context.Background(), tc.customTLS)
			require.NoError(t, peer.SetDeadline(time.Now().Add(proxyutil.ProxySetupTimeout+3*time.Second)))
			if tc.customTLS {
				acceptSOCKS5Tunnel(t, peer)
				_, err := io.ReadFull(peer, make([]byte, 1))
				require.NoError(t, err)
			}
			_, err := io.Copy(io.Discard, peer)
			require.NoError(t, err, "the client must close the connection by its own deadline")
			var timeout net.Error
			require.ErrorAs(t, (<-result).err, &timeout)
			require.True(t, timeout.Timeout())
		})
	}
}
