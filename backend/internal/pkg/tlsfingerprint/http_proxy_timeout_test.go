package tlsfingerprint

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/Wei-Shaw/sub2api/internal/pkg/proxyutil"
)

func TestHTTPProxySetupStopsAndClosesSocket(t *testing.T) {
	for _, tc := range []struct {
		name           string
		allowConnect   bool
		timeout        time.Duration
		cancelManually bool
	}{
		{"CONNECT_cancel", false, 0, true},
		{"CONNECT_deadline", false, 300 * time.Millisecond, false},
		{"CONNECT_default_timeout", false, 0, false},
		{"TLS_cancel", true, 0, true},
		{"TLS_deadline", true, 300 * time.Millisecond, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if !tc.cancelManually && tc.timeout == 0 && testing.Short() {
				t.Skip("waits for the default proxy setup timeout")
			}
			listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			require.NoError(t, err)
			defer listener.Close()
			require.NoError(t, listener.SetDeadline(time.Now().Add(3*time.Second)))
			d := NewHTTPProxyDialer(nil, &url.URL{Scheme: "http", Host: listener.Addr().String()})
			var ctx context.Context
			var cancel context.CancelFunc
			if tc.timeout > 0 {
				ctx, cancel = context.WithTimeout(t.Context(), tc.timeout)
			} else {
				ctx, cancel = context.WithCancel(t.Context())
			}
			defer cancel()
			result := make(chan error, 1)
			go func() {
				conn, err := d.DialTLSContext(ctx, "tcp", "example.invalid:443")
				if conn != nil {
					conn.Close()
				}
				result <- err
			}()

			peer, err := listener.Accept()
			require.NoError(t, err)
			defer peer.Close()
			limit := 3 * time.Second
			if !tc.cancelManually && tc.timeout == 0 {
				limit += proxyutil.ProxySetupTimeout
			}
			require.NoError(t, peer.SetDeadline(time.Now().Add(limit)))
			req, err := http.ReadRequest(bufio.NewReader(peer))
			require.NoError(t, err)
			require.Equal(t, http.MethodConnect, req.Method)
			if tc.allowConnect {
				_, err = io.WriteString(peer, "HTTP/1.1 200 Connection established\r\n\r\n")
				require.NoError(t, err)
				_, err = io.ReadFull(peer, make([]byte, 1)) // TLS handshake has started.
				require.NoError(t, err)
			}
			if tc.cancelManually {
				cancel()
			}
			_, err = io.Copy(io.Discard, peer)
			require.NoError(t, err, "client must close the pending connection")
			dialErr := <-result
			if tc.cancelManually {
				require.ErrorIs(t, dialErr, context.Canceled)
			} else {
				require.ErrorIs(t, dialErr, context.DeadlineExceeded)
			}
		})
	}
}

func TestHTTPProxyEstablishedTunnelSurvivesConnectCancellation(t *testing.T) {
	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	require.NoError(t, peer.SetDeadline(time.Now().Add(3*time.Second)))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	d := NewHTTPProxyDialer(nil, &url.URL{Scheme: "http"})
	ready := make(chan error, 1)
	go func() { ready <- d.establishTunnel(ctx, client, "example.invalid:443") }()
	_, err := http.ReadRequest(bufio.NewReader(peer))
	require.NoError(t, err)
	_, err = io.WriteString(peer, "HTTP/1.1 200 OK\r\n\r\n")
	require.NoError(t, err)
	require.NoError(t, <-ready)
	cancel()
	done := make(chan error, 1)
	go func() {
		_, err := io.WriteString(client, "ok")
		done <- err
	}()
	var reply [2]byte
	_, err = io.ReadFull(peer, reply[:])
	require.NoError(t, err)
	require.NoError(t, <-done)
	require.Equal(t, "ok", string(reply[:]))
}

func TestHTTPProxyConnectWriteCancellation(t *testing.T) {
	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	d := NewHTTPProxyDialer(nil, &url.URL{Scheme: "http"})
	result := make(chan error, 1)
	go func() { result <- d.establishTunnel(ctx, client, "example.invalid:443") }()
	// Reading only the first byte leaves the remainder of the CONNECT write blocked.
	require.NoError(t, peer.SetReadDeadline(time.Now().Add(3*time.Second)))
	_, err := io.ReadFull(peer, make([]byte, 1))
	require.NoError(t, err)
	cancel()
	select {
	case err := <-result:
		require.Error(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("cancellation did not interrupt the CONNECT write")
	}
}
