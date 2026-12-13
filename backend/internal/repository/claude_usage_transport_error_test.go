//go:build unit

package repository

import (
	"context"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"

	infraerrors "github.com/Wei-Shaw/sub2api/internal/pkg/errors"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/stretchr/testify/require"
)

func TestClaudeUsageFetch_ProxyFailureReturnsTransportContractError(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := ln.Addr().(*net.TCPAddr).Port
	require.NoError(t, ln.Close())

	fetcher := &claudeUsageService{usageURL: "http://example.com/api/oauth/usage", allowPrivateHosts: true}
	_, err = fetcher.FetchUsage(context.Background(), "at", "http://127.0.0.1:"+strconv.Itoa(port))

	code, status := infraerrors.ToHTTP(err)
	require.Equal(t, http.StatusBadGateway, code)
	require.Equal(t, service.UsageTransportErrorReason, status.Reason)
	require.True(t, strings.HasPrefix(status.Message, service.UsageTransportErrorPrefix), status.Message)
	require.Contains(t, strings.ToLower(status.Message), "connection refused")
}

func TestClaudeUsageFetch_UpstreamHTTPErrorKeepsOriginalShape(t *testing.T) {
	srv := newLocalTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "denied")
	}))
	defer srv.Close()

	fetcher := &claudeUsageService{usageURL: srv.URL, allowPrivateHosts: true}
	_, err := fetcher.FetchUsage(context.Background(), "at", "")

	code, status := infraerrors.ToHTTP(err)
	require.Equal(t, http.StatusInternalServerError, code)
	require.Equal(t, "UPSTREAM_ERROR", status.Reason)
	require.Contains(t, status.Message, "status 403")
}
