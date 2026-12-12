package admin

import (
	"context"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/pkg/antigravity"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/stretchr/testify/require"
)

func TestGatewayClientReportsNativeSettings(t *testing.T) {
	ctx := context.Background()
	a := &service.Account{Platform: service.PlatformAntigravity, Type: service.AccountTypeOAuth, Extra: map[string]any{"enable_tls_fingerprint": true, "anytoken_source_os": "macos-arm64"}}
	client := gatewayClient(ctx, a)
	require.Equal(t, antigravity.GetUserAgentForContext(ctx), client.UserAgent)
	require.False(t, client.TLSFingerprint)
	require.False(t, client.HeaderOverrides)
	a.Platform = service.PlatformAnthropic
	client = gatewayClient(ctx, a)
	require.Empty(t, client.UserAgent)
	require.True(t, client.TLSFingerprint)
}
