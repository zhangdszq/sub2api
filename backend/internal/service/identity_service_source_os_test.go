//go:build unit

package service

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// macClientHeaders 模拟一台 macOS 员工电脑上的 Claude Code 请求头。
func macClientHeaders(ua string) http.Header {
	h := headersWithUA(ua)
	h.Set("X-Stainless-OS", "MacOS")
	h.Set("X-Stainless-Arch", "arm64")
	h.Set("X-Stainless-Package-Version", "0.200.0")
	return h
}

// controlPlaneExtra 按控制面（Sub2ApiBridgeService）的写法构造 extra，并经过一次 JSON 往返，
// 与网关从数据库读出的 map[string]any 形态一致。
func controlPlaneExtra(t *testing.T, osName, arch string) map[string]any {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"anytoken_source_os":           "windows-x64",
		"anytoken_source_os_confirmed": true,
		"header_overrides":             map[string]string{"x-stainless-os": osName, "x-stainless-arch": arch},
	})
	require.NoError(t, err)
	var extra map[string]any
	require.NoError(t, json.Unmarshal(raw, &extra))
	return extra
}

func TestGetOrCreateFingerprint_NewFingerprintUsesControlPlaneSourceOS(t *testing.T) {
	for _, accountType := range []string{AccountTypeOAuth, AccountTypeSetupToken} {
		cache := &stubIdentityCache{}
		svc := NewIdentityService(cache)
		account := &Account{ID: 1, Platform: PlatformAnthropic, Type: accountType, Extra: controlPlaneExtra(t, "Windows", "x64")}

		fp, err := svc.GetOrCreateFingerprint(context.Background(), account, macClientHeaders("claude-cli/2.9.0 (external, cli)"))

		require.NoError(t, err, accountType)
		require.Equal(t, "Windows", fp.StainlessOS, accountType)
		require.Equal(t, "x64", fp.StainlessArch, accountType)
		require.Equal(t, "Windows", cache.lastSet.StainlessOS, "persisted identity uses the source OS")
		require.Equal(t, "0.200.0", fp.StainlessPackageVersion, "other fields still come from the client")
	}
}

func TestGetOrCreateFingerprint_SourceOSOnlyForAnthropicOAuthAccounts(t *testing.T) {
	for _, account := range []*Account{
		{ID: 2, Platform: PlatformAnthropic, Type: AccountTypeAPIKey},
		{ID: 3, Platform: PlatformOpenAI, Type: AccountTypeOAuth},
	} {
		account.Extra = controlPlaneExtra(t, "Windows", "x64")
		svc := NewIdentityService(&stubIdentityCache{})

		fp, err := svc.GetOrCreateFingerprint(context.Background(), account, macClientHeaders("claude-cli/2.9.0 (external, cli)"))

		require.NoError(t, err)
		require.Equal(t, "MacOS", fp.StainlessOS)
		require.Equal(t, "arm64", fp.StainlessArch)
	}
}

func TestFingerprintSourceOSArch_IgnoresOverridesWithoutConfirmation(t *testing.T) {
	// 旧版控制面按默认值写入、没有确认标记的覆盖。
	legacy := controlPlaneExtra(t, "MacOS", "arm64")
	delete(legacy, "anytoken_source_os_confirmed")
	account := &Account{ID: 5, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Extra: legacy}
	osName, arch := fingerprintSourceOSArch(account)
	require.Empty(t, osName)
	require.Empty(t, arch)

	svc := NewIdentityService(&stubIdentityCache{})
	headers := macClientHeaders("claude-cli/2.9.0 (external, cli)")
	headers.Set("X-Stainless-OS", "Windows")
	headers.Set("X-Stainless-Arch", "x64")
	fp, err := svc.GetOrCreateFingerprint(context.Background(), account, headers)
	require.NoError(t, err)
	require.Equal(t, "Windows", fp.StainlessOS, "unconfirmed overrides leave the client's OS in place")
}

func TestFingerprintSourceOSArch_IgnoresInvalidValuesAndMatchesKeysCaseInsensitively(t *testing.T) {
	t.Parallel()
	account := &Account{Platform: PlatformAnthropic, Type: AccountTypeOAuth, Extra: map[string]any{
		"anytoken_source_os_confirmed": true,
		"header_overrides":             map[string]any{"X-Stainless-OS": " Linux ", "x-stainless-arch": "arm64\r\nX-Evil: 1"},
	}}
	osName, arch := fingerprintSourceOSArch(account)
	require.Equal(t, "Linux", osName)
	require.Empty(t, arch, "values that are not valid header values are ignored")

	osName, arch = fingerprintSourceOSArch(&Account{Platform: PlatformAnthropic, Type: AccountTypeOAuth})
	require.Empty(t, osName)
	require.Empty(t, arch)
}

func TestGetOrCreateFingerprint_CachedFingerprintKeepsOSArchOnUpgrade(t *testing.T) {
	cache := &stubIdentityCache{fingerprint: &Fingerprint{
		ClientID:                "cid",
		UserAgent:               "claude-cli/2.8.0 (external, cli)",
		StainlessOS:             "Linux",
		StainlessArch:           "x64",
		StainlessPackageVersion: "0.150.0",
		UpdatedAt:               time.Now().Unix(),
	}}
	svc := NewIdentityService(cache)
	// 控制面后来改了来源系统：存量缓存不做迁移。
	account := &Account{ID: 4, Platform: PlatformAnthropic, Type: AccountTypeOAuth, Extra: controlPlaneExtra(t, "Windows", "x64")}

	fp, err := svc.GetOrCreateFingerprint(context.Background(), account, macClientHeaders("claude-cli/2.9.0 (external, cli)"))

	require.NoError(t, err)
	require.Equal(t, "claude-cli/2.9.0 (external, cli)", fp.UserAgent, "UA upgrade still applies")
	require.Equal(t, "0.200.0", fp.StainlessPackageVersion, "version fields still upgrade")
	require.Equal(t, "Linux", fp.StainlessOS, "client headers must not rewrite the cached OS")
	require.Equal(t, "x64", fp.StainlessArch, "client headers must not rewrite the cached arch")
	require.Equal(t, "Linux", cache.lastSet.StainlessOS)
}

func TestGetOrCreateFingerprint_HealingPoisonedCacheKeepsOSArch(t *testing.T) {
	cache := &stubIdentityCache{fingerprint: &Fingerprint{
		ClientID:      "cid",
		UserAgent:     "claude-cli/999.0.0-local (undefined, cli)",
		StainlessOS:   "Windows",
		StainlessArch: "x64",
		UpdatedAt:     time.Now().Unix(),
	}}
	svc := NewIdentityService(cache)

	fp, err := svc.GetOrCreateFingerprint(context.Background(), &Account{ID: 5}, macClientHeaders("claude-cli/2.9.0 (external, cli)"))

	require.NoError(t, err)
	require.Equal(t, "claude-cli/2.9.0 (external, cli)", fp.UserAgent)
	require.Equal(t, "Windows", fp.StainlessOS)
	require.Equal(t, "x64", fp.StainlessArch)
}
