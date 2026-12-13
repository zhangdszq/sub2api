//go:build unit

package service

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/pkg/antigravity"
	"github.com/stretchr/testify/require"
)

func TestAntigravityTokenInfo_ExchangeResponseCarriesIdentityDiagnostics(t *testing.T) {
	t.Parallel()
	raw, err := json.Marshal(&AntigravityTokenInfo{
		AccessToken:      "at",
		ProjectIDMissing: true,
		UserInfoError:    "userinfo failed",
		ProjectError:     "LoadCodeAssist 返回空 project_id",
	})
	require.NoError(t, err)
	var body map[string]any
	require.NoError(t, json.Unmarshal(raw, &body))
	require.Equal(t, true, body["project_id_missing"])
	require.Equal(t, "userinfo failed", body["userinfo_error"])
	require.Equal(t, "LoadCodeAssist 返回空 project_id", body["project_error"])

	raw, err = json.Marshal(&AntigravityTokenInfo{AccessToken: "at", ProjectID: "p"})
	require.NoError(t, err)
	body = map[string]any{}
	require.NoError(t, json.Unmarshal(raw, &body))
	require.Equal(t, false, body["project_id_missing"], "always present so callers can rely on it")
	require.Equal(t, "", body["userinfo_error"])
	require.Equal(t, "", body["project_error"])
}

// TestAntigravityFillAccountIdentity_ReportsSubCallFailures 让 userinfo 与 project 子调用都经一个
// 已关闭的本地代理失败（全程离线），确认失败原因写回令牌信息而不是只打日志。
func TestAntigravityFillAccountIdentity_ReportsSubCallFailures(t *testing.T) {
	proxyURL := deadLocalProxy(t).URL()
	client, err := antigravity.NewClient(proxyURL)
	require.NoError(t, err)
	svc := NewAntigravityOAuthService(nil)
	t.Cleanup(svc.Stop)
	info := &AntigravityTokenInfo{AccessToken: "at"}

	svc.fillAccountIdentity(context.Background(), client, info, proxyURL)

	require.Empty(t, info.Email)
	require.NotEmpty(t, info.UserInfoError)
	require.Contains(t, strings.ToLower(info.UserInfoError), "connection refused")
	require.True(t, info.ProjectIDMissing)
	require.Contains(t, info.ProjectError, "project_id")
	require.LessOrEqual(t, len(info.ProjectError), antigravityIdentityErrorMaxLen)
}
