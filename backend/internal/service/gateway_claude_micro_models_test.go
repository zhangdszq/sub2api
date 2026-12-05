package service

import (
	"context"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	"github.com/stretchr/testify/require"
)

func TestClaudeMicroModelCatalogExactIDsAndEnterpriseIsolation(t *testing.T) {
	settings := NewSettingService(&gatewayTTLSettingRepo{}, nil)
	svc := &GatewayService{settingService: settings}
	input := []string{"claude-opus-4-5-20251101", "claude-sonnet-5-5", "claude-sonnet-4-5-20250929", "claude-haiku-4-5-20251001", "claude-opus-4-5", "claude-opus-4-5-20251101[1m]", "other-provider-model"}
	want := []string{input[1], input[3], input[4], input[5], input[6]}
	before := append([]string(nil), input...)
	first := context.WithValue(context.Background(), ctxkey.UserID, int64(11))
	second := context.WithValue(context.Background(), ctxkey.UserID, int64(22))
	require.NoError(t, settings.SetClaudeOAuthInjectionModeForUser(context.Background(), 22, ClaudeInjectionModeFull))
	require.Equal(t, want, svc.FilterClaudeModelsForInjectionMode(first, input), "missing setting defaults to MICRO")
	require.Equal(t, input, svc.FilterClaudeModelsForInjectionMode(second, input), "FULL keeps the exact catalogue")
	require.Equal(t, before, input, "do not mutate shared model-cache slices")
	require.NoError(t, settings.SetClaudeOAuthInjectionModeForUser(context.Background(), 11, ClaudeInjectionModeFull))
	require.NoError(t, settings.SetClaudeOAuthInjectionModeForUser(context.Background(), 22, ClaudeInjectionModeMicro))
	require.Equal(t, input, svc.FilterClaudeModelsForInjectionMode(first, input))
	require.Equal(t, want, svc.FilterClaudeModelsForInjectionMode(second, input))
	require.Equal(t, input, svc.FilterClaudeModelsForInjectionMode(context.Background(), input), "no authenticated enterprise scope")
	require.Equal(t, input, svc.FilterClaudeModelsForInjectionMode(nil, input))
}
