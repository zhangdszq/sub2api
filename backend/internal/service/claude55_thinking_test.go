package service

import (
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestApplyClaude55DefaultLowEffort(t *testing.T) {
	t.Run("injects low effort for sonnet-5-5 when effort and thinking omitted", func(t *testing.T) {
		body := []byte(`{"model":"claude-sonnet-5-5","max_tokens":1024,"messages":[{"role":"user","content":"hi"}]}`)
		out, changed := applyClaude55DefaultLowEffort(body, "claude-sonnet-5-5")
		require.True(t, changed)
		require.Equal(t, "low", gjson.GetBytes(out, "output_config.effort").String())
	})

	t.Run("preserves existing output_config fields", func(t *testing.T) {
		body := []byte(`{"model":"claude-sonnet-5-5","output_config":{"format":{"type":"json_schema"}},"messages":[{"role":"user","content":"hi"}]}`)
		out, changed := applyClaude55DefaultLowEffort(body, "claude-sonnet-5-5")
		require.True(t, changed)
		require.Equal(t, "low", gjson.GetBytes(out, "output_config.effort").String())
		require.Equal(t, "json_schema", gjson.GetBytes(out, "output_config.format.type").String())
	})

	t.Run("does not override explicit output_config.effort", func(t *testing.T) {
		body := []byte(`{"model":"claude-sonnet-5-5","output_config":{"effort":"high"},"messages":[{"role":"user","content":"hi"}]}`)
		out, changed := applyClaude55DefaultLowEffort(body, "claude-sonnet-5-5")
		require.False(t, changed)
		require.Equal(t, "high", gjson.GetBytes(out, "output_config.effort").String())
	})

	t.Run("does not override explicit thinking.type", func(t *testing.T) {
		body := []byte(`{"model":"claude-sonnet-5-5","thinking":{"type":"adaptive"},"messages":[{"role":"user","content":"hi"}]}`)
		out, changed := applyClaude55DefaultLowEffort(body, "claude-sonnet-5-5")
		require.False(t, changed)
		require.False(t, gjson.GetBytes(out, "output_config.effort").Exists())
	})

	t.Run("injects low effort across all Claude 5 / 5.5 / Fable 5 models when omitted", func(t *testing.T) {
		for _, model := range []string{
			"claude-fable-5", "claude-fable-5-1", "claude-fable-5-2",
			"claude-haiku-5-5", "claude-opus-5", "claude-opus-5-5",
			"claude-sonnet-5", "claude-sonnet-5-5",
		} {
			body := []byte(`{"model":"` + model + `","messages":[{"role":"user","content":"hi"}]}`)
			out, changed := applyClaude55DefaultLowEffort(body, model)
			require.True(t, changed, model)
			require.Equal(t, "low", gjson.GetBytes(out, "output_config.effort").String(), model)
		}
	})

	t.Run("skips Claude 4.x and non-Claude models", func(t *testing.T) {
		for _, model := range []string{"claude-sonnet-4-6", "claude-opus-4-6", "claude-haiku-4-5", "gpt-5.4"} {
			body := []byte(`{"model":"` + model + `","messages":[{"role":"user","content":"hi"}]}`)
			out, changed := applyClaude55DefaultLowEffort(body, model)
			require.False(t, changed, model)
			require.False(t, gjson.GetBytes(out, "output_config.effort").Exists(), model)
		}
	})
}

func TestShouldApplyClaude55DefaultLowEffort(t *testing.T) {
	svc := &GatewayService{
		cfg: &config.Config{
			Gateway: config.GatewayConfig{
				Claude55DefaultLowEffortGroupIDs: []int64{6, 7, 10},
			},
		},
	}
	gid10 := int64(10)
	gid19 := int64(19)
	require.True(t, svc.shouldApplyClaude55DefaultLowEffort(&gid10))
	require.False(t, svc.shouldApplyClaude55DefaultLowEffort(&gid19))
	require.False(t, svc.shouldApplyClaude55DefaultLowEffort(nil))
	require.False(t, (&GatewayService{}).shouldApplyClaude55DefaultLowEffort(&gid10))
}
