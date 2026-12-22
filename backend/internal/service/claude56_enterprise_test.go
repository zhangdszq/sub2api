//go:build unit

package service

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/pkg/claude"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

// Claude 5.6 must reach the same enterprise-only paths as the 5.5 models it replaces.
func TestClaude56EnterprisePaths(t *testing.T) {
	ids := claude.DefaultModelIDs()
	for _, model := range []string{"claude-opus-5-6", "claude-sonnet-5-6"} {
		require.Contains(t, ids, model)
		require.Equal(t, model, messagesRequestShape([]byte(`{"model":"` + model + `"}`))["model"])

		earlier := opaqueSig + "," + plainReply
		src := strings.Replace(fmt.Sprintf(preflightHistory, earlier+","+emptySig), "claude-haiku-5-5", model, 1)
		out, n, err := preflightBody(t, src).PreflightThinkingSignatures()
		require.NoError(t, err, model)
		require.Equal(t, 1, n, model)
		require.Equal(t, strings.Replace(fmt.Sprintf(preflightHistory, earlier), "claude-haiku-5-5", model, 1), string(out))
	}
}

// The shared-space client shape stays limited to the Opus line.
func TestClaude56SharedSpaceMetadata(t *testing.T) {
	const shape = `{"model":"%s","uid":"","version":"1","shared_space_id":"sample","max_tokens":64,"messages":[{"role":"user","content":"hi"}]}`
	for _, model := range []string{"claude-opus-5-5", "claude-opus-5-6"} {
		clean := StripEnterpriseMessagesMetadata([]byte(fmt.Sprintf(shape, model)))
		require.NotNil(t, clean, model)
		require.False(t, gjson.GetBytes(clean, "shared_space_id").Exists())
		require.Equal(t, model, gjson.GetBytes(clean, "model").Str)
	}
	require.Nil(t, StripEnterpriseMessagesMetadata([]byte(fmt.Sprintf(shape, "claude-sonnet-5-6"))))
}
