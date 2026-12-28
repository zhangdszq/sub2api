//go:build unit

package repository

import (
	"github.com/stretchr/testify/require"
	"testing"
)

func TestManagedChannelProjection(t *testing.T) {
	policy := map[string]any{"autoConvert": false, "responseBody": true}
	extra := filterSchedulerExtra(map[string]any{"anytoken_forwarding": policy, "openai_responses_mode": "auto"})
	require.Equal(t, policy, extra["anytoken_forwarding"])
	require.Equal(t, "auto", extra["openai_responses_mode"])
}
