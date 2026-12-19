package service

import (
	"github.com/stretchr/testify/require"
	"testing"
)

func TestGroupTierRestrictionValidation(t *testing.T) {
	for _, valid := range []map[string]string{nil, {}, {"claude-fable-5-2": "MAX_ONLY"}, {"claude-fable-5-2*": "MAX_ONLY"}} {
		require.NoError(t, validateModelTierRestrictions(valid))
	}
	for _, invalid := range []map[string]string{{"claude-fable-5-2": "MAX"}, {"claude-*x": "MAX_ONLY"}, {"*": "MAX_ONLY"}, {"claude-fable-5-2": "PRO"}, {"Claude-Fable": "MAX_ONLY"}} {
		require.Error(t, validateModelTierRestrictions(invalid))
	}
}
