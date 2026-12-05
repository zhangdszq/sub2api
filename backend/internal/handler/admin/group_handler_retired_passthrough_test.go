package admin

import (
	"encoding/json"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/handler/dto"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/stretchr/testify/require"
)

func TestGroupManagementDoesNotExposeRetiredPromptPassthrough(t *testing.T) {
	for _, simple := range []bool{false, true} {
		create := &CreateGroupRequest{}
		update := &UpdateGroupRequest{}
		legacy := []byte(`{"name":"existing-pool","platform":"anthropic","prompt_passthrough":true}`)
		require.NoError(t, json.Unmarshal(legacy, create))
		require.NoError(t, json.Unmarshal(legacy, update))
		if simple {
			sanitizeCreateGroupRequestForSimpleMode(create)
			sanitizeUpdateGroupRequestForSimpleMode(update)
		}
		for _, request := range []any{create, update} {
			raw, err := json.Marshal(request)
			require.NoError(t, err)
			require.NotContains(t, string(raw), "prompt_passthrough")
			require.Contains(t, string(raw), "existing-pool")
		}
	}
	group := &service.Group{ID: 17, Name: "existing-pool", Platform: service.PlatformAnthropic, Status: service.StatusActive}
	for _, response := range []any{groupForSimpleMode(group), dto.GroupFromService(group), dto.GroupFromServiceAdmin(group)} {
		raw, err := json.Marshal(response)
		require.NoError(t, err)
		require.NotContains(t, string(raw), "prompt_passthrough")
	}
}
