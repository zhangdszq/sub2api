package service

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAccessRiskDetails(t *testing.T) {
	e := &AccessEvent{ID: "31", Category: "invalid_request", Status: 400}
	require.Nil(t, describeAccessError(e, nil).Forwarded)
	o := &OpsErrorLogDetail{OpsErrorLog: OpsErrorLog{Phase: "request", Type: "invalid_request_error", Message: "safeguards: Extra inputs are not permitted"}}
	d := describeAccessError(e, o)
	require.Equal(t, "gateway", d.Source)
	require.False(t, *d.Forwarded)
	require.Equal(t, o.Message, d.Client.Message)
	account := int64(1)
	o.AccountID = &account
	require.Nil(t, describeAccessError(e, o).Forwarded)
	e.Category = "blocked"
	require.False(t, *describeAccessError(e, nil).Forwarded)
	e.Category, e.Upstream, e.Status = "extra_usage", 400, 200
	o.UpstreamErrors = `[{"upstream_status_code":400,"account_name":"private-name","upstream_response_body":"{\"error\":{\"type\":\"invalid_request_error\",\"message\":\"Extra usage required\"},\"messages\":[\"private-prompt\"]}"},{"upstream_status_code":529,"message":"wrong-attempt"},{"upstream_status_code":400,"message":"Authorization: Bearer private-token"}]`
	d = describeAccessError(e, o)
	require.True(t, *d.Forwarded)
	require.Nil(t, d.Client)
	require.Len(t, d.Upstream, 2)
	require.Equal(t, "Extra usage required", d.Upstream[0].Message)
	output, _ := json.Marshal(d)
	require.NotContains(t, string(output), "private-")
	require.NotContains(t, string(output), "wrong-attempt")
}
