package service

import (
	"encoding/json"
	"strings"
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

func TestAccessRiskRedactsBeforeTruncating(t *testing.T) {
	for _, msg := range []string{"Authorization: Basic dXNlcjpwYXNz", "Cookie: a=1; sessionid=exposed", `{"access_token": "exposed"}`, `{"client_secret":"exposed"}`, "Bearer exposed", strings.Repeat("a ", 2045) + "sk-exposed1234567890"} {
		m := RedactedAccessMessage("", msg)
		require.NotContains(t, m.Message, "exposed")
		require.NotContains(t, m.Message, "dXNlcj")
		require.NotContains(t, m.Message, "sk-")
	}
	require.Nil(t, RedactedAccessMessage(" ", "  "))
}
func TestAccessRiskTransport(t *testing.T) {
	e := &AccessEvent{Status: 502}
	o := &OpsErrorLogDetail{UpstreamErrors: `[{"kind":"request_error","message":"timeout"}]`}
	d := describeAccessError(e, o)
	require.Equal(t, "network", d.Source)
	require.Nil(t, d.Forwarded)
	require.Equal(t, "timeout", d.Upstream[0].Message)
	e.Status, e.Category = 200, "stream_error"
	o.Phase = "upstream"
	require.True(t, *describeAccessError(e, o).Forwarded)
	e.Status, e.Upstream = 400, 400
	o.UpstreamErrors = `[{"upstream_status_code":400,"detail":"{\"error\":{\"type\":\"invalid_request_error\",\"message\":\"bad input\"}}"}]`
	require.Equal(t, "invalid_request_error", describeAccessError(e, o).Upstream[0].Type)
}
