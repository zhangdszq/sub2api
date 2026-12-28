//go:build integration

package repository

import (
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestAccessRiskDetailCorrelation(t *testing.T) {
	ctx := t.Context()
	repo := NewOpsRepository(integrationDB).(*opsRepository)
	risk := service.NewAccessRisk(repo)
	id := uuid.NewString()
	now := time.Now().UTC().Truncate(time.Microsecond)
	t.Cleanup(func() {
		integrationDB.Exec("DELETE FROM gateway_access_events WHERE request_id=$1", id)
		integrationDB.Exec("DELETE FROM ops_error_logs WHERE request_id=$1", id)
	})
	require.NoError(t, repo.InsertAccessEvents(ctx, []service.AccessEvent{{RequestID: id, Time: now, Route: "/v1/messages", IP: "192.0.2.1", Category: "invalid_request", Status: 400}}))
	var eid int64
	require.NoError(t, integrationDB.QueryRow("SELECT id FROM gateway_access_events WHERE request_id=$1", id).Scan(&eid))
	add := func(path string, ts time.Time) {
		_, err := repo.InsertErrorLog(ctx, &service.OpsInsertErrorLogInput{RequestID: id, RequestPath: path, ErrorPhase: "request", ErrorType: "invalid_request_error", ErrorMessage: "safeguards: Extra inputs are not permitted", Severity: "error", StatusCode: 400, CreatedAt: ts})
		require.NoError(t, err)
	}
	add("/v1/models", now)
	add("/v1/messages", now.Add(-time.Minute))
	d, err := risk.Detail(ctx, eid)
	require.NoError(t, err)
	require.Nil(t, d.Client)
	require.Nil(t, d.Forwarded)
	add("/v1/messages", now.Add(-time.Millisecond))
	d, err = risk.Detail(ctx, eid)
	require.NoError(t, err)
	require.Equal(t, "gateway", d.Source)
	require.Equal(t, "safeguards: Extra inputs are not permitted", d.Client.Message)
	add("/v1/messages", now.Add(time.Second/2))
	d, err = risk.Detail(ctx, eid)
	require.NoError(t, err)
	require.Nil(t, d.Client)
	_, err = integrationDB.Exec("UPDATE gateway_access_events SET occurred_at=now()-interval '25 hours' WHERE id=$1", eid)
	require.NoError(t, err)
	d, err = risk.Detail(ctx, eid)
	require.NoError(t, err)
	require.Nil(t, d)
	local := service.RedactedAccessMessage("api_error", "API key is required")
	require.NoError(t, repo.InsertAccessEvents(ctx, []service.AccessEvent{{RequestID: id, Time: now, Route: "/v1/messages", IP: "192.0.2.1", Category: "authentication", Status: 401, LocalRejection: local}}))
	require.NoError(t, integrationDB.QueryRow("SELECT id FROM gateway_access_events WHERE request_id=$1 AND status=401", id).Scan(&eid))
	d, err = risk.Detail(ctx, eid)
	require.NoError(t, err)
	require.Equal(t, "gateway", d.Source)
	require.Equal(t, local, d.Client)
}
