//go:build integration

package repository

import (
	"context"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func (s *AccountRepoSuite) TestRequestForbiddenRecoveryAndOverloadDeadline() {
	a := &service.Account{Name: "gateway penalty", Platform: service.PlatformAnthropic, Type: service.AccountTypeAPIKey,
		Status: service.StatusActive, Schedulable: true, Credentials: map[string]any{}, Extra: map[string]any{}}
	s.Require().NoError(s.repo.Create(s.ctx, a))
	verifyGatewayPenalties(s.T(), s.repo, a.ID)
}

func (s *AccountRepoSuite) TestModelRateLimitExtensionAndObservedWindowRecovery() {
	account := &service.Account{Name: "model deadline", Platform: service.PlatformAnthropic, Type: service.AccountTypeOAuth,
		Status: service.StatusActive, Schedulable: true, Credentials: map[string]any{}, Extra: map[string]any{}}
	s.Require().NoError(s.repo.Create(s.ctx, account))
	const window, mandatory = "anthropic:fable:7d_oi", "anthropic:fable:required"
	until := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	extend := func(until time.Time) {
		s.Require().NoError(s.repo.ExtendModelRateLimitDeadlines(s.ctx, account.ID, []service.ModelRateLimitDeadline{
			{Scope: window, Until: until, Reason: "window"}, {Scope: mandatory, Until: until, Reason: "retry_after"},
		}))
	}
	read := func() map[string]any {
		row, err := s.repo.GetByID(s.ctx, account.ID)
		s.Require().NoError(err)
		return row.Extra["model_rate_limits"].(map[string]any)
	}
	extend(until)
	observed := read()[window].(map[string]any)
	extend(until.Add(-time.Minute))
	current := read()
	for _, scope := range []string{window, mandatory} {
		got, err := time.Parse(time.RFC3339, current[scope].(map[string]any)["rate_limit_reset_at"].(string))
		s.Require().NoError(err)
		s.Require().True(got.Equal(until))
	}
	winner := current[window].(map[string]any)
	s.Require().NotEqual(observed["generation"], winner["generation"])
	cleared, err := s.repo.ClearModelRateLimitIfObserved(s.ctx, account.ID, window, observed)
	s.Require().NoError(err)
	s.Require().False(cleared)
	cleared, err = s.repo.ClearModelRateLimitIfObserved(s.ctx, account.ID, window, winner)
	s.Require().NoError(err)
	s.Require().True(cleared)
	after := read()
	s.Require().NotContains(after, window)
	s.Require().Equal(current[mandatory], after[mandatory])
}

func verifyGatewayPenalties(t *testing.T, repo *accountRepository, id int64) {
	t.Helper()
	ctx := context.Background()
	p := service.ForbiddenPenalty{AccountID: id, Reason: "Access forbidden (403): upstream permission"}
	version, err := repo.ApplyForbiddenPenalty(ctx, p)
	require.NoError(t, err)
	require.False(t, version.IsZero())
	p.Version = version
	restored, err := repo.RevertForbiddenPenalty(ctx, p)
	require.NoError(t, err)
	require.True(t, restored)
	restored, err = repo.RevertForbiddenPenalty(ctx, p)
	require.NoError(t, err)
	require.False(t, restored, "a receipt can only restore its own write once")
	p.Version, err = repo.ApplyForbiddenPenalty(ctx, p)
	require.NoError(t, err)
	require.False(t, p.Version.IsZero())
	_, err = repo.sql.ExecContext(ctx, "UPDATE accounts SET status='disabled', updated_at=clock_timestamp() WHERE id=$1", id)
	require.NoError(t, err)
	restored, err = repo.RevertForbiddenPenalty(ctx, p)
	require.NoError(t, err)
	require.False(t, restored, "admin disable wins")

	_, err = repo.sql.ExecContext(ctx, "UPDATE accounts SET status='active',schedulable=true,error_message=NULL WHERE id=$1", id)
	require.NoError(t, err)
	until := time.Now().UTC().Truncate(time.Microsecond).Add(time.Minute)
	p = service.ForbiddenPenalty{AccountID: id, Reason: "OpenAI 403 temporary cooldown", Until: &until}
	p.Version, err = repo.ApplyForbiddenPenalty(ctx, p)
	require.NoError(t, err)
	require.False(t, p.Version.IsZero())
	restored, err = repo.RevertForbiddenPenalty(ctx, p)
	require.NoError(t, err)
	require.True(t, restored)
	p.Version, err = repo.ApplyForbiddenPenalty(ctx, p)
	require.NoError(t, err)
	_, err = repo.sql.ExecContext(ctx, "UPDATE accounts SET temp_unschedulable_reason='admin',updated_at=clock_timestamp() WHERE id=$1", id)
	require.NoError(t, err)
	restored, err = repo.RevertForbiddenPenalty(ctx, p)
	require.NoError(t, err)
	require.False(t, restored, "newer temporary hold wins")
	rows, err := repo.sql.QueryContext(ctx, "SELECT temp_unschedulable_reason FROM accounts WHERE id=$1", id)
	require.NoError(t, err)
	require.True(t, rows.Next())
	var reason string
	require.NoError(t, rows.Scan(&reason))
	require.NoError(t, rows.Close())
	require.Equal(t, "admin", reason)

	_, err = repo.sql.ExecContext(ctx, "UPDATE accounts SET temp_unschedulable_until=NULL,temp_unschedulable_reason=NULL WHERE id=$1", id)
	require.NoError(t, err)
	p = service.ForbiddenPenalty{AccountID: id, Reason: "Access forbidden (403): repeated"}
	p.Version, err = repo.ApplyForbiddenPenalty(ctx, p)
	require.NoError(t, err)
	require.False(t, p.Version.IsZero())
	duplicate, err := repo.ApplyForbiddenPenalty(ctx, p)
	require.NoError(t, err)
	require.True(t, duplicate.IsZero())
	restored, err = repo.RevertForbiddenPenalty(ctx, p)
	require.NoError(t, err)
	require.False(t, restored, "a different request independently re-armed this penalty")

	for _, scope := range []string{"", "anthropic:overload:sonnet"} {
		effective, err := repo.ExtendOverloadDeadline(ctx, id, scope, until)
		require.NoError(t, err)
		require.True(t, effective.Equal(until))
		effective, err = repo.ExtendOverloadDeadline(ctx, id, scope, until.Add(-30*time.Second))
		require.NoError(t, err)
		require.True(t, effective.Equal(until), "a stale worker cannot shorten an active hold")
	}
	// JSON 'null' extra and empty string rate_limit_reset_at must not break ExtendOverloadDeadline.
	_, err = repo.sql.ExecContext(ctx, "UPDATE accounts SET extra='null'::jsonb WHERE id=$1", id)
	require.NoError(t, err)
	effective, err := repo.ExtendOverloadDeadline(ctx, id, "anthropic:overload:opus", until)
	require.NoError(t, err)
	require.True(t, effective.Equal(until))

	_, err = repo.sql.ExecContext(ctx, `UPDATE accounts SET extra='{"model_rate_limits":{"anthropic:overload:opus":{"rate_limit_reset_at":"","reason":"stale"}}}'::jsonb WHERE id=$1`, id)
	require.NoError(t, err)
	effective, err = repo.ExtendOverloadDeadline(ctx, id, "anthropic:overload:opus", until)
	require.NoError(t, err)
	require.True(t, effective.Equal(until))

	// Existing active deadline with custom reason must not be overwritten by a shorter stale deadline.
	later := until.Add(5 * time.Minute)
	_, err = repo.sql.ExecContext(ctx, `UPDATE accounts SET extra=jsonb_build_object('model_rate_limits',jsonb_build_object('anthropic:overload:opus',jsonb_build_object('rate_limit_reset_at',to_char($2::timestamptz AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),'reason','custom_hold'))) WHERE id=$1`, id, later)
	require.NoError(t, err)
	effective, err = repo.ExtendOverloadDeadline(ctx, id, "anthropic:overload:opus", until)
	require.NoError(t, err)
	require.True(t, effective.Equal(later))
	var preservedReason string
	reasonRows, err := repo.sql.QueryContext(ctx, `SELECT extra #>> '{model_rate_limits,anthropic:overload:opus,reason}' FROM accounts WHERE id=$1`, id)
	require.NoError(t, err)
	require.True(t, reasonRows.Next())
	require.NoError(t, reasonRows.Scan(&preservedReason))
	require.NoError(t, reasonRows.Close())
	require.Equal(t, "custom_hold", preservedReason)
	server := miniredis.RunT(t)
	worker := func() *service.RateLimitService {
		client := redis.NewClient(&redis.Options{Addr: server.Addr()})
		t.Cleanup(func() { _ = client.Close() })
		return service.NewRateLimitService(repo, nil, nil, nil, NewTempUnschedCache(client))
	}
	a, b := worker(), worker()
	for i, w := range []*service.RateLimitService{a, b, a} {
		snapshot := &service.Account{ID: id, Platform: service.PlatformAnthropic, Type: service.AccountTypeAPIKey, Status: service.StatusActive, Schedulable: true}
		w.HandleUpstreamError(ctx, snapshot, 529, nil, nil, "claude-haiku-4-5")
		remaining := snapshot.GetModelRateLimitRemainingTime("claude-haiku-4-5")
		base := []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute}[i]
		require.Greater(t, remaining, base*8/10-2*time.Second)
		require.LessOrEqual(t, remaining, base*12/10+time.Second)
	}

}
