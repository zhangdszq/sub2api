package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestRelaySchedulingState(t *testing.T) {
	a := &service.Account{Status: service.StatusActive, Type: service.AccountTypeAPIKey, Schedulable: true}
	check := func(want string) { t.Helper(); require.Equal(t, want, relaySchedulingState(a, a.IsSchedulable())) }
	check("READY")
	until := time.Now().Add(time.Minute)
	a.TempUnschedulableUntil = &until
	check("COOLDOWN")
	a.Schedulable = false
	check("DISABLED")
	a.Status = "inactive"
	check("INACTIVE")
}

type stubAdminAPIKeyResetGuard struct {
	service.AdminService
	resetCalls  int
	updateCalls int
}

func (s *stubAdminAPIKeyResetGuard) AdminResetAPIKeyRateLimitUsage(context.Context, int64) (*service.APIKey, error) {
	s.resetCalls++
	return &service.APIKey{}, nil
}

func (s *stubAdminAPIKeyResetGuard) AdminUpdateAPIKeyGroupID(context.Context, int64, *int64) (*service.AdminUpdateAPIKeyGroupIDResult, error) {
	s.updateCalls++
	return &service.AdminUpdateAPIKeyGroupIDResult{APIKey: &service.APIKey{}}, nil
}

func TestAdminAPIKeyHandlerRejectsResetUsageWithConditionalBinding(t *testing.T) {
	gin.SetMode(gin.TestMode)
	stub := &stubAdminAPIKeyResetGuard{}
	h := NewAdminAPIKeyHandler(stub)

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Params = gin.Params{{Key: "id", Value: "7"}}
	c.Request = httptest.NewRequest(http.MethodPut, "/api/v1/admin/api-keys/7",
		strings.NewReader(`{"group_id":8,"expected_group_id":0,"reset_rate_limit_usage":true}`))
	c.Request.Header.Set("Content-Type", "application/json")

	h.UpdateGroup(c)

	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Zero(t, stub.resetCalls, "must never clear usage windows when combined with conditional CAS preconditions")
	require.Zero(t, stub.updateCalls)
}
