package admin

import (
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/service"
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
