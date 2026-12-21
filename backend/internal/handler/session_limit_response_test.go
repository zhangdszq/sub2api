//go:build unit

package handler

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	middleware "github.com/Wei-Shaw/sub2api/internal/server/middleware"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/Wei-Shaw/sub2api/internal/testutil"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

// fullSessionCache turns away every new session, as a pool at max_sessions does.
type fullSessionCache struct {
	testutil.StubSessionLimitCache
	reserved    int
	relayChecks int
}

func (f *fullSessionCache) ReserveSession(context.Context, int64, string, int, time.Duration, string) (bool, bool, error) {
	f.reserved++
	return false, false, nil
}

// CheckRelaySession reports a regional relay without session headroom.
func (f *fullSessionCache) CheckRelaySession(context.Context, int64, string, bool) (bool, error) {
	f.relayChecks++
	return false, nil
}

type sessionLimitCase struct {
	accounts []*service.Account
	keyName  string
	role     string
	endpoint *sessionLimitEndpoint // nil means /v1/messages
}

type sessionLimitEndpoint struct {
	path, body string
	call       func(*GatewayHandler, *gin.Context)
}

var messagesEndpoint = sessionLimitEndpoint{
	path: "/v1/messages",
	body: `{"model":"claude-test","messages":[{"role":"user","content":"hello"}],"max_tokens":8}`,
	call: (*GatewayHandler).Messages,
}

func runSessionLimitedMessages(t *testing.T, tc sessionLimitCase) (*httptest.ResponseRecorder, *fullSessionCache) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	groupID := int64(49)
	group := &service.Group{ID: groupID, Hydrated: true, Platform: service.PlatformAnthropic, Status: service.StatusActive}
	sessions := &fullSessionCache{}
	cfg := &config.Config{RunMode: config.RunModeSimple}
	cfg.Gateway.Scheduling.LoadBatchEnabled = true
	concurrency := service.NewConcurrencyService(&fakeConcurrencyCache{})
	snapshot := service.NewSchedulerSnapshotService(&fakeSchedulerCache{accounts: tc.accounts}, nil, nil, nil, nil)
	gateway := service.NewGatewayService(nil, &fakeGroupRepo{group: group}, nil, nil, nil, nil, nil, nil, cfg,
		snapshot, concurrency, nil, nil, nil, nil, nil, nil, nil, sessions, nil, nil, nil, nil, nil, nil, nil, nil, nil)
	billing := service.NewBillingCacheService(nil, nil, nil, nil, nil, nil, cfg, nil)
	t.Cleanup(billing.Stop)
	h := &GatewayHandler{gatewayService: gateway, billingCacheService: billing, cfg: cfg,
		concurrencyHelper: NewConcurrencyHelper(concurrency, SSEPingFormatClaude, 0)}

	user := &service.User{ID: 4, Concurrency: 50, Balance: 100, Role: tc.role}
	apiKey := &service.APIKey{ID: 29, UserID: 4, Name: tc.keyName, GroupID: &groupID, Group: group,
		Status: service.StatusActive, User: user}
	endpoint := messagesEndpoint
	if tc.endpoint != nil {
		endpoint = *tc.endpoint
	}
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	ctx := context.WithValue(context.Background(), ctxkey.Group, group)
	c.Request = httptest.NewRequest(http.MethodPost, endpoint.path, bytes.NewBufferString(endpoint.body)).WithContext(ctx)
	c.Request.Header.Set("Content-Type", "application/json")
	c.Request.Header.Set("X-Claude-Code-Session-Id", "abcdef01-2345-4678-9abc-def012345678")
	c.Set(string(middleware.ContextKeyAPIKey), apiKey)
	c.Set(string(middleware.ContextKeyUser), middleware.AuthSubject{UserID: apiKey.UserID, Concurrency: 50})
	endpoint.call(h, c)
	return rec, sessions
}

func sessionCappedOAuthAccount() *service.Account {
	return &service.Account{
		ID: 247, Platform: service.PlatformAnthropic, Type: service.AccountTypeOAuth,
		Status: service.StatusActive, Schedulable: true, Concurrency: 8,
		Credentials:   map[string]any{"access_token": "tok"},
		Extra:         map[string]any{"max_sessions": 10},
		AccountGroups: []service.AccountGroup{{AccountID: 247, GroupID: 49}},
	}
}

func TestMessagesSessionCapIsRetryableAtIngress(t *testing.T) {
	rec, sessions := runSessionLimitedMessages(t, sessionLimitCase{
		accounts: []*service.Account{sessionCappedOAuthAccount()},
		keyName:  "dept-31",
		role:     service.RoleUser,
	})

	require.Positive(t, sessions.reserved, "the account must be turned away by its session cap")
	require.Equal(t, http.StatusTooManyRequests, rec.Code, rec.Body.String())
	require.Equal(t, strconv.Itoa(sessionLimitRetryAfterSeconds), rec.Header().Get("Retry-After"))
	require.Empty(t, rec.Header().Get("X-Should-Retry"), "a session cap must not stop client retries")
	require.Equal(t, "rate_limit_error", gjson.Get(rec.Body.String(), "error.type").String())
	require.Equal(t, gatewaySessionLimitCode, gjson.Get(rec.Body.String(), "error.code").String())
}

func TestMessagesSessionCapKeeps503OnRelayHop(t *testing.T) {
	rec, sessions := runSessionLimitedMessages(t, sessionLimitCase{
		accounts: []*service.Account{sessionCappedOAuthAccount()},
		keyName:  "relay-AT_SIN_PRO_02",
		role:     service.RoleAdmin,
	})

	require.Positive(t, sessions.reserved)
	require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	require.Equal(t, "false", rec.Header().Get("X-Should-Retry"))
	require.Empty(t, rec.Header().Get("Retry-After"), "the primary gateway must fail over, not back off the relay")
}

func TestMessagesEmptyPoolStillStopsRetries(t *testing.T) {
	rec, sessions := runSessionLimitedMessages(t, sessionLimitCase{keyName: "dept-31", role: service.RoleUser})

	require.Zero(t, sessions.reserved)
	require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	require.Equal(t, "false", rec.Header().Get("X-Should-Retry"))
	require.Empty(t, rec.Header().Get("Retry-After"))
}

func TestWriteSessionLimitErrorAfterStreamStarted(t *testing.T) {
	gin.SetMode(gin.TestMode)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	c.Status(http.StatusOK)
	c.Writer.WriteHeaderNow()

	(&GatewayHandler{}).writeSessionLimitError(c, true)

	require.Equal(t, http.StatusOK, rec.Code)
	require.Empty(t, rec.Header().Get("Retry-After"))
	require.Contains(t, rec.Body.String(), "event: error\n"+`data: {"type":"error","error":{"type":"rate_limit_error","code":"gateway_session_limit"`)
}

func TestMessagesSessionCapRelayNameAloneIsNotRelayHop(t *testing.T) {
	rec, _ := runSessionLimitedMessages(t, sessionLimitCase{
		accounts: []*service.Account{sessionCappedOAuthAccount()},
		keyName:  "relay-AT_SIN_PRO_02",
		role:     service.RoleUser,
	})

	require.Equal(t, http.StatusTooManyRequests, rec.Code, "a customer key cannot opt into the relay-hop answer")
	require.Empty(t, rec.Header().Get("X-Should-Retry"))
}

func TestMessagesRelayCapacityDenialKeeps503AtIngress(t *testing.T) {
	relay := &service.Account{
		ID: 19, Platform: service.PlatformAnthropic, Type: service.AccountTypeAPIKey,
		Status: service.StatusActive, Schedulable: true, Concurrency: 6,
		Credentials:   map[string]any{"api_key": "relay-key", "base_url": "https://us-worker-01.example"},
		Extra:         map[string]any{"anytoken_relay_node_code": "us-worker-01"},
		AccountGroups: []service.AccountGroup{{AccountID: 19, GroupID: 49}},
	}
	rec, sessions := runSessionLimitedMessages(t, sessionLimitCase{
		accounts: []*service.Account{relay}, keyName: "dept-31", role: service.RoleUser,
	})

	require.Positive(t, sessions.relayChecks, "the relay must be turned away by its capacity sample")
	require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	require.Equal(t, "false", rec.Header().Get("X-Should-Retry"))
}

func TestSelectionSessionLimitedRequiresFirstCappedSelection(t *testing.T) {
	gin.SetMode(gin.TestMode)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
	capped := service.SelectionDiagnostics{SessionDenied: 1}

	require.True(t, selectionSessionLimited(c, service.ErrNoAvailableAccounts, capped, true))
	require.False(t, selectionSessionLimited(c, service.ErrNoAvailableAccounts, capped, false),
		"a request that already reached an upstream must not gain a client retry")
	require.False(t, selectionSessionLimited(c, errors.New("hydrate account: db timeout"), capped, true),
		"other scheduling errors keep their own answer")
	require.False(t, selectionSessionLimited(c, service.ErrNoAvailableAccounts,
		service.SelectionDiagnostics{RelayDenied: 1}, true), "relay denials include stale samples and Redis errors")
}

func TestCompatibleEndpointsSessionCapIsRetryable(t *testing.T) {
	for _, tc := range []struct {
		endpoint sessionLimitEndpoint
		codePath string
	}{
		{sessionLimitEndpoint{"/v1/responses", `{"model":"claude-test","input":"hello"}`,
			(*GatewayHandler).Responses}, "error.code"},
		{sessionLimitEndpoint{"/v1/chat/completions", `{"model":"claude-test","messages":[{"role":"user","content":"hello"}]}`,
			(*GatewayHandler).ChatCompletions}, "error.code"},
	} {
		t.Run(tc.endpoint.path, func(t *testing.T) {
			endpoint := tc.endpoint
			rec, sessions := runSessionLimitedMessages(t, sessionLimitCase{
				accounts: []*service.Account{sessionCappedOAuthAccount()},
				keyName:  "dept-31", role: service.RoleUser, endpoint: &endpoint,
			})

			require.Positive(t, sessions.reserved)
			require.Equal(t, http.StatusTooManyRequests, rec.Code, rec.Body.String())
			require.Equal(t, strconv.Itoa(sessionLimitRetryAfterSeconds), rec.Header().Get("Retry-After"))
			require.Empty(t, rec.Header().Get("X-Should-Retry"))
			require.Equal(t, gatewaySessionLimitCode, gjson.Get(rec.Body.String(), tc.codePath).String())
		})
	}
}

func TestCompatibleEndpointsEmptyPoolStillStopsRetries(t *testing.T) {
	for _, endpoint := range []sessionLimitEndpoint{
		{"/v1/responses", `{"model":"claude-test","input":"hello"}`, (*GatewayHandler).Responses},
		{"/v1/chat/completions", `{"model":"claude-test","messages":[{"role":"user","content":"hello"}]}`,
			(*GatewayHandler).ChatCompletions},
	} {
		t.Run(endpoint.path, func(t *testing.T) {
			endpoint := endpoint
			rec, _ := runSessionLimitedMessages(t, sessionLimitCase{keyName: "dept-31", role: service.RoleUser, endpoint: &endpoint})

			require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
			require.Equal(t, "false", rec.Header().Get("X-Should-Retry"))
		})
	}
}

func TestCompatibleSessionLimitAfterStreamStarted(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tc := range []struct {
		path  string
		write func(*GatewayHandler, *gin.Context, bool)
		want  string
	}{
		{"/v1/responses", (*GatewayHandler).writeResponsesSessionLimitError, `"type":"response.failed"`},
		{"/v1/chat/completions", (*GatewayHandler).writeChatCompletionsSessionLimitError, "event: error\n"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Request = httptest.NewRequest(http.MethodPost, tc.path, nil)
			c.Status(http.StatusOK)
			c.Writer.WriteHeaderNow()

			tc.write(&GatewayHandler{}, c, true)

			require.Equal(t, http.StatusOK, rec.Code)
			require.Contains(t, rec.Body.String(), tc.want)
			require.Contains(t, rec.Body.String(), gatewaySessionLimitCode)
		})
	}
}
