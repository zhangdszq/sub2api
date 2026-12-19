package service

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestVerifiedClaudeModeColdStoreFailureNeverForwards(t *testing.T) {
	enableExperimentalDualAnchorForTest(t)
	gin.SetMode(gin.TestMode)
	for _, count := range []bool{false, true} {
		t.Run(map[bool]string{false: "messages", true: "count"}[count], func(t *testing.T) {
			repo := &claudeModeRepo{getErr: errors.New("store unavailable")}
			settings := NewSettingService(repo, nil)
			ctx := context.WithValue(context.Background(), ctxkey.UserID, int64(41))
			// Handler preflight historically accessed this legacy resolver first.
			// Its unverified MICRO fallback must not become trusted for forwarding.
			require.Equal(t, ClaudeInjectionModeMicro, settings.ClaudeOAuthInjectionModeForUser(ctx, 41))
			upstream := &anthropicHTTPUpstreamRecorder{}
			svc := &GatewayService{settingService: settings, httpUpstream: upstream}
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil).WithContext(ctx)
			body := []byte(`{"model":"claude-opus-5-5","max_tokens":128,"messages":[{"role":"user","content":"hi"}]}`)
			parsed, err := ParseGatewayRequest(NewRequestBodyRef(body), PlatformAnthropic)
			require.NoError(t, err)
			account := &Account{ID: 2, Platform: PlatformAnthropic, Type: AccountTypeOAuth}
			if count {
				err = svc.ForwardCountTokens(ctx, c, account, parsed)
			} else {
				_, err = svc.Forward(ctx, c, account, parsed)
			}
			require.Error(t, err)
			require.Equal(t, http.StatusServiceUnavailable, w.Code)
			require.Empty(t, upstream.lastBody)
		})
	}
}

func TestVerifiedClaudeModeDefaultWarmAndRelay(t *testing.T) {
	enableExperimentalDualAnchorForTest(t)
	ctx := context.WithValue(context.Background(), ctxkey.UserID, int64(42))
	repo := &claudeModeRepo{}
	settings := NewSettingService(repo, nil)
	svc := &GatewayService{settingService: settings}
	verified, err := svc.EnsureVerifiedClaudeInjectionMode(ctx, nil)
	require.NoError(t, err)
	require.Equal(t, ClaudeInjectionModeMicro, svc.claudeOAuthInjectionMode(verified), "verified missing key is the MICRO default")
	require.NoError(t, settings.SetClaudeOAuthInjectionModeForUser(ctx, 42, ClaudeInjectionModeZero))
	repo.mu.Lock()
	repo.getErr = errors.New("store unavailable")
	repo.mu.Unlock()
	_, err = svc.EnsureVerifiedClaudeInjectionMode(ctx, nil)
	require.Error(t, err, "cached modes cannot detect another node's updates")
	t.Setenv(anyTokenBridgeTokenEnv, "mode-relay-test")
	headers := injectionRelayTestHeaders("mode-relay-test", ClaudeInjectionModeZero, "/v1/messages", time.Now())
	relay := WithVerifiedClaudeInjectionModeFromRelay(ctx, headers, "/v1/messages")
	verified, err = (&GatewayService{}).EnsureVerifiedClaudeInjectionMode(relay, nil)
	require.NoError(t, err)
	require.Equal(t, ClaudeInjectionModeZero, svc.claudeOAuthInjectionMode(verified))
}

func TestVerifiedClaudeModeObservesOtherNodeChange(t *testing.T) {
	enableExperimentalDualAnchorForTest(t)
	ctx := context.WithValue(context.Background(), ctxkey.UserID, int64(42))
	repo := &claudeModeRepo{}
	nodeA := NewSettingService(repo, nil)
	nodeB := NewSettingService(repo, nil)
	svc := &GatewayService{settingService: nodeA}
	first, err := svc.EnsureVerifiedClaudeInjectionMode(ctx, nil)
	require.NoError(t, err)
	require.Equal(t, ClaudeInjectionModeMicro, svc.claudeOAuthInjectionMode(first))
	require.NoError(t, nodeB.SetClaudeOAuthInjectionModeForUser(ctx, 42, ClaudeInjectionModeZero))
	second, err := svc.EnsureVerifiedClaudeInjectionMode(ctx, nil)
	require.NoError(t, err)
	require.Equal(t, ClaudeInjectionModeZero, svc.claudeOAuthInjectionMode(second))
	require.NoError(t, nodeB.SetClaudeOAuthInjectionModeForUser(ctx, 42, ClaudeInjectionModeFull))
	third, err := svc.EnsureVerifiedClaudeInjectionMode(ctx, nil)
	require.NoError(t, err)
	require.Equal(t, ClaudeInjectionModeFull, svc.claudeOAuthInjectionMode(third))
}

func TestVerifiedClaudeModeRequestReusesSnapshot(t *testing.T) {
	enableExperimentalDualAnchorForTest(t)
	ctx := context.WithValue(context.Background(), ctxkey.UserID, int64(42))
	repo := &claudeModeRepo{}
	svc := &GatewayService{settingService: NewSettingService(repo, nil)}
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil).WithContext(ctx)
	_, err := svc.EnsureVerifiedClaudeInjectionMode(ctx, c)
	require.NoError(t, err)
	_, err = svc.EnsureVerifiedClaudeInjectionMode(c.Request.Context(), c)
	require.NoError(t, err)
	repo.mu.Lock()
	reads := repo.reads
	repo.mu.Unlock()
	require.Equal(t, 1, reads)
}

func TestVerifiedClaudeModeAllEnterprisesDisabledPreservesLegacy(t *testing.T) {
	enableExperimentalDualAnchorForTest(t)
	experimentalDualAnchorConfig.allEnterprises = false
	ctx := context.WithValue(context.Background(), ctxkey.UserID, int64(42))
	repo := &claudeModeRepo{getErr: errors.New("store unavailable")}
	svc := &GatewayService{settingService: NewSettingService(repo, nil)}
	got, err := svc.EnsureVerifiedClaudeInjectionMode(ctx, nil)
	require.NoError(t, err)
	require.Same(t, ctx, got)
	repo.mu.Lock()
	reads := repo.reads
	repo.mu.Unlock()
	require.Zero(t, reads, "main gate on and ALL gate off must not read the store")
}

func TestVerifiedClaudeModeConcurrentWritesAreUserScoped(t *testing.T) {
	enableExperimentalDualAnchorForTest(t)
	for _, tc := range []struct {
		name        string
		changedUser int64
		wantError   bool
	}{
		{"other enterprise", 43, false}, {"same enterprise", 42, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := &claudeModeRepo{started: make(chan struct{}), release: make(chan struct{})}
			settings := NewSettingService(repo, nil)
			svc := &GatewayService{settingService: settings}
			ctx := context.WithValue(context.Background(), ctxkey.UserID, int64(42))
			result := make(chan error, 1)
			go func() { _, err := svc.EnsureVerifiedClaudeInjectionMode(ctx, nil); result <- err }()
			select {
			case <-repo.started:
			case <-time.After(time.Second):
				t.Fatal("read did not start")
			}
			require.NoError(t, settings.SetClaudeOAuthInjectionModeForUser(ctx, tc.changedUser, ClaudeInjectionModeZero))
			close(repo.release)
			select {
			case err := <-result:
				if tc.wantError {
					require.Error(t, err)
				} else {
					require.NoError(t, err)
				}
			case <-time.After(time.Second):
				t.Fatal("read did not finish")
			}
			settings.claudeUserModeMu.Lock()
			require.Empty(t, settings.claudeUserModeReadStates, "completed reads must not leak version state")
			settings.claudeUserModeMu.Unlock()
		})
	}
}

func TestVerifiedClaudeModeFailureDoesNotCorruptStartedStream(t *testing.T) {
	enableExperimentalDualAnchorForTest(t)
	ctx := context.WithValue(context.Background(), ctxkey.UserID, int64(42))
	for _, endpoint := range []string{"messages", "chat", "responses"} {
		t.Run(endpoint, func(t *testing.T) {
			repo := &claudeModeRepo{getErr: errors.New("store unavailable")}
			upstream := &anthropicHTTPUpstreamRecorder{}
			svc := &GatewayService{settingService: NewSettingService(repo, nil), httpUpstream: upstream}
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodPost, "/v1/"+endpoint, nil).WithContext(ctx)
			_, err := c.Writer.WriteString(": ping\n\n")
			require.NoError(t, err)
			body := []byte(`{"model":"claude-opus-5-5","max_tokens":128,"messages":[{"role":"user","content":"hi"}]}`)
			parsed, err := ParseGatewayRequest(NewRequestBodyRef(body), PlatformAnthropic)
			require.NoError(t, err)
			account := &Account{ID: 2, Platform: PlatformAnthropic, Type: AccountTypeOAuth}
			switch endpoint {
			case "messages":
				_, err = svc.Forward(ctx, c, account, parsed)
			case "chat":
				_, err = svc.ForwardAsChatCompletions(ctx, c, account, body, parsed)
			case "responses":
				_, err = svc.ForwardAsResponses(ctx, c, account, body, parsed)
			}
			require.Error(t, err)
			require.Equal(t, ": ping\n\n", w.Body.String())
			require.Empty(t, upstream.lastBody)
		})
	}
}

func TestVerifiedClaudeModeExpiryRecoveryAndUserIsolation(t *testing.T) {
	enableExperimentalDualAnchorForTest(t)
	ctx := context.WithValue(context.Background(), ctxkey.UserID, int64(42))
	repo := &claudeModeRepo{getErr: errors.New("store unavailable")}
	settings := NewSettingService(repo, nil)
	svc := &GatewayService{settingService: settings}
	_, err := svc.EnsureVerifiedClaudeInjectionMode(ctx, nil)
	require.Error(t, err)
	// Recovery must replace any unverified fallback immediately, not after an
	// error-cache TTL expires.
	repo.mu.Lock()
	repo.getErr = nil
	repo.values = map[string]string{claudeOAuthUserInjectionModeKey(42): ClaudeInjectionModeZero}
	repo.mu.Unlock()
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/v1/messages", nil).WithContext(ctx)
	verified, err := svc.EnsureVerifiedClaudeInjectionMode(ctx, c)
	require.NoError(t, err)
	require.Equal(t, ClaudeInjectionModeZero, svc.claudeOAuthInjectionMode(verified))
	// A request-local snapshot is never accepted for another authenticated ID.
	other := context.WithValue(context.Background(), ctxkey.UserID, int64(43))
	verified, err = svc.EnsureVerifiedClaudeInjectionMode(other, c)
	require.NoError(t, err)
	require.Equal(t, ClaudeInjectionModeMicro, svc.claudeOAuthInjectionMode(verified))
	// An expired ZERO entry is not authoritative during an outage.
	settings.claudeUserModeMu.Lock()
	entry := settings.claudeUserModeCache[42]
	entry.expiresAt = time.Now().Add(-time.Second)
	settings.claudeUserModeCache[42] = entry
	settings.claudeUserModeMu.Unlock()
	repo.mu.Lock()
	repo.getErr = errors.New("store unavailable")
	repo.mu.Unlock()
	_, err = svc.EnsureVerifiedClaudeInjectionMode(ctx, nil)
	require.Error(t, err)
}
