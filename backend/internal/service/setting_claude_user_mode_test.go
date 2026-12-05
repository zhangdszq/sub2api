package service

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type claudeModeRepo struct {
	SettingRepository
	mu               sync.Mutex
	values           map[string]string
	reads            int
	getErr, setErr   error
	started, release chan struct{}
}

func (r *claudeModeRepo) GetValue(_ context.Context, key string) (string, error) {
	r.mu.Lock()
	r.reads++
	value, ok := r.values[key]
	err := r.getErr
	started, release := r.started, r.release
	r.mu.Unlock()
	if started != nil {
		close(started)
		<-release
	}
	if err != nil {
		return "", err
	}
	if !ok {
		return "", ErrSettingNotFound
	}
	return value, nil
}
func (r *claudeModeRepo) Set(_ context.Context, key, value string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.setErr != nil {
		return r.setErr
	}
	if r.values == nil {
		r.values = map[string]string{}
	}
	r.values[key] = value
	return nil
}

func TestClaudeUserInjectionMode_DefaultIsolationAndInvalidation(t *testing.T) {
	ctx := context.Background()
	repo := &claudeModeRepo{}
	svc := NewSettingService(repo, nil)
	require.True(t, svc.ClaudeOAuthMinimalSystemForUser(ctx, 1))
	require.True(t, svc.ClaudeOAuthMinimalSystemForUser(ctx, 1))
	require.Equal(t, 1, repo.reads)
	require.NoError(t, svc.SetClaudeOAuthInjectionModeForUser(ctx, 1, ClaudeInjectionModeFull))
	require.False(t, svc.ClaudeOAuthMinimalSystemForUser(ctx, 1))
	require.Equal(t, 1, repo.reads)
	require.True(t, svc.ClaudeOAuthMinimalSystemForUser(ctx, 2))
	require.Equal(t, 2, repo.reads)
	mode, err := svc.GetClaudeOAuthInjectionModeForUser(ctx, 1)
	require.NoError(t, err)
	require.Equal(t, ClaudeInjectionModeFull, mode)
	// A new service instance also resolves the persisted value.
	require.False(t, NewSettingService(repo, nil).ClaudeOAuthMinimalSystemForUser(ctx, 1))
	require.NoError(t, svc.SetClaudeOAuthInjectionModeForUser(ctx, 1, ClaudeInjectionModeMicro))
	require.True(t, svc.ClaudeOAuthMinimalSystemForUser(ctx, 1))
	require.Equal(t, ClaudeInjectionModeMicro, repo.values[claudeOAuthUserInjectionModeKey(1)])
}

func TestClaudeUserInjectionMode_InvalidAndFailedOperations(t *testing.T) {
	ctx := context.Background()
	repo := &claudeModeRepo{}
	svc := NewSettingService(repo, nil)
	for _, mode := range []string{"", "full", "OTHER"} {
		require.Error(t, svc.SetClaudeOAuthInjectionModeForUser(ctx, 1, mode))
	}
	require.Error(t, svc.SetClaudeOAuthInjectionModeForUser(ctx, 0, ClaudeInjectionModeFull))
	require.Empty(t, repo.values)
	require.NoError(t, svc.SetClaudeOAuthInjectionModeForUser(ctx, 1, ClaudeInjectionModeFull))
	repo.setErr = errors.New("write failed")
	require.Error(t, svc.SetClaudeOAuthInjectionModeForUser(ctx, 1, ClaudeInjectionModeMicro))
	require.False(t, svc.ClaudeOAuthMinimalSystemForUser(ctx, 1))
	repo.getErr = errors.New("read failed")
	_, err := svc.GetClaudeOAuthInjectionModeForUser(ctx, 2)
	require.Error(t, err)
	require.True(t, svc.ClaudeOAuthMinimalSystemForUser(ctx, 2))
	reads := repo.reads
	require.True(t, svc.ClaudeOAuthMinimalSystemForUser(ctx, 2))
	require.Equal(t, reads, repo.reads)
}

func TestClaudeUserInjectionMode_CacheExpiryAndBound(t *testing.T) {
	ctx := context.Background()
	repo := &claudeModeRepo{}
	svc := NewSettingService(repo, nil)
	require.True(t, svc.ClaudeOAuthMinimalSystemForUser(ctx, 1))
	repo.values = map[string]string{claudeOAuthUserInjectionModeKey(1): ClaudeInjectionModeFull}
	svc.claudeUserModeMu.Lock()
	svc.claudeUserModeCache[1] = cachedClaudeUserMode{mode: ClaudeInjectionModeMicro, expiresAt: time.Now().Add(-time.Second)}
	svc.claudeUserModeMu.Unlock()
	require.False(t, svc.ClaudeOAuthMinimalSystemForUser(ctx, 1))
	require.Equal(t, 2, repo.reads)
	svc.claudeUserModeMu.Lock()
	for id := int64(1); id <= claudeUserModeCacheLimit+10; id++ {
		svc.cacheClaudeUserModeLocked(id, ClaudeInjectionModeMicro, claudeUserModeCacheTTL)
	}
	n := len(svc.claudeUserModeCache)
	svc.claudeUserModeMu.Unlock()
	require.LessOrEqual(t, n, claudeUserModeCacheLimit)
}

func TestClaudeUserInjectionMode_InFlightReadCannotOverwriteSave(t *testing.T) {
	ctx := context.Background()
	repo := &claudeModeRepo{started: make(chan struct{}), release: make(chan struct{})}
	svc := NewSettingService(repo, nil)
	result := make(chan bool, 1)
	go func() { result <- svc.ClaudeOAuthMinimalSystemForUser(ctx, 1) }()
	select {
	case <-repo.started:
	case <-time.After(time.Second):
		t.Fatal("read did not start")
	}
	require.NoError(t, svc.SetClaudeOAuthInjectionModeForUser(ctx, 1, ClaudeInjectionModeFull))
	close(repo.release)
	select {
	case minimal := <-result:
		require.False(t, minimal)
	case <-time.After(time.Second):
		t.Fatal("read did not finish")
	}
	require.False(t, svc.ClaudeOAuthMinimalSystemForUser(ctx, 1))
}
