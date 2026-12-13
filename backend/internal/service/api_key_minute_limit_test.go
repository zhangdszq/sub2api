//go:build unit

package service

import (
	"context"
	"errors"
	"testing"

	infraerrors "github.com/Wei-Shaw/sub2api/internal/pkg/errors"
	"github.com/stretchr/testify/require"
)

// Key 级分钟限额（3.1 契约）：RPM 入口自增判断、TPM 入口只读判断与入账累加、Redis 故障放行。

type minuteLimitCacheStub struct {
	*apiKeyCacheStub
	rpm      map[int64]int64
	tpm      map[int64]int64
	err      error
	rpmCalls int
}

func newMinuteLimitCacheStub() *minuteLimitCacheStub {
	return &minuteLimitCacheStub{apiKeyCacheStub: &apiKeyCacheStub{}, rpm: map[int64]int64{}, tpm: map[int64]int64{}}
}

func (s *minuteLimitCacheStub) IncrementAPIKeyRPM(_ context.Context, keyID int64) (int64, error) {
	s.rpmCalls++
	if s.err != nil {
		return 0, s.err
	}
	s.rpm[keyID]++
	return s.rpm[keyID], nil
}

func (s *minuteLimitCacheStub) GetAPIKeyTPM(_ context.Context, keyID int64) (int64, error) {
	if s.err != nil {
		return 0, s.err
	}
	return s.tpm[keyID], nil
}

func (s *minuteLimitCacheStub) AddAPIKeyTPM(_ context.Context, keyID, tokens int64) error {
	if s.err != nil {
		return s.err
	}
	s.tpm[keyID] += tokens
	return nil
}

func TestAPIKeyCheckMinuteLimits(t *testing.T) {
	ctx := context.Background()
	t.Run("rpm counts every request and rejects above the limit", func(t *testing.T) {
		cache := newMinuteLimitCacheStub()
		svc := &APIKeyService{cache: cache}
		key := &APIKey{ID: 1, RPMLimit: 2}
		require.NoError(t, svc.CheckMinuteLimits(ctx, key))
		require.NoError(t, svc.CheckMinuteLimits(ctx, key))
		err := svc.CheckMinuteLimits(ctx, key)
		require.ErrorIs(t, err, ErrAPIKeyRPMExceeded)
		require.Equal(t, 429, infraerrors.Code(err))
	})
	t.Run("tpm rejects at the limit without consuming rpm", func(t *testing.T) {
		cache := newMinuteLimitCacheStub()
		cache.tpm[1] = 100
		svc := &APIKeyService{cache: cache}
		err := svc.CheckMinuteLimits(ctx, &APIKey{ID: 1, RPMLimit: 5, TPMLimit: 100})
		require.ErrorIs(t, err, ErrAPIKeyTPMExceeded)
		require.Zero(t, cache.rpmCalls)
		cache.tpm[1] = 99
		require.NoError(t, svc.CheckMinuteLimits(ctx, &APIKey{ID: 1, RPMLimit: 5, TPMLimit: 100}))
	})
	t.Run("redis failure fails open", func(t *testing.T) {
		cache := newMinuteLimitCacheStub()
		cache.err = errors.New("redis down")
		svc := &APIKeyService{cache: cache}
		require.NoError(t, svc.CheckMinuteLimits(ctx, &APIKey{ID: 1, RPMLimit: 1, TPMLimit: 1}))
		require.NoError(t, (&APIKeyService{cache: &apiKeyCacheStub{}}).CheckMinuteLimits(ctx, &APIKey{ID: 1, RPMLimit: 1}))
	})
	t.Run("unlimited key never touches redis", func(t *testing.T) {
		cache := newMinuteLimitCacheStub()
		require.NoError(t, (&APIKeyService{cache: cache}).CheckMinuteLimits(ctx, &APIKey{ID: 1}))
		require.Zero(t, cache.rpmCalls)
	})
}

func TestApplyUsageBillingRecordsTPMExcludingCacheRead(t *testing.T) {
	usage := &UsageLog{InputTokens: 10, OutputTokens: 20, CacheCreationTokens: 5, CacheReadTokens: 1000}
	run := func(key *APIKey, simpleOnly bool) *minuteLimitCacheStub {
		cache := newMinuteLimitCacheStub()
		svc := &APIKeyService{cache: cache}
		_, err := applyUsageBilling(context.Background(), "", usage, &postUsageBillingParams{
			Cost: &CostBreakdown{}, APIKey: key, Account: &Account{ID: 3}, APIKeyService: svc,
			SimpleModeKeyRateLimitOnly: simpleOnly,
		}, &billingDeps{}, nil)
		if !simpleOnly {
			require.NoError(t, err)
		}
		return cache
	}
	require.Equal(t, int64(35), run(&APIKey{ID: 1, TPMLimit: 100}, false).tpm[1])
	require.Empty(t, run(&APIKey{ID: 1}, false).tpm, "keys without tpm_limit skip the Redis write")
	require.Empty(t, run(&APIKey{ID: 1, TPMLimit: 100}, true).tpm)
}
