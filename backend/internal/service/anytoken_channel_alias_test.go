package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

type channelTestRepo struct{ schedulerTestOpenAIAccountRepo }

func (r channelTestRepo) AnyTokenAliasOwners(ctx context.Context, groupID int64, model string) (map[int64]string, error) {
	if model == "team-fast" && groupID == 10121 {
		return map[int64]string{21612: "gpt-5.1"}, nil
	}
	return nil, nil
}

func TestAnyTokenChannelAlias(t *testing.T) {
	for _, flag := range []string{"true", "false"} {
		t.Run(flag, func(t *testing.T) {
			resetOpenAIAdvancedSchedulerSettingCacheForTest()
			t.Cleanup(resetOpenAIAdvancedSchedulerSettingCacheForTest)

			ctx := context.Background()
			groupID := int64(10121)
			accounts := []Account{
				{
					ID:          21611,
					Platform:    PlatformOpenAI,
					Type:        AccountTypeOAuth,
					Status:      StatusActive,
					Schedulable: true,
					Concurrency: 1,
					Priority:    0,
					GroupIDs:    []int64{groupID},
					Credentials: map[string]any{"plan_type": "team"},
				},
				{
					ID:          21612,
					Platform:    PlatformOpenAI,
					Type:        AccountTypeAPIKey,
					Status:      StatusActive,
					Schedulable: true,
					Concurrency: 1,
					Priority:    100,
					Credentials: map[string]any{"model_mapping": map[string]any{"team-fast": "gpt-5.1", "gpt-5.1": "gpt-5.1"}},
					GroupIDs:    []int64{groupID},
				},
			}
			concurrencyCache := schedulerTestConcurrencyCache{
				acquireResults: map[int64]bool{21611: true, 21612: true},
				loadMap: map[int64]*AccountLoadInfo{
					21611: {AccountID: 21611, LoadRate: 0, WaitingCount: 0},
					21612: {AccountID: 21612, LoadRate: 90, WaitingCount: 1},
				},
			}
			svc := &OpenAIGatewayService{
				accountRepo:        channelTestRepo{schedulerTestOpenAIAccountRepo{accounts: accounts}},
				cache:              &schedulerTestGatewayCache{sessionBindings: map[string]int64{"session_subscription_fallback": 21611}},
				cfg:                newSchedulerTestSubscriptionPriorityConfig(),
				rateLimitService:   newOpenAIAdvancedSchedulerRateLimitService(flag, "", "true"),
				concurrencyService: NewConcurrencyService(concurrencyCache),
			}

			selection, _, err := svc.SelectAccountWithScheduler(ctx, &groupID, "", "session_subscription_fallback", "team-fast", nil, OpenAIUpstreamTransportAny, false)
			require.NoError(t, err)
			require.NotNil(t, selection)
			require.NotNil(t, selection.Account)
			require.Equal(t, int64(21612), selection.Account.ID)
			require.True(t, selection.Acquired)
			if selection.ReleaseFunc != nil {
				selection.ReleaseFunc()
			}

			excluded := map[int64]struct{}{21612: {}}
			other, _, err := svc.SelectAccountWithScheduler(ctx, &groupID, "", "", "team-fast", excluded, OpenAIUpstreamTransportAny, false)
			require.Error(t, err)
			require.Nil(t, other)
			count, err := svc.SelectAccountForTokenCount(ctx, &groupID, "", "team-fast", "", PlatformOpenAI)
			require.NoError(t, err)
			require.Equal(t, int64(21612), count.ID)
			native, err := svc.SelectAccountForModelWithExclusions(ctx, &groupID, "", "gpt-5.1", excluded)
			require.NoError(t, err)
			require.Equal(t, int64(21611), native.ID)
		})
	}
}
