package repository

import (
	"context"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/stretchr/testify/require"
)

func TestAnyTokenChannelMeterFollowsLockedRow(t *testing.T) {
	for _, meter := range []any{[]byte("2.75"), nil} {
		client, mock := newOllamaCloudUsageRepositoryTestClient(t)
		account := &service.Account{ID: 17, Platform: service.PlatformOpenAI, Type: service.AccountTypeAPIKey,
			Name: "AT-CHANNEL-fixture", Extra: map[string]any{"quota_used": 1.25, "quota_limit": 30}}
		mock.ExpectQuery("(?s)SELECT.*extra -> 'quota_used'.*FOR NO KEY UPDATE").
			WillReturnRows(sqlmock.NewRows(accountMergeMockColumns()).
				AddRow(true, false, true, nil, nil, nil, nil, nil, nil, false, nil, nil, nil, nil, nil, meter))
		extra, err := lockAndMergeAccountProbeExtra(context.Background(), client, account, service.AccountBillingSettingsUpdate{})
		require.NoError(t, err)
		if meter != nil {
			require.Equal(t, 2.75, extra["quota_used"])
		} else {
			require.NotContains(t, extra, "quota_used")
		}
		require.Equal(t, 30, extra["quota_limit"])
		require.NoError(t, mock.ExpectationsWereMet())
	}
}
