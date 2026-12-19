package repository

import (
	"context"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/stretchr/testify/require"
)

func TestGetAuthoritativeTierGroupChecksBindingAndPolicy(t *testing.T) {
	db, mock, err := sqlmock.New()
	require.NoError(t, err)
	defer db.Close()
	repo := &apiKeyRepository{sql: db}
	id := int64(48)
	mock.ExpectQuery(`SELECT k.group_id, g.id, g.model_tier_restrictions`).WithArgs(int64(4), int64(2), "secret-test-key", id).WillReturnRows(sqlmock.NewRows([]string{"group_id", "id", "model_tier_restrictions"}).AddRow(id, id, []byte(`{"claude-fable-5-2":"MAX_ONLY"}`)))
	g, err := repo.GetAuthoritativeTierGroup(context.Background(), 4, 2, "secret-test-key", &id)
	require.NoError(t, err)
	require.Equal(t, "MAX_ONLY", g.ModelTierRestrictions["claude-fable-5-2"])
	mock.ExpectQuery(`SELECT k.group_id, g.id, g.model_tier_restrictions`).WithArgs(int64(4), int64(2), "secret-test-key", id).WillReturnRows(sqlmock.NewRows([]string{"group_id", "id", "model_tier_restrictions"}))
	_, err = repo.GetAuthoritativeTierGroup(context.Background(), 4, 2, "secret-test-key", &id)
	require.Error(t, err, "rebound or rotated key must fail closed")
	mock.ExpectQuery(`SELECT k.group_id, g.id, g.model_tier_restrictions`).WithArgs(int64(4), int64(2), "secret-test-key", id).WillReturnRows(sqlmock.NewRows([]string{"group_id", "id", "model_tier_restrictions"}).AddRow(id, id, []byte(`null`)))
	_, err = repo.GetAuthoritativeTierGroup(context.Background(), 4, 2, "secret-test-key", &id)
	require.Error(t, err, "JSON null must not silently disable a policy")
	require.NoError(t, mock.ExpectationsWereMet())
}
