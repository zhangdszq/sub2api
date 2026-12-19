//go:build unit

package repository

import (
	"context"
	"database/sql"
	"os"
	"testing"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	dbent "github.com/Wei-Shaw/sub2api/ent"
	_ "github.com/lib/pq"
	"github.com/stretchr/testify/require"
)

// The DSN must refer to a disposable dedicated database: Schema.Create modifies
// the schema. This test uses real independent snapshots of the same row.
func TestTierRestrictionsConcurrentUnrelatedGroupUpdatePostgres(t *testing.T) {
	dsn := os.Getenv("TEST_TIER_RACE_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set TEST_TIER_RACE_POSTGRES_DSN to an isolated disposable database")
	}
	ctx := context.Background()
	db, err := sql.Open("postgres", dsn)
	require.NoError(t, err)
	defer db.Close()
	client := dbent.NewClient(dbent.Driver(entsql.OpenDB(dialect.Postgres, db)))
	defer client.Close()
	require.NoError(t, client.Schema.Create(ctx))
	created, err := client.Group.Create().SetName("tier-race-test").Save(ctx)
	require.NoError(t, err)
	repo := NewGroupRepository(client, db)
	older, err := repo.GetByIDLite(ctx, created.ID)
	require.NoError(t, err)
	newer, err := repo.GetByIDLite(ctx, created.ID)
	require.NoError(t, err)
	newer.ModelTierRestrictions = map[string]string{"claude-fable-5-2": "MAX_ONLY"}
	newer.UpdateModelTierRestrictions = true
	require.NoError(t, repo.Update(ctx, newer))
	older.Name = "unrelated-change"
	require.NoError(t, repo.Update(ctx, older))
	actual, err := repo.GetByIDLite(ctx, created.ID)
	require.NoError(t, err)
	require.Equal(t, "unrelated-change", actual.Name)
	require.Equal(t, map[string]string{"claude-fable-5-2": "MAX_ONLY"}, actual.ModelTierRestrictions)
	require.Equal(t, actual.ModelTierRestrictions, older.ModelTierRestrictions)
	actual.ModelTierRestrictions = map[string]string{}
	actual.UpdateModelTierRestrictions = true
	require.NoError(t, repo.Update(ctx, actual))
	actual, err = repo.GetByIDLite(ctx, created.ID)
	require.NoError(t, err)
	require.Empty(t, actual.ModelTierRestrictions)
}
