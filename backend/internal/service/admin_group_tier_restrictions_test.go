//go:build unit

package service

import (
	"context"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAdminGroupTierRestrictionUpdate(t *testing.T) {
	existing := map[string]string{"claude-fable-5-2*": "MAX_ONLY"}
	for _, tc := range []struct {
		name  string
		input map[string]string
		want  map[string]string
	}{
		{"omitted preserves", nil, existing},
		{"empty clears", map[string]string{}, map[string]string{}},
		{"replace", map[string]string{"claude-fable-5-2": "MAX_ONLY"}, map[string]string{"claude-fable-5-2": "MAX_ONLY"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := &groupPlatformRepoStub{group: &Group{ID: 7, Name: "g", Platform: PlatformAnthropic, ModelTierRestrictions: existing}}
			svc := &adminServiceImpl{groupRepo: repo}
			got, err := svc.UpdateGroup(context.Background(), 7, &UpdateGroupInput{ModelTierRestrictions: tc.input})
			require.NoError(t, err)
			require.Equal(t, tc.want, got.ModelTierRestrictions)
			require.Equal(t, tc.input != nil, repo.updated.UpdateModelTierRestrictions, "only explicit input may write the policy column")
		})
	}
	repo := &groupPlatformRepoStub{group: &Group{ID: 7, Name: "g", Platform: PlatformAnthropic}}
	_, err := (&adminServiceImpl{groupRepo: repo}).UpdateGroup(context.Background(), 7, &UpdateGroupInput{ModelTierRestrictions: map[string]string{"claude-fable*": "MAX"}})
	require.Error(t, err)
	require.Nil(t, repo.updated)
}

// raceTierGroupRepo interleaves two admin updates after each has loaded its
// snapshot. Its Update honors the same explicit policy write mask as the real
// repository, modeling the SQL update on the committed group row.
type raceTierGroupRepo struct {
	GroupRepository
	mu        sync.Mutex
	group     Group
	loaded    chan struct{}
	resume    chan struct{}
	blockOnce sync.Once
}

func (r *raceTierGroupRepo) GetByID(_ context.Context, _ int64) (*Group, error) {
	r.mu.Lock()
	copy := r.group
	r.mu.Unlock()
	return &copy, nil
}

func (r *raceTierGroupRepo) Update(_ context.Context, group *Group) error {
	if group.Name == "unrelated" {
		r.blockOnce.Do(func() { close(r.loaded); <-r.resume })
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if group.UpdateModelTierRestrictions {
		r.group.ModelTierRestrictions = group.ModelTierRestrictions
	}
	r.group.Name = group.Name
	group.ModelTierRestrictions = r.group.ModelTierRestrictions
	return nil
}

func TestAdminGroupOmittedTierPolicyDoesNotOverwriteConcurrentChange(t *testing.T) {
	repo := &raceTierGroupRepo{group: Group{ID: 7, Name: "original", Platform: PlatformAnthropic,
		ModelTierRestrictions: map[string]string{}}, loaded: make(chan struct{}), resume: make(chan struct{})}
	svc := &adminServiceImpl{groupRepo: repo}
	errCh := make(chan error, 1)
	go func() {
		_, err := svc.UpdateGroup(context.Background(), 7, &UpdateGroupInput{Name: "unrelated"})
		errCh <- err
	}()
	<-repo.loaded
	_, err := svc.UpdateGroup(context.Background(), 7, &UpdateGroupInput{
		ModelTierRestrictions: map[string]string{"claude-fable-5-2": "MAX_ONLY"},
	})
	require.NoError(t, err)
	close(repo.resume)
	require.NoError(t, <-errCh)
	require.Equal(t, map[string]string{"claude-fable-5-2": "MAX_ONLY"}, repo.group.ModelTierRestrictions)
	_, err = svc.UpdateGroup(context.Background(), 7, &UpdateGroupInput{ModelTierRestrictions: map[string]string{}})
	require.NoError(t, err)
	require.Empty(t, repo.group.ModelTierRestrictions, "explicit empty object clears the policy")
}
