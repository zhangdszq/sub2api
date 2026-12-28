package service

import (
	"context"
	"strings"

	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
)

type anyTokenAliasRepository interface {
	AnyTokenAliasOwners(context.Context, int64, string) (map[int64]string, error)
}
type anyTokenAliasKey struct{}
type anyTokenAlias struct {
	groupID int64
	model   string
	owners  map[int64]string
}

// OAuth accepts unknown names. Resolve managed aliases before applying stickiness,
// exclusions or load balancing. Identity mappings retain normal mixed scheduling.
func (s *OpenAIGatewayService) withChannelAlias(ctx context.Context, groupID *int64, model string) (context.Context, error) {
	model = strings.TrimSpace(model)
	if s == nil || groupID == nil || model == "" {
		return ctx, nil
	}
	if prior, ok := ctx.Value(anyTokenAliasKey{}).(anyTokenAlias); ok && prior.groupID == *groupID && prior.model == model {
		return ctx, nil
	}
	if group, ok := ctx.Value(ctxkey.Group).(*Group); ok && group != nil && group.ID == *groupID && group.Name != "" && !strings.HasPrefix(group.Name, "dept-mix-") && !strings.HasPrefix(group.Name, "ATKEY-") {
		return ctx, nil
	}
	repo, ok := s.accountRepo.(anyTokenAliasRepository)
	if !ok {
		return ctx, nil
	}
	owners, err := repo.AnyTokenAliasOwners(ctx, *groupID, model)
	if err != nil {
		return ctx, err
	}
	return context.WithValue(ctx, anyTokenAliasKey{}, anyTokenAlias{*groupID, model, owners}), nil
}

func hasChannelAlias(ctx context.Context) bool {
	alias, _ := ctx.Value(anyTokenAliasKey{}).(anyTokenAlias)
	return len(alias.owners) > 0
}

func ownsChannelAlias(ctx context.Context, account *Account) bool {
	alias, ok := ctx.Value(anyTokenAliasKey{}).(anyTokenAlias)
	if !ok || len(alias.owners) == 0 {
		return true
	}
	if account == nil || account.Type != AccountTypeAPIKey {
		return false
	}
	target, ok := alias.owners[account.ID]
	snapshot := *account
	return ok && snapshot.GetModelMapping()[alias.model] == target
}
