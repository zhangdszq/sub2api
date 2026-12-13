package service

import (
	"context"
	"errors"
	"fmt"

	infraerrors "github.com/Wei-Shaw/sub2api/internal/pkg/errors"
)

// API Key 每分钟限额与满载溢出分组的配置校验（AnyToken 桥接接口 3.1 契约）。
var (
	ErrAPIKeyMinuteLimitInvalid = infraerrors.BadRequest(
		"API_KEY_MINUTE_LIMIT_INVALID", "rpm_limit and tpm_limit must be non-negative")
	ErrAPIKeyOverflowGroupInvalid = infraerrors.BadRequest(
		"API_KEY_OVERFLOW_GROUP_INVALID", "invalid overflow_group_id")
)

func validateAPIKeyMinuteLimits(rpm, tpm *int) error {
	for _, v := range []*int{rpm, tpm} {
		if v != nil && *v < 0 {
			return ErrAPIKeyMinuteLimitInvalid
		}
	}
	return nil
}

// normalizeOverflowGroupID 校验并归一化溢出分组：nil/0 表示不溢出；
// 否则要求 Key 绑定了分组、溢出分组存在、与 Key 分组同平台且不等于自身。
func (s *APIKeyService) normalizeOverflowGroupID(ctx context.Context, keyGroupID, overflowGroupID *int64) (*int64, error) {
	if overflowGroupID == nil || *overflowGroupID == 0 {
		return nil, nil
	}
	id := *overflowGroupID
	if id < 0 {
		return nil, invalidOverflowGroup("must be positive")
	}
	if keyGroupID == nil || *keyGroupID <= 0 {
		return nil, invalidOverflowGroup("api key has no group")
	}
	if id == *keyGroupID {
		return nil, invalidOverflowGroup("overflow group equals the key's own group")
	}
	keyGroup, err := s.lookupOverflowValidationGroup(ctx, *keyGroupID)
	if err != nil {
		return nil, err
	}
	overflow, err := s.lookupOverflowValidationGroup(ctx, id)
	if err != nil {
		if errors.Is(err, ErrGroupNotFound) {
			return nil, invalidOverflowGroup(fmt.Sprintf("overflow group %d not found", id))
		}
		return nil, err
	}
	if overflow.Platform != keyGroup.Platform {
		return nil, invalidOverflowGroup(fmt.Sprintf(
			"overflow group platform %q differs from key group platform %q", overflow.Platform, keyGroup.Platform))
	}
	return &id, nil
}

func (s *APIKeyService) lookupOverflowValidationGroup(ctx context.Context, groupID int64) (*Group, error) {
	if s.groupRepo == nil {
		return nil, fmt.Errorf("get group: group repository unavailable")
	}
	group, err := s.groupRepo.GetByIDLite(ctx, groupID)
	if err != nil {
		if errors.Is(err, ErrGroupNotFound) {
			return nil, ErrGroupNotFound
		}
		return nil, fmt.Errorf("get group: %w", err)
	}
	if group == nil {
		return nil, ErrGroupNotFound
	}
	return group, nil
}

func invalidOverflowGroup(detail string) error {
	return infraerrors.BadRequest(ErrAPIKeyOverflowGroupInvalid.Reason, "invalid overflow_group_id: "+detail)
}

// applyMinuteLimitAndOverflowUpdate 把 rpm_limit / tpm_limit / overflow_group_id 的变更写入 apiKey 与 fields。
// overflow_group_id 显式提交时按最终分组校验；只改分组时，若已配置溢出分组也按新分组重新校验，
// 避免出现“溢出分组等于自身”或跨平台的残留配置。
func (s *APIKeyService) applyMinuteLimitAndOverflowUpdate(
	ctx context.Context, apiKey *APIKey, req UpdateAPIKeyRequest, originalGroupID *int64, fields *APIKeyUpdateFields,
) error {
	if req.RPMLimit != nil {
		apiKey.RPMLimit = *req.RPMLimit
		fields.MinuteLimits = true
	}
	if req.TPMLimit != nil {
		apiKey.TPMLimit = *req.TPMLimit
		fields.MinuteLimits = true
	}

	requested := req.OverflowGroupID
	if requested == nil {
		if apiKey.OverflowGroupID == nil || sameGroupID(originalGroupID, apiKey.GroupID) {
			return nil
		}
		requested = apiKey.OverflowGroupID
	}
	normalized, err := s.normalizeOverflowGroupID(ctx, apiKey.GroupID, requested)
	if err != nil {
		return err
	}
	apiKey.OverflowGroupID = normalized
	fields.OverflowGroupID = true
	return nil
}

func sameGroupID(a, b *int64) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}
