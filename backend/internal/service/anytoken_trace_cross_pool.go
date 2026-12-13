package service

// applyCrossPoolOverflow 为 trace 标注跨号池溢出（3.1 / 3.2 契约字段 cross_pool_overflow、overflow_group_id）。
//
// 用量 trace 在请求结束后由计费 worker 发出，拿不到请求级选号上下文，因此按最终服务账号的分组归属判定：
// Key 配置了溢出分组，且账号属于溢出分组、不属于 Key 自身分组（及其 Claude Code 降级分组）。
// 溢出选号只会在 Key 自身分组选不到账号时发生，所以“只属于溢出分组的账号”必然来自溢出。
func (p *AnyTokenTracePayload) applyCrossPoolOverflow(apiKey *APIKey, account *Account) {
	if p == nil {
		return
	}
	if overflowGroupID, ok := crossPoolOverflowGroupForAccount(apiKey, account); ok {
		p.CrossPoolOverflow = true
		p.OverflowGroupID = overflowGroupID
	}
}

func crossPoolOverflowGroupForAccount(apiKey *APIKey, account *Account) (int64, bool) {
	if apiKey == nil || account == nil || apiKey.GroupID == nil || apiKey.OverflowGroupID == nil {
		return 0, false
	}
	keyGroupID, overflowGroupID := *apiKey.GroupID, *apiKey.OverflowGroupID
	if overflowGroupID <= 0 || overflowGroupID == keyGroupID {
		return 0, false
	}
	// openAIStickyAccountMatchesGroup 是通用的“账号属于分组”判定（GroupIDs 或 AccountGroups 命中）。
	if !openAIStickyAccountMatchesGroup(account, &overflowGroupID) || openAIStickyAccountMatchesGroup(account, &keyGroupID) {
		return 0, false
	}
	if apiKey.Group != nil && apiKey.Group.FallbackGroupID != nil &&
		openAIStickyAccountMatchesGroup(account, apiKey.Group.FallbackGroupID) {
		return 0, false
	}
	return overflowGroupID, true
}
