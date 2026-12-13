package service

// gatewayRuntimeExtraKeys 列出只由网关运行时写入的 extra 键（目前是模型级限流/冷却）。
//
// 管理端编辑和 AnyToken 控制面的例行同步都会整包提交 extra。这些键必须以库内最新值为准，
// 包括已被清除的情况：否则例行同步会抹掉刚写入的 429/529/credits 冷却，
// 或把编辑表单里过期的旧快照写回。需要清除时应调用 clear-error、clear-rate-limit、
// recover-state 等专用接口，而不是通过 PUT extra。
var gatewayRuntimeExtraKeys = []string{modelRateLimitsKey}

// mirrorGatewayRuntimeExtra 用 latest 中的网关运行态覆盖 dst：latest 有则复制，没有则从 dst 删除。
func mirrorGatewayRuntimeExtra(dst, latest map[string]any) {
	if dst == nil {
		return
	}
	for _, key := range gatewayRuntimeExtraKeys {
		if value, ok := latest[key]; ok {
			dst[key] = value
		} else {
			delete(dst, key)
		}
	}
}
