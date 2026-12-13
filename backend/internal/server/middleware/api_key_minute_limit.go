package middleware

import (
	"net/http"
	"strconv"
	"time"

	infraerrors "github.com/Wei-Shaw/sub2api/internal/pkg/errors"
	"github.com/Wei-Shaw/sub2api/internal/service"

	"github.com/gin-gonic/gin"
)

// apiKeyMinuteLimitApplies 判断本次请求是否计入 Key 的 RPM/TPM：
// 只统计会落到上游的调用（POST 等写方法与 WebSocket 升级），
// 模型列表之类的 GET 元数据请求不占用名额。
func apiKeyMinuteLimitApplies(c *gin.Context) bool {
	if c == nil || c.Request == nil {
		return false
	}
	switch c.Request.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return isWebSocketUpgradeRequest(c)
	default:
		return true
	}
}

// abortIfAPIKeyMinuteLimited 在鉴权入口执行 Key 级 RPM/TPM 限额，超限返回 429 并带
// Retry-After（距下一自然分钟的秒数）。googleFormat 为 true 时按 Gemini 原生错误格式输出。
// 返回 true 表示请求已被中止。
func abortIfAPIKeyMinuteLimited(c *gin.Context, apiKeyService *service.APIKeyService, apiKey *service.APIKey, googleFormat bool) bool {
	if apiKeyService == nil || !apiKey.HasMinuteLimits() || !apiKeyMinuteLimitApplies(c) {
		return false
	}
	err := apiKeyService.CheckMinuteLimits(c.Request.Context(), apiKey)
	if err == nil {
		return false
	}
	c.Header("Retry-After", strconv.Itoa(60-int(time.Now().Unix()%60)))
	reason := infraerrors.Reason(err)
	message := infraerrors.Message(err)
	if googleFormat {
		abortWithGoogleError(c, http.StatusTooManyRequests, reason+": "+message)
		return true
	}
	AbortWithError(c, http.StatusTooManyRequests, reason, message)
	return true
}
