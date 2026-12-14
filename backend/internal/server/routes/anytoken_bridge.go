package routes

import (
	"crypto/subtle"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/handler/dto"
	"github.com/Wei-Shaw/sub2api/internal/pkg/response"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
)

const anyTokenBridgeTokenEnv = "ANYTOKEN_BRIDGE_TOKEN"
const anyTokenBridgeHeader = "X-AnyToken-Bridge-Token"

type anyTokenCreateAPIKeyReq struct {
	InitiallyDisabled bool     `json:"initially_disabled"`
	UserID            int64    `json:"user_id" binding:"required,gt=0"`
	Name              string   `json:"name" binding:"required"`
	GroupID           *int64   `json:"group_id"`
	CustomKey         *string  `json:"custom_key"`
	IPWhitelist       []string `json:"ip_whitelist"`
	Quota             float64  `json:"quota"`
	// 缺省/0 = 不限
	RPMLimit int `json:"rpm_limit"`
	TPMLimit int `json:"tpm_limit"`
	// 缺省/0 = 不溢出
	OverflowGroupID *int64 `json:"overflow_group_id"`
}

type anyTokenUpdateAPIKeyReq struct {
	UserID      int64     `json:"user_id" binding:"required,gt=0"`
	Name        *string   `json:"name"`
	GroupID     *int64    `json:"group_id"`
	Status      *string   `json:"status"`
	IPWhitelist *[]string `json:"ip_whitelist"`
	Quota       *float64  `json:"quota"`
	// 缺省 = 不改，0 = 清为不限 / 清除溢出分组
	RPMLimit        *int   `json:"rpm_limit"`
	TPMLimit        *int   `json:"tpm_limit"`
	OverflowGroupID *int64 `json:"overflow_group_id"`
	// true 时把 quota_used 清零并失效鉴权缓存
	ResetQuota *bool `json:"reset_quota"`
}

// anyTokenAPIKeyResp 在通用 API Key DTO 之上回显桥接契约字段
// （id, status, quota, quota_used 来自 DTO；rpm_limit, tpm_limit, overflow_group_id 仅桥接可见）。
type anyTokenAPIKeyResp struct {
	*dto.APIKey
	RPMLimit        int    `json:"rpm_limit"`
	TPMLimit        int    `json:"tpm_limit"`
	OverflowGroupID *int64 `json:"overflow_group_id"`
}

func anyTokenAPIKeyResponse(key *service.APIKey) *anyTokenAPIKeyResp {
	if key == nil {
		return nil
	}
	return &anyTokenAPIKeyResp{
		APIKey:          dto.APIKeyFromService(key),
		RPMLimit:        key.RPMLimit,
		TPMLimit:        key.TPMLimit,
		OverflowGroupID: key.OverflowGroupID,
	}
}

func parseAnyTokenAPIKeyID(c *gin.Context) (int64, bool) {
	keyID, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || keyID <= 0 {
		response.BadRequest(c, "invalid api key id")
		return 0, false
	}
	return keyID, true
}

func parseAnyTokenUserIDQuery(c *gin.Context) (int64, bool) {
	userID, err := strconv.ParseInt(c.Query("user_id"), 10, 64)
	if err != nil || userID <= 0 {
		response.BadRequest(c, "missing user_id query parameter")
		return 0, false
	}
	return userID, true
}

// RegisterAnyTokenBridgeRoutes mounts internal B2B control-plane bridge routes
// exclusively when ANYTOKEN_BRIDGE_TOKEN is configured in the environment.
func RegisterAnyTokenBridgeRoutes(v1 *gin.RouterGroup, apiKeyService *service.APIKeyService, clients ...*redis.Client) {
	expectedToken := strings.TrimSpace(os.Getenv(anyTokenBridgeTokenEnv))
	if expectedToken == "" || apiKeyService == nil {
		return
	}

	bridge := v1.Group("/internal/anytoken")
	bridge.Use(func(c *gin.Context) {
		provided := strings.TrimSpace(c.GetHeader(anyTokenBridgeHeader))
		if len(provided) != len(expectedToken) ||
			subtle.ConstantTimeCompare([]byte(provided), []byte(expectedToken)) != 1 {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid bridge token"})
			return
		}
		c.Next()
	})

	if len(clients) > 0 && clients[0] != nil {
		bridge.POST("/relay-sessions", func(c *gin.Context) {
			var sample service.RelaySessionSample
			if c.ShouldBindJSON(&sample) != nil || sample.ObservedMS < time.Now().Add(-15*time.Second).UnixMilli() || sample.ObservedMS > time.Now().Add(2*time.Second).UnixMilli() {
				response.BadRequest(c, "invalid relay sample")
				return
			}
			applied, err := service.PublishRelaySessions(c.Request.Context(), clients[0], sample)
			if err != nil {
				response.Error(c, 503, "relay session cache unavailable")
				return
			}
			response.Success(c, gin.H{"applied": applied})
		})
	}
	bridge.GET("/health", func(c *gin.Context) {
		response.Success(c, gin.H{"status": "ok", "bridge": "anytoken"})
	})

	bridge.POST("/api-keys", func(c *gin.Context) {
		var req anyTokenCreateAPIKeyReq
		if err := c.ShouldBindJSON(&req); err != nil {
			response.BadRequest(c, "invalid request: "+err.Error())
			return
		}
		created, err := apiKeyService.Create(c.Request.Context(), req.UserID, service.CreateAPIKeyRequest{
			Name:              req.Name,
			GroupID:           req.GroupID,
			CustomKey:         req.CustomKey,
			InitiallyDisabled: req.InitiallyDisabled,
			IPWhitelist:       req.IPWhitelist,
			Quota:             req.Quota,
			RPMLimit:          req.RPMLimit,
			TPMLimit:          req.TPMLimit,
			OverflowGroupID:   req.OverflowGroupID,
			// 一个企业的所有部门 Key 共用一个网关用户，不受每用户数量/频率上限约束。
			SkipCreateLimits: true,
		})
		if err != nil {
			response.ErrorFrom(c, err)
			return
		}
		response.Success(c, anyTokenAPIKeyResponse(created))
	})

	bridge.GET("/api-keys/:id", func(c *gin.Context) {
		keyID, ok := parseAnyTokenAPIKeyID(c)
		if !ok {
			return
		}
		userID, ok := parseAnyTokenUserIDQuery(c)
		if !ok {
			return
		}
		key, err := apiKeyService.GetByID(c.Request.Context(), keyID)
		if err != nil {
			response.ErrorFrom(c, err)
			return
		}
		if key.UserID != userID {
			response.ErrorFrom(c, service.ErrInsufficientPerms)
			return
		}
		response.Success(c, anyTokenAPIKeyResponse(key))
	})

	bridge.POST("/api-keys/:id/rotate", func(c *gin.Context) {
		keyID, ok := parseAnyTokenAPIKeyID(c)
		if !ok {
			return
		}
		var req struct {
			UserID int64 `json:"user_id" binding:"required,gt=0"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			response.BadRequest(c, "invalid rotation request")
			return
		}
		key, err := apiKeyService.Rotate(c.Request.Context(), keyID, req.UserID)
		if err != nil {
			response.ErrorFrom(c, err)
			return
		}
		response.Success(c, anyTokenAPIKeyResponse(key))
	})

	bridge.PUT("/api-keys/:id", func(c *gin.Context) {
		keyID, ok := parseAnyTokenAPIKeyID(c)
		if !ok {
			return
		}
		var req anyTokenUpdateAPIKeyReq
		if err := c.ShouldBindJSON(&req); err != nil {
			response.BadRequest(c, "invalid request: "+err.Error())
			return
		}
		updated, err := apiKeyService.Update(c.Request.Context(), keyID, req.UserID, service.UpdateAPIKeyRequest{
			Name:            req.Name,
			GroupID:         req.GroupID,
			Status:          req.Status,
			IPWhitelist:     req.IPWhitelist,
			Quota:           req.Quota,
			ResetQuota:      req.ResetQuota,
			RPMLimit:        req.RPMLimit,
			TPMLimit:        req.TPMLimit,
			OverflowGroupID: req.OverflowGroupID,
		})
		if err != nil {
			response.ErrorFrom(c, err)
			return
		}
		response.Success(c, anyTokenAPIKeyResponse(updated))
	})

	bridge.DELETE("/api-keys/:id", func(c *gin.Context) {
		keyID, ok := parseAnyTokenAPIKeyID(c)
		if !ok {
			return
		}
		userID, ok := parseAnyTokenUserIDQuery(c)
		if !ok {
			return
		}
		if err := apiKeyService.Delete(c.Request.Context(), keyID, userID); err != nil {
			response.ErrorFrom(c, err)
			return
		}
		response.Success(c, gin.H{"deleted": true, "id": keyID})
	})
}
