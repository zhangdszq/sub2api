package routes

import (
	"crypto/subtle"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/Wei-Shaw/sub2api/internal/handler/dto"
	"github.com/Wei-Shaw/sub2api/internal/pkg/response"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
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
}

type anyTokenUpdateAPIKeyReq struct {
	UserID      int64     `json:"user_id" binding:"required,gt=0"`
	Name        *string   `json:"name"`
	GroupID     *int64    `json:"group_id"`
	Status      *string   `json:"status"`
	IPWhitelist *[]string `json:"ip_whitelist"`
	Quota       *float64  `json:"quota"`
}

// RegisterAnyTokenBridgeRoutes mounts internal B2B control-plane bridge routes
// exclusively when ANYTOKEN_BRIDGE_TOKEN is configured in the environment.
func RegisterAnyTokenBridgeRoutes(v1 *gin.RouterGroup, apiKeyService *service.APIKeyService) {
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
		})
		if err != nil {
			response.ErrorFrom(c, err)
			return
		}
		response.Success(c, dto.APIKeyFromService(created))
	})

	bridge.POST("/api-keys/:id/rotate", func(c *gin.Context) {
		keyID, err := strconv.ParseInt(c.Param("id"), 10, 64)
		if err != nil || keyID <= 0 {
			response.BadRequest(c, "invalid api key id")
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
		response.Success(c, dto.APIKeyFromService(key))
	})

	bridge.PUT("/api-keys/:id", func(c *gin.Context) {
		keyID, err := strconv.ParseInt(c.Param("id"), 10, 64)
		if err != nil || keyID <= 0 {
			response.BadRequest(c, "invalid api key id")
			return
		}
		var req anyTokenUpdateAPIKeyReq
		if err := c.ShouldBindJSON(&req); err != nil {
			response.BadRequest(c, "invalid request: "+err.Error())
			return
		}
		updated, err := apiKeyService.Update(c.Request.Context(), keyID, req.UserID, service.UpdateAPIKeyRequest{
			Name:        req.Name,
			GroupID:     req.GroupID,
			Status:      req.Status,
			IPWhitelist: req.IPWhitelist,
			Quota:       req.Quota,
		})
		if err != nil {
			response.ErrorFrom(c, err)
			return
		}
		response.Success(c, dto.APIKeyFromService(updated))
	})

	bridge.DELETE("/api-keys/:id", func(c *gin.Context) {
		keyID, err := strconv.ParseInt(c.Param("id"), 10, 64)
		if err != nil || keyID <= 0 {
			response.BadRequest(c, "invalid api key id")
			return
		}
		userID, err := strconv.ParseInt(c.Query("user_id"), 10, 64)
		if err != nil || userID <= 0 {
			response.BadRequest(c, "missing user_id query parameter")
			return
		}
		if err := apiKeyService.Delete(c.Request.Context(), keyID, userID); err != nil {
			response.ErrorFrom(c, err)
			return
		}
		response.Success(c, gin.H{"deleted": true, "id": keyID})
	})
}
