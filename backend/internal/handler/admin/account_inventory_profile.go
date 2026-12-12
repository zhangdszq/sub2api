package admin

import (
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/httpclient"
	"github.com/Wei-Shaw/sub2api/internal/pkg/response"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
)

// A fixed pool ID boundary follows new accounts across data planes. The original
// single-row enrollment remains pinned to its configured remote ID and code.
func inventoryEnrollment(c *gin.Context, remoteID int64) (code, poolID string) {
	if !c.Request.URL.Query().Has("pool_account_id") {
		pinned, err := strconv.ParseInt(os.Getenv("ANYTOKEN_OAUTH_PROFILE_REMOTE_ID"), 10, 64)
		if err != nil || pinned != remoteID {
			return "", ""
		}
		return os.Getenv("ANYTOKEN_OAUTH_PROFILE_ACCOUNT_CODE"), ""
	}
	first, err := strconv.ParseInt(os.Getenv("ANYTOKEN_OAUTH_PROFILE_FIRST_POOL_ID"), 10, 64)
	if err != nil || first <= 0 {
		return "", ""
	}
	poolID = c.Query("pool_account_id")
	id, err := strconv.ParseInt(poolID, 10, 64)
	if err != nil || id < first || strconv.FormatInt(id, 10) != poolID {
		return "", ""
	}
	return c.Query("account_code"), poolID
}

// InventoryProfile reads a verified receipt or verifies ownership using the bound credential.
func (h *AccountHandler) InventoryProfile(c *gin.Context) {
	ctx := c.Request.Context()
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		response.BadRequest(c, "Invalid account id")
		return
	}
	code, poolID := inventoryEnrollment(c, id)
	if code == "" {
		response.Error(c, 404, "Account not enrolled")
		return
	}
	a, err := h.adminService.GetAccount(ctx, id)
	if err != nil {
		response.ErrorFrom(c, err)
		return
	}
	if a.Platform != service.PlatformAnthropic || a.GetExtraString("anytoken_account_code") != a.Name || a.Name == "" ||
		(a.Type != "oauth" && a.Type != "setup-token") || a.Status != "active" {
		response.BadRequest(c, "Active managed OAuth account required")
		return
	}
	if a.ID != id || code != a.Name || (poolID != "" && poolID != a.PoolProfileBindingID()) {
		response.Error(c, 404, "Account not enrolled")
		return
	}
	store, ok := h.adminService.(service.VerifiedPoolProfileStore)
	if !ok {
		response.Error(c, 503, "Profile storage unavailable")
		return
	}
	c.Header("Cache-Control", "no-store")
	if c.Request.Method == http.MethodGet {
		record, e := store.ReadPoolProfile(ctx, id)
		if errors.Is(e, sql.ErrNoRows) {
			response.ErrorWithDetails(c, 404, "Verified profile unavailable", "VERIFIED_PROFILE_MISSING", nil)
			return
		}
		if e != nil {
			response.Error(c, 503, "Could not read verified profile")
			return
		}
		if record.AccountID != id || record.AccountCode != code || (poolID != "" && record.PoolID != poolID) {
			response.Error(c, 409, "Account binding changed")
			return
		}
		response.Success(c, record)
		return
	}
	var expected struct {
		Code string `json:"name"`
		service.PoolProfileFields
	}
	if e := c.ShouldBindJSON(&expected); e != nil || expected.Code != a.Name || expected.Email == "" || expected.Organization == "" ||
		!strings.EqualFold(expected.Email, a.GetExtraString("anytoken_email")) {
		response.Error(c, 409, "Profile binding mismatch")
		return
	}
	token := a.GetCredential("access_token")
	if token == "" {
		response.BadRequest(c, "Authorization unavailable")
		return
	}
	var proxy string
	if a.ProxyID != nil {
		p, e := h.adminService.GetProxy(ctx, *a.ProxyID)
		if e != nil || p == nil {
			response.Error(c, 502, "Bound proxy unavailable")
			return
		}
		proxy = p.URL()
	}
	shared, err := httpclient.GetClient(httpclient.Options{ProxyURL: proxy, Timeout: 15 * time.Second, ValidateResolvedIP: true})
	if err != nil {
		response.Error(c, 502, "Profile transport unavailable")
		return
	}
	client := *shared
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.anthropic.com/api/oauth/profile", nil)
	if err != nil {
		response.Error(c, 500, "Profile request unavailable")
		return
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("anthropic-beta", "oauth-2025-04-20")
	res, err := client.Do(req)
	if err != nil {
		response.Error(c, 502, "Profile request failed")
		return
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		response.Error(c, 502, "Profile authorization unavailable")
		return
	}
	var data struct {
		Account struct {
			UUID         string
			Email        string
			EmailAddress string `json:"email_address"`
		}
		Organization struct{ UUID string }
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 1048576)).Decode(&data); err != nil {
		response.Error(c, 502, "Invalid account profile")
		return
	}
	email := data.Account.Email
	if email == "" {
		email = data.Account.EmailAddress
	}
	fields := service.PoolProfileFields{Subject: data.Account.UUID, Organization: data.Organization.UUID, Email: email}
	if !service.ValidPoolProfile(fields, expected.PoolProfileFields) {
		response.Error(c, 409, "OAuth identity mismatch")
		return
	}
	if e := store.RecordPoolProfile(ctx, a, fields); e != nil {
		if errors.Is(e, service.ErrPoolProfileConflict) {
			response.Error(c, 409, "Account binding changed or conflicts with prior verification")
		} else {
			response.Error(c, 503, "Profile storage unavailable")
		}
		return
	}
	record, e := store.ReadPoolProfile(ctx, id)
	if e != nil && !errors.Is(e, sql.ErrNoRows) {
		response.Error(c, 503, "Profile storage unavailable")
		return
	}
	if record == nil || record.AccountID != id || record.AccountCode != code || record.Fields != fields ||
		(poolID != "" && record.PoolID != poolID) {
		response.Error(c, 409, "Binding changed during verification")
		return
	}
	response.Success(c, record)
}
