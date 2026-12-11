//go:build unit

package admin

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

type inventoryAdminStub struct {
	service.AdminService
	account *service.Account
	receipt *service.VerifiedPoolProfile
	reads   int
}

func (s *inventoryAdminStub) GetAccount(context.Context, int64) (*service.Account, error) {
	return s.account, nil
}
func (s *inventoryAdminStub) ReadPoolProfile(context.Context, int64) (*service.VerifiedPoolProfile, error) {
	s.reads++
	if s.receipt == nil {
		return nil, sql.ErrNoRows
	}
	return s.receipt, nil
}
func (*inventoryAdminStub) RecordPoolProfile(context.Context, *service.Account, service.PoolProfileFields) error {
	panic("unexpected profile write")
}

func TestInventoryProfileScopeAndReadProjection(t *testing.T) {
	stub := &inventoryAdminStub{account: &service.Account{ID: 1, Name: "TEST-009", Platform: "anthropic", Status: "active", Type: "oauth",
		Extra: map[string]any{"anytoken_account_code": "TEST-009", "anytoken_email": "owner@example.test"}, Credentials: map[string]any{"access_token": "private-test-value"}}}
	handler := &AccountHandler{adminService: stub}
	router := gin.New()
	router.GET("/accounts/:id/profile", handler.InventoryProfile)
	router.POST("/accounts/:id/profile", handler.InventoryProfile)
	call := func(method, body string) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		req := httptest.NewRequest(method, "/accounts/1/profile", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(w, req)
		require.NotContains(t, w.Body.String(), "private-test-value")
		return w
	}
	t.Setenv("ANYTOKEN_OAUTH_PROFILE_ACCOUNT_CODE", "")
	require.Equal(t, http.StatusNotFound, call("GET", "").Code)
	require.Equal(t, 0, stub.reads)
	t.Setenv("ANYTOKEN_OAUTH_PROFILE_ACCOUNT_CODE", stub.account.Name)
	t.Setenv("ANYTOKEN_OAUTH_PROFILE_REMOTE_ID", "2")
	require.Equal(t, 404, call("GET", "").Code)
	require.Equal(t, 0, stub.reads)
	t.Setenv("ANYTOKEN_OAUTH_PROFILE_REMOTE_ID", "1")
	missing := call("GET", "")
	require.Equal(t, 404, missing.Code)
	require.Contains(t, missing.Body.String(), "VERIFIED_PROFILE_MISSING")
	require.Equal(t, 409, call("POST", `{"name":"OTHER","email_address":"owner@example.test","org_uuid":"invalid"}`).Code)
	stub.receipt = &service.VerifiedPoolProfile{AccountID: 1, AccountCode: stub.account.Name, Fields: service.PoolProfileFields{Subject: "test-subject", Organization: "test-org", Email: "owner@example.test"}}
	cached := call("GET", "")
	require.Equal(t, 200, cached.Code)
	require.Equal(t, "no-store", cached.Header().Get("Cache-Control"))
	var output map[string]any
	require.NoError(t, json.Unmarshal(cached.Body.Bytes(), &output))
	require.Contains(t, output["data"].(map[string]any)["extra"], "account_uuid")
	require.NotContains(t, stub.account.Extra, "account_uuid")
	stub.receipt.AccountCode = "OTHER"
	require.Equal(t, 409, call("GET", "").Code)
}

func TestInventoryProfileValidatesOwner(t *testing.T) {
	p := service.PoolProfileFields{Subject: "ab710e48-3a52-421f-82bd-425fb768fd2a", Organization: "4a5605d0-4003-41ab-814a-d96b85b968ff", Email: "owner@example.test"}
	require.True(t, service.ValidPoolProfile(p, p))
	for _, key := range []string{"subject", "org", "email", "empty"} {
		q := p
		switch key {
		case "subject":
			q.Subject = q.Organization
		case "org":
			q.Organization = q.Subject
		case "email":
			q.Email = "different@example.test"
		case "empty":
			q.Subject = "00000000-0000-0000-0000-000000000000"
		}
		require.False(t, service.ValidPoolProfile(q, p))
	}
}
