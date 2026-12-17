package admin

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

type userModeAdminStub struct{ service.AdminService }

func (*userModeAdminStub) GetUser(_ context.Context, id int64) (*service.User, error) {
	if id == 99 {
		return nil, service.ErrUserNotFound
	}
	return &service.User{ID: id}, nil
}

type userModeSettingsRepo struct {
	service.SettingRepository
	values         map[string]string
	getErr, setErr error
}

func (r *userModeSettingsRepo) GetValue(_ context.Context, key string) (string, error) {
	if r.getErr != nil {
		return "", r.getErr
	}
	return r.values[key], nil
}
func (r *userModeSettingsRepo) Set(_ context.Context, key, value string) error {
	if r.setErr != nil {
		return r.setErr
	}
	r.values[key] = value
	return nil
}

func TestUserClaudeInjectionModeAPI(t *testing.T) {
	gin.SetMode(gin.TestMode)
	repo := &userModeSettingsRepo{values: map[string]string{}}
	settings := service.NewSettingService(repo, nil)
	h := NewUserHandler(&userModeAdminStub{}, nil, nil, nil, nil, nil, settings)
	router := gin.New()
	router.GET("/users/:id/claude-injection-mode", h.GetClaudeInjectionMode)
	router.PUT("/users/:id/claude-injection-mode", h.UpdateClaudeInjectionMode)
	call := func(method, path, body string, status int, mode string) {
		t.Helper()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(rec, req)
		require.Equal(t, status, rec.Code, rec.Body.String())
		if mode != "" {
			require.Equal(t, mode, gjson.Get(rec.Body.String(), "data.mode").String())
		}
	}
	call("GET", "/users/1/claude-injection-mode", "", 200, "MICRO")
	call("PUT", "/users/1/claude-injection-mode", `{"mode":"ZERO"}`, 200, "ZERO")
	call("GET", "/users/1/claude-injection-mode", "", 200, "ZERO")
	call("PUT", "/users/1/claude-injection-mode", `{"mode":"FULL"}`, 200, "FULL")
	call("GET", "/users/1/claude-injection-mode", "", 200, "FULL")
	call("GET", "/users/2/claude-injection-mode", "", 200, "MICRO")
	call("PUT", "/users/1/claude-injection-mode", `{"mode":"MICRO"}`, 200, "MICRO")
	for _, body := range []string{`{}`, `{"mode":"other"}`, `{"mode":"full"}`, `{"mode":true}`} {
		call("PUT", "/users/1/claude-injection-mode", body, 400, "")
	}
	for _, method := range []string{"GET", "PUT"} {
		call(method, "/users/99/claude-injection-mode", `{"mode":"FULL"}`, 404, "")
		call(method, "/users/0/claude-injection-mode", `{"mode":"FULL"}`, 400, "")
	}
	repo.setErr = errors.New("write failed")
	call("PUT", "/users/1/claude-injection-mode", `{"mode":"FULL"}`, http.StatusInternalServerError, "")
	call("GET", "/users/1/claude-injection-mode", "", 200, "MICRO")
	repo.getErr = errors.New("read failed")
	call("GET", "/users/1/claude-injection-mode", "", http.StatusInternalServerError, "")
}
