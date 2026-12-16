//go:build unit

package service

import (
	"context"
	"github.com/Wei-Shaw/sub2api/ent/migrate"
	"github.com/Wei-Shaw/sub2api/ent/schema"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAdminProxyUpdateCredentials(t *testing.T) {
	check := func(name string, input UpdateProxyInput, username, password string) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			repo := &updatingProxyRepoStub{proxyRepoStub: &proxyRepoStub{}, proxy: &Proxy{
				ID: 9, Username: "old-user", Password: "old-pass", FallbackMode: FallbackModeNone,
			}}
			svc := &adminServiceImpl{proxyRepo: repo}
			got, err := svc.UpdateProxy(context.Background(), 9, &input)
			require.NoError(t, err)
			require.Equal(t, username, got.Username)
			require.Equal(t, password, got.Password)
			require.Equal(t, 1, repo.updateCalls)
		})
	}
	empty, username, password := "", "new-user", "new-pass"
	check("omitted", UpdateProxyInput{Status: "inactive"}, "old-user", "old-pass")
	check("clear both", UpdateProxyInput{Username: &empty, Password: &empty}, "", "")
	check("clear username only", UpdateProxyInput{Username: &empty}, "", "old-pass")
	check("clear password only", UpdateProxyInput{Password: &empty}, "old-user", "")
	check("replace both", UpdateProxyInput{Username: &username, Password: &password}, username, password)
}

func TestAdminProxyCredentialLength(t *testing.T) {
	for _, value := range []string{strings.Repeat("a", 101), strings.Repeat("b", 512), strings.Repeat("界", 170)} {
		require.NoError(t, checkProxyCredentialLengths(value, value))
		for _, f := range (schema.Proxy{}).Fields() {
			d := f.Descriptor()
			if d.Name == "username" || d.Name == "password" {
				require.NoError(t, d.Validators[0].(func(string) error)(value))
				require.Error(t, d.Validators[0].(func(string) error)(strings.Repeat("x", 513)))
			}
		}
	}
	for _, c := range migrate.ProxiesColumns {
		if c.Name == "username" || c.Name == "password" {
			require.EqualValues(t, 512, c.Size)
		}
	}
	svc := &adminServiceImpl{}
	long := strings.Repeat("界", 171)
	for _, field := range []string{"username", "password"} {
		create, update := &CreateProxyInput{}, &UpdateProxyInput{}
		if field == "username" {
			create.Username = long
			update.Username = &long
		} else {
			create.Password = long
			update.Password = &long
		}
		_, err := svc.CreateProxy(context.Background(), create)
		require.ErrorContains(t, err, "512 bytes")
		_, err = svc.UpdateProxy(context.Background(), 1, update)
		require.ErrorContains(t, err, "512 bytes")
	}
}
