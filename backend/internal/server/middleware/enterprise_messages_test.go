package middleware

import (
	"io"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/pkg/httputil"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

const enterpriseBody = `{"model":"claude-opus-5-5","max_tokens":32000,"shared_space_id":"scope","uid":"","version":"1.0","messages":[{"role":"user","content":"test"}],"metadata":{"uid":"inside","version":2}}`
const cleanedEnterpriseBody = `{"model":"claude-opus-5-5","max_tokens":32000,"messages":[{"role":"user","content":"test"}],"metadata":{"uid":"inside","version":2}}`

func TestEnterpriseCompatibilityNormalScheduling(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tc := range []struct {
		name, email, path, method string
		user, key, group          int64
		restricted, want          bool
	}{
		{"original", "org-a@enterprise.anytoken.internal", "/v1/messages", "POST", 4, 11, 15, true, true},
		{"other enterprise", "org-client-99@enterprise.anytoken.internal", "/v1/messages?beta=true", "POST", 68, 89, 5, true, true},
		{"personal", "personal@example.org", "/v1/messages", "POST", 4, 11, 15, true, false},
		{"similar domain", "org-a@enterprise.anytoken.internal.invalid", "/v1/messages", "POST", 4, 11, 15, true, false},
		{"unrestricted", "org-a@enterprise.anytoken.internal", "/v1/messages", "POST", 4, 11, 15, false, false},
		{"token count", "org-a@enterprise.anytoken.internal", "/v1/messages/count_tokens", "POST", 4, 11, 15, true, false},
		{"other method", "org-a@enterprise.anytoken.internal", "/v1/messages", "PUT", 4, 11, 15, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := &service.APIKey{ID: tc.key, UserID: tc.user, GroupID: &tc.group, User: &service.User{ID: tc.user, Email: tc.email, RestrictPublicGroups: tc.restricted}}
			r := gin.New()
			r.Use(func(c *gin.Context) { c.Set(string(ContextKeyAPIKey), key); c.Next() })
			r.Use(RejectConflictingRequestFields())
			var original []byte
			r.Use(func(c *gin.Context) { original = c.Request.Body.(*httputil.PrereadBody).Bytes(); c.Next() })
			r.Use(EnterpriseMessagesCompatibility())
			r.Any("/*route", func(c *gin.Context) {
				got, err := io.ReadAll(c.Request.Body)
				require.NoError(t, err)
				expected := enterpriseBody
				if tc.want {
					expected = cleanedEnterpriseBody
				}
				require.Equal(t, expected, string(got))
				require.Equal(t, enterpriseBody, string(original))
				require.EqualValues(t, len(got), c.Request.ContentLength)
				require.Equal(t, strconv.Itoa(len(got)), c.Request.Header.Get("Content-Length"))
				actual, _ := GetAPIKeyFromContext(c)
				require.Same(t, key, actual)
				c.Status(200)
			})
			// More than ten consecutive requests must not need a Redis admission or a pinned upstream.
			for i := 0; i < 12; i++ {
				w := httptest.NewRecorder()
				req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(enterpriseBody))
				req.Header.Set("Content-Type", "application/json")
				r.ServeHTTP(w, req)
				require.Equal(t, 200, w.Code)
			}
			if tc.want {
				w := httptest.NewRecorder()
				duplicate := strings.Replace(enterpriseBody, `"version":`, `"version":"2.0","version":`, 1)
				r.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, strings.NewReader(duplicate)))
				require.Equal(t, 400, w.Code)
			}
		})
	}
}

func TestEnterpriseCompatibilityPreservesStrictBoundaries(t *testing.T) {
	replace := func(a, b string) string { return strings.Replace(enterpriseBody, a, b, 1) }
	require.Equal(t, cleanedEnterpriseBody, string(compatibleMessagesBody([]byte(replace(`"uid":"","version":"1.0",`, "")))))
	large := replace("test", strings.Repeat("x", enterpriseMessagesMaxBytes-len(enterpriseBody)+4))
	require.NotNil(t, compatibleMessagesBody([]byte(large)))
	for _, input := range []string{
		large + " ", enterpriseBody[:len(enterpriseBody)-1],
		replace(`"shared_space_id":"scope",`, ""), replace("claude-opus-5-5", "other"),
		replace("32000", "32001"), replace("32000", "0"), replace("32000", "1.5"), replace("32000", `"32000"`),
		replace(`"uid":""`, `"uid":null`), replace(`"uid":""`, `"uid":" "`), replace(`"uid":""`, `"uid":"client"`),
		replace(`"version":`, `"unknown":1,"version":`), replace(`"uid":`, `"uid":"","uid":`),
	} {
		require.Nil(t, compatibleMessagesBody([]byte(input)))
	}
}
func TestEnterpriseMetadataAfterLargeTokenAlias(t *testing.T) {
	key := &service.APIKey{UserID: 4, User: &service.User{ID: 4, Email: "org-c@enterprise.anytoken.internal", RestrictPublicGroups: true}}
	large := strings.Repeat("x", enterpriseAliasesMaxBytes)
	mixed := strings.Replace(strings.Replace(enterpriseBody, "max_tokens", "max_completion_tokens", 1), "test", large, 1)
	require.Nil(t, compatibleMessagesBody([]byte(mixed)))
	clean, fields, err := RectifyEnterpriseMessagesAliases(&gin.Context{}, key, []byte(mixed))
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"max_completion_tokens", "shared_space_id"}, fields)
	require.True(t, string(clean) == strings.Replace(cleanedEnterpriseBody, "test", large, 1))
	r := gin.New()
	r.Use(func(c *gin.Context) { c.Set(string(ContextKeyAPIKey), key); c.Next() }, RejectConflictingRequestFields(), EnterpriseMessagesCompatibility())
	r.POST("/v1/messages", func(c *gin.Context) {
		got, err := io.ReadAll(c.Request.Body)
		require.NoError(t, err)
		require.Equal(t, cleanedEnterpriseBody, string(got))
		require.Equal(t, len(enterpriseBody)-len("scope")+len(large), EnterpriseMessagesBodySize(c, got))
	})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("POST", "/v1/messages", strings.NewReader(strings.Replace(enterpriseBody, "scope", large, 1))))
	require.Equal(t, 200, w.Code)
}
func TestEnterpriseMetadataPreservesRawValues(t *testing.T) {
	input := `{ "shared_space_id":null,"max_tokens": 3.2e4, "model":"claude-opus-5-5", "u\u0069d":"", "messages": [ {"content":"\u0041","version":"inner","shared_space_id":123456789012345678901} ] }`
	require.Equal(t, `{"max_tokens":3.2e4,"model":"claude-opus-5-5","messages":[ {"content":"\u0041","version":"inner","shared_space_id":123456789012345678901} ]}`, string(compatibleMessagesBody([]byte(input))))
}
func BenchmarkEnterpriseMetadata8MiB(b *testing.B) {
	body := []byte(strings.Replace(enterpriseBody, "test", strings.Repeat("A", enterpriseMessagesMaxBytes-len(enterpriseBody)+4), 1))
	b.ReportAllocs()
	b.SetBytes(int64(len(body)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if compatibleMessagesBody(body) == nil {
			b.Fatal("metadata not stripped")
		}
	}
}

func TestEnterpriseLargeForcedChoiceLimits(t *testing.T) {
	key := &service.APIKey{UserID: 4, User: &service.User{ID: 4, Email: "org-c@enterprise.anytoken.internal", RestrictPublicGroups: true}}
	const base = `{"model":"claude-sonnet-5-5","max_tokens":32000,"tool_choice":"required","tools":[{"name":"lookup"}],"messages":[{"role":"user","content":"text"}]}`
	for _, tc := range []struct {
		name, from, to string
	}{
		{"invalid second limit", `"max_tokens":32000`, `"max_tokens":32000,"max_output_tokens":-42`},
		{"cannot raise budget", "32000", "32001"},
		{"missing tools", `[{"name":"lookup"}]`, "[]"},
		{"unknown constraint", `"required"`, `{"type":"any","max_uses":1}`},
		{"no mixed rewrite", `"required"`, `"required","stop":"END"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := strings.Replace(base, tc.from, tc.to, 1)
			raw = strings.Replace(raw, "text", strings.Repeat("X", enterpriseAliasesMaxBytes+1-len(raw)+4), 1)
			out, fields, err := RectifyEnterpriseMessagesAliases(&gin.Context{}, key, []byte(raw))
			require.Error(t, err)
			require.Nil(t, out)
			require.Empty(t, fields)
		})
	}
}

func BenchmarkEnterpriseForcedChoice8MiB(b *testing.B) {
	const input = `{"model":"claude-opus-5-5","max_tokens":32000,"messages":[{"role":"user","content":"text"}],"tools":[{"name":"lookup"}],"tool_choice":"required"}`
	raw := []byte(strings.Replace(input, "text", strings.Repeat("x", enterpriseMessagesMaxBytes-len(input)+4), 1))
	key := &service.APIKey{UserID: 4, User: &service.User{ID: 4, Email: "org-c@enterprise.anytoken.internal", RestrictPublicGroups: true}}
	c := &gin.Context{}
	b.ReportAllocs()
	b.SetBytes(int64(len(raw)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if out, _, err := RectifyEnterpriseMessagesAliases(c, key, raw); err != nil || out == nil {
			b.Fatal("failed to convert", err)
		}
	}
}

func TestEnterpriseLargeStringChoiceBoundaries(t *testing.T) {
	key := &service.APIKey{UserID: 4, User: &service.User{ID: 4, Email: "org-c@enterprise.anytoken.internal", RestrictPublicGroups: true}}
	const base = `{"model":"claude-sonnet-5-5","max_tokens":32000,"messages":[{"role":"user","content":"text"}],"tool_choic\u0065":`
	for _, tc := range []struct {
		size        int
		input, want string
	}{
		{enterpriseAliasesMaxBytes + 1, `"auto"`, `{"type":"auto"}`},
		{enterpriseAliasesMaxBytes + 1, `"no\u006ee"`, `{"type":"none"}`},
		{enterpriseMessagesMaxBytes, `"auto"`, `{"type":"auto"}`},
		{enterpriseMessagesMaxBytes, `"none"`, `{"type":"none"}`},
		{enterpriseMessagesMaxBytes + 1, `"none"`, ""},
		{enterpriseAliasesMaxBytes + 1, `"unknown"`, ""},
		{enterpriseAliasesMaxBytes + 1, `["auto"]`, ""},
		{enterpriseAliasesMaxBytes + 1, `{"type":"none"}`, ""},
	} {
		t.Run(strconv.Itoa(tc.size)+tc.input, func(t *testing.T) {
			prefix := strings.Replace(base, "text", strings.Repeat("x", tc.size-len(base)-len(tc.input)-1+4), 1)
			original := prefix + tc.input + "}"
			raw := []byte(original)
			out, fields, err := RectifyEnterpriseMessagesAliases(&gin.Context{}, key, raw)
			require.NoError(t, err)
			require.True(t, string(raw) == original)
			if tc.want == "" {
				require.Nil(t, out)
				require.Empty(t, fields)
				return
			}
			require.Equal(t, []string{"tool_choice"}, fields)
			require.True(t, string(out) == prefix+tc.want+"}")
		})
	}
	for _, extra := range []string{`"stop":"END",`, `"max_output_tokens":0,`, `"max_completion_tokens":32001,`, `"reasoning_effort":"low",`} {
		raw := strings.Replace(base, "text", strings.Repeat("x", enterpriseAliasesMaxBytes), 1) + `"auto"}`
		raw = "{" + extra + raw[1:]
		out, fields, err := RectifyEnterpriseMessagesAliases(&gin.Context{}, key, []byte(raw))
		require.Error(t, err)
		require.Nil(t, out)
		require.Empty(t, fields)
	}
}

func TestEnterpriseLargeTokenLimit(t *testing.T) {
	key := &service.APIKey{UserID: 4, User: &service.User{ID: 4, Email: "org-c@enterprise.anytoken.internal", RestrictPublicGroups: true}}
	const template = `{ "model":"claude-opus-5-5", "max_output_tokens" : 64, "messages":[{"role":"assistant","content":[{"type":"thinking","thinking":"keep","signature":"abc"},{"type":"redacted_thinking","data":"xyz"}]},{"role":"user","content":"PAD"}],"metadata":{"max_output_tokens":4}}`
	raw := strings.Replace(template, "PAD", strings.Repeat("x", enterpriseAliasesMaxBytes), 1)
	for _, name := range []string{"max_output_tokens", "max_completion_tokens"} {
		original := strings.Replace(raw, "max_output_tokens", name, 1)
		body := []byte(original)
		clean, fields, err := RectifyEnterpriseMessagesAliases(&gin.Context{}, key, body)
		require.NoError(t, err)
		require.Equal(t, []string{name}, fields)
		require.True(t, original == string(body))
		require.True(t, strings.Replace(raw, "max_output_tokens", "max_tokens", 1) == string(clean))
	}
	for _, value := range []string{"0", "-1", "32001", "3.2e4", "null", `"16"`, `32,"unknown":1`, `32,"max_tokens":0`, `1,"max_completion_tokens":-2`} {
		clean, fields, err := RectifyEnterpriseMessagesAliases(&gin.Context{}, key, []byte(strings.Replace(raw, "64", value, 1)))
		require.Error(t, err)
		require.Nil(t, clean)
		require.Empty(t, fields)
	}
	atLimit := strings.Replace(raw, "64", `32000,"tool_choice":"none"`, 1)
	atLimit += strings.Repeat(" ", enterpriseMessagesMaxBytes-len(atLimit))
	clean, fields, err := RectifyEnterpriseMessagesAliases(&gin.Context{}, key, []byte(atLimit))
	require.NoError(t, err)
	require.Equal(t, []string{"max_output_tokens", "tool_choice"}, fields)
	require.True(t, strings.Contains(string(clean), `"max_tokens" : 32000`))
	require.True(t, strings.Contains(string(clean), `"tool_choice":{"type":"none"}`))
	for _, in := range []struct {
		k *service.APIKey
		b string
	}{{key, atLimit + " "}, {nil, raw}} {
		clean, fields, err := RectifyEnterpriseMessagesAliases(&gin.Context{}, in.k, []byte(in.b))
		require.NoError(t, err)
		require.Nil(t, clean)
		require.Empty(t, fields)
	}
}
