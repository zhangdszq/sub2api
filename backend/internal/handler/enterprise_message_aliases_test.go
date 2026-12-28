package handler

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/pkg/claude"
	"github.com/Wei-Shaw/sub2api/internal/server/middleware"
	"github.com/Wei-Shaw/sub2api/internal/service"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func enterpriseAliasFixture() (*GatewayHandler, *service.APIKey, *claudeMicroModelsSettingsRepo) {
	cfg := &config.Config{}
	cfg.Gateway.EnterpriseMessagesAliases = true
	repo := &claudeMicroModelsSettingsRepo{values: map[string]string{}}
	h := &GatewayHandler{cfg: cfg, gatewayService: &service.GatewayService{}, settingService: service.NewSettingService(repo, cfg)}
	key := &service.APIKey{ID: 11, UserID: 42, Group: &service.Group{Platform: service.PlatformAnthropic}, User: &service.User{ID: 42, Email: "org-sample@enterprise.anytoken.internal", RestrictPublicGroups: true}}
	return h, key, repo
}

func TestEnterpriseAliasesScopeAndParsedBody(t *testing.T) {
	const mixed = `{"model":"claude-sonnet-5-5","messages":[{"role":"user","content":"abc"}],"stream":true,"max_completion_tokens":64,"stop":"END","tool_choice":"none"}`
	for _, scenario := range []string{"sonnet", "opus with metadata", "control", "master switch off", "personal", "wrong owner", "count", "unauthenticated", "other model", "composite", "openai", "oversize", "oversize mixed", "legacy schema"} {
		t.Run(scenario, func(t *testing.T) {
			h, key, repo := enterpriseAliasFixture()
			c, _ := nativeProtocolHandlerContext(t, scenario != "unauthenticated")
			body := mixed
			want := false
			switch scenario {
			case "sonnet":
				want = true
			case "opus with metadata":
				want = true
				body = strings.Replace(body, `"claude-sonnet-5-5"`, `"claude-opus-5-5","uid":"","version":"1","shared_space_id":"sample"`, 1)
			case "control":
				h.cfg.Gateway.EnterpriseMessagesAliases = false
			case "master switch off":
				repo.values[service.SettingKeyRectifierSettings] = `{"enabled":false}`
			case "personal":
				key.User.RestrictPublicGroups = false
			case "wrong owner":
				key.User.ID = 10
			case "count":
				c.Request.URL.Path += "/count_tokens"
			case "other model":
				body = strings.Replace(body, "sonnet-5-5", "haiku-5-5", 1)
			case "composite":
				want = true
				key.Group.Platform = service.PlatformComposite
			case "openai":
				key.Group.Platform = service.PlatformOpenAI
			case "oversize mixed":
				body = strings.Replace(body, "abc", strings.Repeat("A", 512*1024), 1)
			case "oversize":
				// Other aliases stay subject to the 512 KiB limit.
				body = strings.Replace(body, `"tool_choice":"none"`, `"tool_choice":{"type":"none"}`, 1)
				body = strings.Replace(body, "abc", strings.Repeat("A", 512*1024), 1)
			case "legacy schema":
				want = true
				c.Request.Header.Add("Anthropic-Beta", "test")
				c.Request.Header.Add("Anthropic-Beta", claude.BetaStructuredOutputs)
				body = strings.Replace(body, `"stop":"END"`, `"stop":"END","output_format":{"type":"json_schema","schema":{"type":"object"}}`, 1)
			}
			raw := []byte(body)
			parsed, err := service.ParseGatewayRequest(service.NewRequestBodyRef(raw), service.PlatformAnthropic)
			require.NoError(t, err)
			ensureCompositeTargetPlatform(c, key, parsed.Model)
			fields, err := h.rectifyEnterpriseMessageAliases(c, key, parsed)
			if scenario == "oversize mixed" || scenario == "oversize" {
				require.Error(t, err) // Large bodies do not qualify for stop normalization.
			} else {
				require.NoError(t, err)
			}
			require.Equal(t, body, string(raw))
			if !want {
				require.Empty(t, fields)
				require.Equal(t, body, string(parsed.Body.Bytes()))
				return
			}
			require.Contains(t, fields, "max_completion_tokens")
			require.NoError(t, service.ValidateParsedAnthropicMessagesTopLevelFields(parsed))
			require.Equal(t, 64, parsed.MaxTokens)
			require.True(t, parsed.Stream)
			require.Equal(t, `["END"]`, gjson.GetBytes(parsed.Body.Bytes(), "stop_sequences").Raw)
			require.Equal(t, "none", gjson.GetBytes(parsed.Body.Bytes(), "tool_choice.type").Str)
			require.Equal(t, gjson.GetBytes(raw, "messages").Raw, gjson.GetBytes(parsed.Body.Bytes(), "messages").Raw)
			require.False(t, gjson.GetBytes(parsed.Body.Bytes(), "shared_space_id").Exists())
			if scenario == "legacy schema" {
				require.Equal(t, "json_schema", gjson.GetBytes(parsed.Body.Bytes(), "output_config.format.type").Str)
			}
		})
	}
}

func TestEnterpriseAliasesDecodedKeys(t *testing.T) {
	h, key, _ := enterpriseAliasFixture()
	c, _ := nativeProtocolHandlerContext(t, true)
	const input = `{"model":"claude-sonnet-5-5","max_tokens":64,"tool_choic\u0065":"none","messages":[{"role":"user","content":"test"}]}`
	parsed, err := service.ParseGatewayRequest(service.NewRequestBodyRef([]byte(input)), service.PlatformAnthropic)
	require.NoError(t, err)
	fields, err := h.rectifyEnterpriseMessageAliases(c, key, parsed)
	require.NoError(t, err)
	require.Equal(t, []string{"tool_choice"}, fields)
	require.Equal(t, "none", gjson.GetBytes(parsed.Body.Bytes(), "tool_choice.type").Str)
	fields, err = h.rectifyEnterpriseMessageAliases(c, key, parsed)
	require.NoError(t, err)
	require.Empty(t, fields)
}

func TestEnterpriseAliasesConflictHTTP400(t *testing.T) {
	h, key, _ := enterpriseAliasFixture()
	r := gin.New()
	r.Use(func(c *gin.Context) {
		auth, _ := nativeProtocolHandlerContext(t, true)
		c.Request = c.Request.WithContext(auth.Request.Context())
		c.Set(string(middleware.ContextKeyAPIKey), key)
		c.Set(string(middleware.ContextKeyUser), middleware.AuthSubject{UserID: key.UserID})
		c.Next()
		if _, duplicate := middleware.GetIngressRejectReason(c); !duplicate {
			require.Equal(t, "claude-opus-5-5", c.GetString(opsModelKey))
			require.True(t, c.GetBool(opsStreamKey))
			require.Equal(t, "false", c.Writer.Header().Get("X-Should-Retry"))
		}
	}, middleware.RejectConflictingRequestFields(), middleware.EnterpriseMessagesCompatibility())
	r.POST("/v1/messages", h.Messages)
	for _, fields := range []string{
		`"max_tokens":0,"max_completion_tokens":4096`,
		`"max_tokens":64,"max_output_tokens":32,"thinking":{"type":"enabled","budget_tokens":32}`,
		`"max_output_tokens":16,"max_completion_tokens":32001`,
		`"max_tokens":64,"max_output_tokens":32,"max_output_tokens":32`,
		`"max_tokens":64,"max_tokens":64,"stop":"END"`,
		`"max_output_tokens":64,"stop":"abc","stop_sequences":["def"]`,
		`"max_output_tokens":64,"tool_choice":"required"`,
		`"max_output_tokens":64,"shared_space_id":"s","uid":"not-empty"`,
		`"max_output_tokens":64,"unsupported_option":{}`,
		`"max_output_tokens":64,"output_config":{"Effort":"high"},"reasoning_effort":"low"`,
	} {
		body := []byte(`{"model":"claude-opus-5-5","stream":true,"messages":[{"role":"user","content":"test"}],` + fields + `}`)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/messages", bytes.NewReader(body)))
		require.Equal(t, 400, rec.Code, fields)
		require.Equal(t, "invalid_request_error", gjson.GetBytes(rec.Body.Bytes(), "error.type").Str)
	}
}

func TestEnterpriseAliasesForcedChoiceScope(t *testing.T) {
	for _, scenario := range []string{"opus", "sonnet", "required", "personal", "haiku", "disabled", "native auto", "large", "oversize", "count", "other platform", "over budget"} {
		t.Run(scenario, func(t *testing.T) {
			h, key, repo := enterpriseAliasFixture()
			c, _ := nativeProtocolHandlerContext(t, true)
			model, choice := "claude-opus-5-5", `{"type":"tool","name":"lookup","disable_parallel_tool_use":true}`
			switch scenario {
			case "sonnet":
				model = "claude-sonnet-5-5"
			case "required":
				choice = `"required"`
			case "personal":
				key.User.RestrictPublicGroups = false
			case "haiku":
				model = "claude-haiku-5-5"
			case "disabled":
				repo.values[service.SettingKeyRectifierSettings] = `{"enabled":false}`
			case "native auto":
				choice = `{"type":"auto"}`
			case "count":
				c.Request.URL.Path += "/count_tokens"
			case "other platform":
				key.Group.Platform = service.PlatformOpenAI
			}
			raw := `{"model":"` + model + `","max_tokens":32000,"tools":[{"name":"lookup","input_schema":{"type":"object"}}],"tool_choic\u0065":` + choice + `,"messages":[{"role":"user","content":"test"}]}`
			if scenario == "large" || scenario == "oversize" {
				size := 8 << 20
				if scenario == "oversize" {
					size++
				}
				raw = strings.Replace(raw, "test", strings.Repeat("x", size-len(raw)+4), 1)
			}
			if scenario == "over budget" {
				raw = strings.Replace(raw, "32000", "32001", 1)
			}
			parsed, err := service.ParseGatewayRequest(service.NewRequestBodyRef([]byte(raw)), service.PlatformAnthropic)
			require.NoError(t, err)
			ensureCompositeTargetPlatform(c, key, parsed.Model)
			fields, err := h.rectifyEnterpriseMessageAliases(c, key, parsed)
			if scenario == "over budget" {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			if scenario != "opus" && scenario != "sonnet" && scenario != "required" && scenario != "large" {
				require.Empty(t, fields)
				require.Equal(t, raw, string(parsed.Body.Bytes()))
				return
			}
			require.Equal(t, []string{"tool_choice"}, fields)
			require.Equal(t, 32000, parsed.MaxTokens)
			require.Equal(t, "auto", gjson.GetBytes(parsed.Body.Bytes(), "tool_choice.type").Str)
			require.False(t, gjson.GetBytes(parsed.Body.Bytes(), "tool_choice.name").Exists())
			require.Equal(t, scenario != "required", gjson.GetBytes(parsed.Body.Bytes(), "tool_choice.disable_parallel_tool_use").Bool())
			require.Equal(t, gjson.Get(raw, "tools").Raw, gjson.GetBytes(parsed.Body.Bytes(), "tools").Raw)
			require.False(t, parsed.HasAnthropicMessageAliases())
		})
	}
}

// Use synthetic data at the two observed sizes and check the original-length
// guard even when removing metadata shrinks the body below 512 KiB.
func TestEnterpriseLargeChoiceAfterMetadata(t *testing.T) {
	const choice = `{"type":"tool","name":"lookup","disable_parallel_tool_use":true}`
	const forced = `{"type":"auto","disable_parallel_tool_use":true}`
	const input = `{"model":"claude-opus-5-5","shared_space_id":"s","uid":"","version":"1","max_tokens":32000,"system":"original","thinking":{"type":"adaptive"},"tools":[{"name":"lookup","input_schema":{"type":"object"}}],"tool_choice":` + choice + `,"messages":[{"role":"user","content":"test"}]}`
	for _, tc := range []struct {
		name, pad, selection, want string
		size                       int
	}{
		{"forced", "test", choice, forced, 600553},
		{"small after metadata removal", "s", choice, forced, 600553},
		{"auto", "test", `"auto"`, `{"type":"auto"}`, 2382871},
		{"none", "test", `"none"`, `{"type":"none"}`, 2382871},
		{"none after metadata removal", "s", `"none"`, `{"type":"none"}`, 600553},
		{"keep native choice", "test", `{"type":"auto"}`, "", 600553},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, key, _ := enterpriseAliasFixture()
			raw := strings.Replace(input, choice, tc.selection, 1)
			raw = strings.Replace(raw, `"`+tc.pad+`"`, `"`+strings.Repeat("X", tc.size-len(raw)+len(tc.pad))+`"`, 1)
			require.Len(t, raw, tc.size)
			r := gin.New()
			r.Use(func(c *gin.Context) {
				auth, _ := nativeProtocolHandlerContext(t, true)
				c.Request = c.Request.WithContext(auth.Request.Context())
				c.Set(string(middleware.ContextKeyAPIKey), key)
				c.Next()
			}, middleware.RejectConflictingRequestFields(), middleware.EnterpriseMessagesCompatibility())
			r.POST("/v1/messages", func(c *gin.Context) {
				body, err := io.ReadAll(c.Request.Body)
				require.NoError(t, err)
				require.False(t, gjson.GetBytes(body, "shared_space_id").Exists())
				require.Equal(t, tc.pad == "test", len(body) > 512<<10)
				parsed, err := service.ParseGatewayRequest(service.NewRequestBodyRef(body), service.PlatformAnthropic)
				require.NoError(t, err)
				fields, err := h.rectifyEnterpriseMessageAliases(c, key, parsed)
				require.NoError(t, err)
				if tc.want == "" {
					require.Empty(t, fields)
					require.Equal(t, body, parsed.Body.Bytes())
					return
				}
				require.Equal(t, []string{"tool_choice"}, fields)
				want := strings.Replace(string(body), tc.selection, tc.want, 1)
				require.Equal(t, want, string(parsed.Body.Bytes()))
				require.Equal(t, 32000, parsed.MaxTokens)
				require.False(t, parsed.HasAnthropicMessageAliases())
			})
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(raw)))
			require.Equal(t, http.StatusOK, rec.Code)
		})
	}
}

func TestEnterpriseMessagesFunctionToolCompatibility(t *testing.T) {
	const fields = `"name":"lookup","description":"test","parameters":{"type":"object","properties":{"a":{"type":"string"}}}`
	for _, tc := range []struct {
		spec string
		ok   bool
	}{
		{`{"type":"function","function":{` + fields + `}}`, true},
		{`{"type":"function",` + fields + `}`, true},
		{`{"type":"function","function":{` + fields + `,"strict":true}}`, false},
		{`{"type":"function","private":"x","function":{` + fields + `}}`, false},
		{`{"type":"function",` + fields + `,"strict":"false"}`, false},
		{`{"type":"function",` + fields + `,"input_schema":{"type":"object"}}`, false},
		{`{"type":"function",` + fields + `,"strict":true}`, false},
		{`{"type":"function","name":"lookup"}`, false},
		{`{"type":"function",` + fields + `},{"type":"function",` + fields + `}`, false},
		{`{"type":"function",` + fields + `},{"name":"two","input_schema":{"type":"object"}}`, false},
	} {
		for _, size := range []int{5, 600000} {
			h, key, _ := enterpriseAliasFixture()
			c, _ := nativeProtocolHandlerContext(t, true)
			raw := []byte(`{"model":"claude-opus-5-5","max_tokens":64,"messages":[{"role":"user","content":"` + strings.Repeat("x", size) + `"}],"tools":[` + tc.spec + `]}`)
			parsed, err := service.ParseGatewayRequest(service.NewRequestBodyRef(raw), service.PlatformAnthropic)
			require.NoError(t, err)
			ensureCompositeTargetPlatform(c, key, parsed.Model)
			fields, err := h.rectifyEnterpriseMessageAliases(c, key, parsed)
			if !tc.ok {
				require.Error(t, err)
				require.True(t, bytes.Equal(raw, parsed.Body.Bytes()))
				continue
			}
			require.NoError(t, err)
			require.Equal(t, []string{"tools"}, fields)
			require.Equal(t, `{"name":"lookup","input_schema":{"type":"object","properties":{"a":{"type":"string"}}},"description":"test"}`, gjson.GetBytes(parsed.Body.Bytes(), "tools.0").Raw)
			require.True(t, gjson.GetBytes(raw, "messages").Raw == gjson.GetBytes(parsed.Body.Bytes(), "messages").Raw)
		}
	}
}

func TestEnterpriseAliasesClaude56(t *testing.T) {
	h, key, _ := enterpriseAliasFixture()
	for _, model := range []string{"claude-opus-5-6", "claude-sonnet-5-6"} {
		c, _ := nativeProtocolHandlerContext(t, true)
		input := `{"model":"` + model + `","max_tokens":64,"tool_choice":"none","messages":[{"role":"user","content":"test"}]}`
		parsed, err := service.ParseGatewayRequest(service.NewRequestBodyRef([]byte(input)), service.PlatformAnthropic)
		require.NoError(t, err)
		fields, err := h.rectifyEnterpriseMessageAliases(c, key, parsed)
		require.NoError(t, err)
		require.Equal(t, []string{"tool_choice"}, fields, model)
		require.Equal(t, "none", gjson.GetBytes(parsed.Body.Bytes(), "tool_choice.type").Str)
	}
}
