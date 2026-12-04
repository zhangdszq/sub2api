package service

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestIsPromptPassthroughPrecedence(t *testing.T) {
	svc := &GatewayService{}

	groupOn := &Group{ID: 10, Platform: PlatformAnthropic, Status: StatusActive, Hydrated: true, PromptPassthrough: true}
	groupOff := &Group{ID: 11, Platform: PlatformAnthropic, Status: StatusActive, Hydrated: true, PromptPassthrough: false}
	ctxGroupOn := context.WithValue(context.Background(), ctxkey.Group, groupOn)
	ctxGroupOff := context.WithValue(context.Background(), ctxkey.Group, groupOff)

	// 1. Default false when neither account extra nor group sets it
	require.False(t, svc.isPromptPassthrough(ctxGroupOff, nil, &Account{ID: 1}))

	// 2. Group flag enables passthrough when account extra is absent
	require.True(t, svc.isPromptPassthrough(ctxGroupOn, nil, &Account{ID: 1}))

	// 3. Composite group isolation: account extra=true enables passthrough even when group flag is false
	accOn := &Account{ID: 2, Extra: map[string]any{"anytoken_prompt_passthrough": true}}
	require.True(t, svc.isPromptPassthrough(ctxGroupOff, nil, accOn))

	// 4. Composite group isolation: account extra=false explicitly disables passthrough even when group flag is true
	accOff := &Account{ID: 3, Extra: map[string]any{"anytoken_prompt_passthrough": false}}
	require.False(t, svc.isPromptPassthrough(ctxGroupOn, nil, accOff))
}

func TestForward_PromptPassthroughSkipsAllMimicryAndPreservesClientBody(t *testing.T) {
	gin.SetMode(gin.TestMode)

	inputBody := []byte(`{` +
		`"model":"claude-sonnet-4-6",` +
		`"system":[{"type":"text","text":"You are OpenCode custom helper.","cache_control":{"type":"ephemeral","ttl":"5m"}}],` +
		`"tools":[{"name":"search_docs","description":"desc","input_schema":{"type":"object"}}],` +
		`"messages":[{"role":"user","content":"hello"}]` +
		`}`)

	runForward := func(t *testing.T, ctx context.Context, acc *Account) (*http.Request, []byte) {
		t.Helper()
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		req := httptest.NewRequest(http.MethodPost, "/v1/messages", nil).WithContext(ctx)
		req.Header.Set("User-Agent", "third-party-sdk/1.0")
		c.Request = req

		upstream := &anthropicHTTPUpstreamRecorder{
			resp: &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body: io.NopCloser(strings.NewReader(
					`{"id":"msg_1","type":"message","role":"assistant","model":"claude-sonnet-4-6","content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":10,"output_tokens":5}}`,
				)),
			},
		}
		svc := &GatewayService{
			cfg:              &config.Config{Gateway: config.GatewayConfig{MaxLineSize: defaultMaxLineSize}},
			httpUpstream:     upstream,
			rateLimitService: &RateLimitService{},
		}
		parsed := &ParsedRequest{Body: NewRequestBodyRef(append([]byte(nil), inputBody...)), Model: "claude-sonnet-4-6"}
		_, err := svc.Forward(ctx, c, acc, parsed)
		require.NoError(t, err)
		require.NotNil(t, upstream.lastReq)
		return upstream.lastReq, upstream.lastBody
	}

	makeOAuthAcc := func(id int64, extra map[string]any) *Account {
		return &Account{
			ID:          id,
			Platform:    PlatformAnthropic,
			Type:        AccountTypeSetupToken,
			Status:      StatusActive,
			Credentials: map[string]any{"access_token": "sk-ant-oat01-test"},
			Extra:       extra,
		}
	}

	// Case A: Prompt passthrough via group -> pure passthrough (no system block injection, no text rewrite, no tools[-1] breakpoint)
	ctxOn := context.WithValue(context.Background(), ctxkey.Group, &Group{
		ID: 17, Platform: PlatformAnthropic, Status: StatusActive, Hydrated: true, PromptPassthrough: true,
	})
	reqOn, outOn := runForward(t, ctxOn, makeOAuthAcc(101, nil))
	require.Equal(t, int64(1), gjson.GetBytes(outOn, "system.#").Int(), "passthrough must not inject gateway prompt blocks")
	require.Equal(t, "You are OpenCode custom helper.", gjson.GetBytes(outOn, "system.0.text").String(), "passthrough must preserve client system text verbatim")
	require.Equal(t, "5m", gjson.GetBytes(outOn, "system.0.cache_control.ttl").String(), "passthrough must preserve client cache_control")
	require.False(t, gjson.GetBytes(outOn, "tools.0.cache_control").Exists(), "passthrough must not inject tools[-1] cache breakpoint")
	require.False(t, gjson.GetBytes(outOn, "metadata.user_id").Exists(), "passthrough must not inject metadata.user_id")
	require.NotContains(t, reqOn.Header.Get("User-Agent"), "claude-cli", "passthrough must not spoof claude-cli UA")

	// Case B: Default mode (passthrough off) -> mimicry still active
	ctxOff := context.WithValue(context.Background(), ctxkey.Group, &Group{
		ID: 18, Platform: PlatformAnthropic, Status: StatusActive, Hydrated: true, PromptPassthrough: false,
	})
	reqOff, outOff := runForward(t, ctxOff, makeOAuthAcc(102, nil))
	require.True(t, gjson.GetBytes(outOff, "system.#").Int() >= 1)
	require.NotEqual(t, "You are OpenCode custom helper.", gjson.GetBytes(outOff, "system.0.text").String(), "default mode must still run mimicry")
	require.Contains(t, reqOff.Header.Get("User-Agent"), "claude-cli")

	// Case C: Composite department group (group flag false) isolates Pool A (extra=true) vs Pool B (extra=false)
	_, outPoolA := runForward(t, ctxOff, makeOAuthAcc(103, map[string]any{"anytoken_prompt_passthrough": true}))
	require.Equal(t, int64(1), gjson.GetBytes(outPoolA, "system.#").Int())
	require.Equal(t, "You are OpenCode custom helper.", gjson.GetBytes(outPoolA, "system.0.text").String())

	_, outPoolB := runForward(t, ctxOff, makeOAuthAcc(104, map[string]any{"anytoken_prompt_passthrough": false}))
	require.NotEqual(t, "You are OpenCode custom helper.", gjson.GetBytes(outPoolB, "system.0.text").String())
}

func TestForwardCountTokens_PromptPassthroughSkipsMimicry(t *testing.T) {
	gin.SetMode(gin.TestMode)

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	ctx := context.WithValue(context.Background(), ctxkey.Group, &Group{
		ID: 17, Platform: PlatformAnthropic, Status: StatusActive, Hydrated: true, PromptPassthrough: true,
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/messages/count_tokens", nil).WithContext(ctx)
	req.Header.Set("User-Agent", "third-party-sdk/1.0")
	c.Request = req

	body := []byte(`{"model":"claude-sonnet-4-6","system":[{"type":"text","text":"You are OpenCode helper."}],"tools":[{"name":"my_tool","description":"d","input_schema":{"type":"object"}}],"messages":[{"role":"user","content":"hi"}]}`)
	parsed := &ParsedRequest{Body: NewRequestBodyRef(body), Model: "claude-sonnet-4-6"}
	upstream := &anthropicHTTPUpstreamRecorder{
		resp: &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"input_tokens":12}`)),
		},
	}
	svc := &GatewayService{
		cfg:              &config.Config{Gateway: config.GatewayConfig{MaxLineSize: defaultMaxLineSize}},
		httpUpstream:     upstream,
		rateLimitService: &RateLimitService{},
	}
	acc := &Account{
		ID:          201,
		Platform:    PlatformAnthropic,
		Type:        AccountTypeSetupToken,
		Status:      StatusActive,
		Credentials: map[string]any{"access_token": "sk-ant-oat01-test"},
	}

	err := svc.ForwardCountTokens(ctx, c, acc, parsed)
	require.NoError(t, err)
	require.Equal(t, "You are OpenCode helper.", gjson.GetBytes(upstream.lastBody, "system.0.text").String())
	require.False(t, gjson.GetBytes(upstream.lastBody, "tools.0.cache_control").Exists())
}

func TestAPIKeyAuthSnapshotGroupPromptPassthroughRoundtrip(t *testing.T) {
	svc := &APIKeyService{}
	apiKey := &APIKey{
		ID: 1, UserID: 2, Key: "sk-test", Status: StatusActive,
		User: &User{ID: 2, Status: StatusActive},
		Group: &Group{
			ID: 17, Name: "SG_POOL_PRO_03", Platform: PlatformAnthropic,
			Status: StatusActive, Hydrated: true, PromptPassthrough: true,
		},
	}
	snap := svc.snapshotFromAPIKey(context.Background(), apiKey)
	raw, err := json.Marshal(snap)
	require.NoError(t, err)
	require.Contains(t, string(raw), `"prompt_passthrough":true`)

	var decoded APIKeyAuthSnapshot
	require.NoError(t, json.Unmarshal(raw, &decoded))
	restored := svc.snapshotToAPIKey("sk-test", &decoded)
	require.NotNil(t, restored.Group)
	require.True(t, restored.Group.PromptPassthrough)
}
