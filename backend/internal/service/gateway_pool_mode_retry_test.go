package service

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestGatewayAnthropicForwardRetrySignals(t *testing.T) {
	gin.SetMode(gin.TestMode)

	tests := []struct {
		name string
		path string
		body []byte
		call func(*GatewayService, context.Context, *gin.Context, *Account, []byte) (*ForwardResult, error)
	}{
		{
			name: "messages",
			path: "/v1/messages",
			body: []byte(`{"model":"claude-sonnet-4-5","messages":[{"role":"user","content":"hello"}]}`),
			call: func(svc *GatewayService, ctx context.Context, c *gin.Context, account *Account, body []byte) (*ForwardResult, error) {
				return svc.Forward(ctx, c, account, &ParsedRequest{Body: NewRequestBodyRef(body), Model: "claude-sonnet-4-5"})
			},
		},
		{
			name: "chat completions",
			path: "/v1/chat/completions",
			body: []byte(`{"model":"claude-sonnet-4-5","messages":[{"role":"user","content":"hello"}]}`),
			call: func(svc *GatewayService, ctx context.Context, c *gin.Context, account *Account, body []byte) (*ForwardResult, error) {
				return svc.ForwardAsChatCompletions(ctx, c, account, body, nil)
			},
		},
		{
			name: "responses",
			path: "/v1/responses",
			body: []byte(`{"model":"claude-sonnet-4-5","input":"hello"}`),
			call: func(svc *GatewayService, ctx context.Context, c *gin.Context, account *Account, body []byte) (*ForwardResult, error) {
				return svc.ForwardAsResponses(ctx, c, account, body, nil)
			},
		},
	}

	for _, tt := range tests {
		for _, tc := range []struct {
			name    string
			status  int
			headers http.Header
			body    string
			stop    bool
		}{
			{"no hint", 429, nil, `{"error":{"message":"limit"}}`, false},
			{"wait", 429, http.Header{"Retry-After": {"120"}}, `{"error":{"message":"limit"}}`, true},
			{"no retry", 429, http.Header{"X-Should-Retry": {"false"}}, `{"error":{"message":"limit"}}`, true},
			{"disabled", 403, nil, `{"error":{"message":"organization has been disabled"}}`, true},
			{"monthly spend cap", 429, nil, `{"error":{"details":{"error_code":"enforced_spend_limit_reached"}}}`, true},
			{"credits required", 429, nil, `{"error":{"details":{"error_code":"credits_required"}}}`, true},
		} {
			t.Run(tt.name+"/"+tc.name, func(t *testing.T) {
				upstream := &queuedHTTPUpstreamStub{responses: []*http.Response{{
					StatusCode: tc.status,
					Header:     tc.headers,
					Body:       io.NopCloser(strings.NewReader(tc.body)),
				}}}
				svc := &GatewayService{
					cfg:                 &config.Config{},
					rateLimitService:    &RateLimitService{},
					httpUpstream:        upstream,
					tlsFPProfileService: &TLSFingerprintProfileService{},
				}
				recorder := httptest.NewRecorder()
				c, _ := gin.CreateTestContext(recorder)
				c.Request = httptest.NewRequest(http.MethodPost, tt.path, nil)
				account := &Account{
					ID:       1,
					Name:     "pool-account",
					Platform: PlatformAnthropic,
					Type:     AccountTypeAPIKey,
					Credentials: map[string]any{
						"api_key":   "test-key",
						"pool_mode": true,
					},
				}

				result, err := tt.call(svc, context.Background(), c, account, tt.body)
				require.Nil(t, result)
				var failoverErr *UpstreamFailoverError
				require.ErrorAs(t, err, &failoverErr)
				require.Equal(t, tc.status, failoverErr.StatusCode)
				require.Equal(t, !tc.stop, failoverErr.RetryableOnSameAccount)
				require.Equal(t, !tc.stop, failoverErr.ShouldRetryNextAccount())
				require.Equal(t, tc.headers.Get("Retry-After"), failoverErr.ResponseHeaders.Get("Retry-After"))
				require.Equal(t, 1, upstream.callCount)
				require.Empty(t, recorder.Body.String())
			})
		}
	}
}
