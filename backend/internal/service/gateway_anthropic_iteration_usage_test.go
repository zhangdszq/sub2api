package service

import (
	"context"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/config"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

const mixedCompactionFixture = `{"id":"msg_fixture","content":[{"type":"compaction","content":"fixture","signature":"opaque"}],"usage":{"input_tokens":7,"output_tokens":2,"cache_read_input_tokens":3,"cache_creation_input_tokens":9,"cache_creation":{"ephemeral_5m_input_tokens":9,"ephemeral_1h_input_tokens":0},"iterations":[{"type":"compaction","input_tokens":54,"output_tokens":64,"cache_read_input_tokens":4,"cache_creation":{"ephemeral_1h_input_tokens":13}},{"type":"message","input_tokens":7,"output_tokens":2,"cache_read_input_tokens":3,"cache_creation_input_tokens":9,"cache_creation":{"ephemeral_5m_input_tokens":9}}]}}`

func TestAnthropicIterationUsage(t *testing.T) {
	total, compact, ok := anthropicIterationUsage(gjson.Get(mixedCompactionFixture, "usage"))
	require.True(t, ok)
	require.Equal(t, ClaudeUsage{InputTokens: 61, OutputTokens: 66, CacheReadInputTokens: 7, CacheCreationInputTokens: 22, CacheCreation5mTokens: 9, CacheCreation1hTokens: 13, cacheCreationInputTokensPresent: true}, total)
	require.Equal(t, ClaudeUsage{InputTokens: 54, OutputTokens: 64, CacheReadInputTokens: 4, CacheCreationInputTokens: 13, CacheCreation1hTokens: 13, cacheCreationInputTokensPresent: true}, compact)

	for _, want := range []int{0, 54} {
		payload := fmt.Sprintf(`{"usage":{"input_tokens":99,"output_tokens":88,"iterations":[{"type":"compaction","input_tokens":%d,"output_tokens":0}]}}`, want)
		got := parseClaudeUsageFromResponseBody([]byte(payload))
		require.Equal(t, want, got.InputTokens)
		require.Zero(t, got.OutputTokens)
	}
}

func TestAnthropicIterationUsageKeepsTopLevelFallback(t *testing.T) {
	valid := `{"type":"compaction","input_tokens":54,"output_tokens":64}`
	for _, iterations := range []string{
		"null", "[]", "{}", "[{}]",
		`[{"type":"message","input_tokens":12,"output_tokens":3}]`,
		`[` + valid + `,{"type":"message","output_tokens":1}]`,
		`[` + valid + `,{"type":"message","input_tokens":"1","output_tokens":1}]`,
		`[` + valid + `,{"type":"message","input_tokens":1,"output_tokens":1,"cache_read_input_tokens":-1}]`,
		`[` + valid + `,{"type":"advisor_message","input_tokens":1,"output_tokens":1}]`,
		`[` + valid + `,{"type":"fallback_message","input_tokens":1,"output_tokens":1}]`,
		`[` + valid + `,{"type":"unknown","input_tokens":1,"output_tokens":1}]`,
		`[{"type":"compaction","input_tokens":54,"output_tokens":64,"model":"a"},{"type":"message","input_tokens":1,"output_tokens":1,"model":"b"}]`,
		fmt.Sprintf(`[%s,{"type":"message","input_tokens":%d,"output_tokens":0}]`, valid, math.MaxInt),
	} {
		body := []byte(`{"usage":{"input_tokens":12,"output_tokens":3,"iterations":` + iterations + `}}`)
		got := parseClaudeUsageFromResponseBody(body)
		require.Equal(t, 12, got.InputTokens, "iterations %s", iterations)
		require.Equal(t, 3, got.OutputTokens, "iterations %s", iterations)
	}
}

func TestAnthropicCompactionNonStreamingWireAndBilling(t *testing.T) {
	for _, tc := range []struct {
		name        string
		passthrough bool
		preserve    bool
		forceCache  bool
		overrideTTL bool
	}{
		{name: "native", preserve: true},
		{name: "passthrough", passthrough: true, preserve: true},
		{name: "native TTL override", overrideTTL: true},
		{name: "passthrough force cache", passthrough: true, forceCache: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, c, rec := protocolResponseContext(t)
			if !tc.preserve {
				ctx = context.Background()
			}
			if tc.forceCache {
				ctx = WithForceCacheBilling(ctx)
			}
			c.Request = c.Request.WithContext(ctx)
			svc := &GatewayService{cfg: &config.Config{}, rateLimitService: &RateLimitService{}}
			acc := &Account{ID: 1, Platform: PlatformAnthropic, Type: AccountTypeOAuth}
			if tc.overrideTTL {
				acc.Extra = map[string]any{"cache_ttl_override_enabled": true, "cache_ttl_override_target": "1h"}
			}
			resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(mixedCompactionFixture))}
			var result *ClaudeUsage
			var err error
			if tc.passthrough {
				result, err = svc.handleNonStreamingResponseAnthropicAPIKeyPassthrough(ctx, resp, c, acc)
			} else {
				result, err = svc.handleNonStreamingResponse(ctx, resp, c, acc, "claude-sonnet-5-5", "claude-sonnet-5-5")
			}
			require.NoError(t, err)
			require.Equal(t, 61, result.InputTokens)
			require.Equal(t, 66, result.OutputTokens)
			require.Equal(t, 7, result.CacheReadInputTokens)
			require.Equal(t, 22, result.CacheCreationInputTokens)
			wire := rec.Body.String()
			switch {
			case tc.overrideTTL:
				require.Equal(t, int64(9), gjson.Get(wire, "usage.cache_creation.ephemeral_1h_input_tokens").Int())
				require.Equal(t, 22, result.CacheCreation1hTokens)
				require.Zero(t, result.CacheCreation5mTokens)
			case tc.forceCache:
				require.Zero(t, gjson.Get(wire, "usage.input_tokens").Int())
				require.Equal(t, int64(10), gjson.Get(wire, "usage.cache_read_input_tokens").Int())
			default:
				require.Equal(t, mixedCompactionFixture, wire)
			}
			require.Equal(t, gjson.Get(mixedCompactionFixture, "usage.iterations").Raw, gjson.Get(wire, "usage.iterations").Raw)
		})
	}
}
