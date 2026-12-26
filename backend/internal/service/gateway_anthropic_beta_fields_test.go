package service

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/domain"
	"github.com/stretchr/testify/require"
)

func TestAnthropicMessagesBetaFields(t *testing.T) {
	for _, feature := range []struct {
		name  string
		beta  string
		value map[string]string
	}{
		{"compaction", "compact-2026-09-04", map[string]string{"type": "summarize"}},
		{"billing_policy", "user-profiles-billing-2026-10-01", map[string]string{"type": "billing_policy", "bill_to": "self"}},
	} {
		for _, route := range []string{"messages", "count_tokens"} {
			t.Run(feature.name+"/"+route, func(t *testing.T) {
				request := map[string]any{
					"model":      "claude-sonnet-5-5",
					"messages":   []map[string]string{{"role": "user", "content": "hello"}},
					feature.name: feature.value,
				}
				countOnly := route == "count_tokens"
				if !countOnly {
					request["max_tokens"] = 64
				}
				body, err := json.Marshal(request)
				require.NoError(t, err)
				headers := http.Header{}
				headers.Set("anthropic-beta", feature.beta)
				require.NoError(t, anthropicRequestPolicy{}.validateAnthropicClientRequest(body, headers, countOnly))
				require.NoError(t, ValidateAnthropicMessagesTopLevelFields(body))
				parsed, err := ParseGatewayRequest(NewRequestBodyRef(body), domain.PlatformAnthropic)
				require.NoError(t, err)
				require.NoError(t, ValidateParsedAnthropicMessagesTopLevelFields(parsed))
			})
		}
	}
}

func TestAnthropicMessagesTopLevelValidationSnapshot(t *testing.T) {
	const unknownBody = `{"model":"claude-sonnet-5-5[1m]","extra":true,"another_extra":true}`
	const validBody = `{"model":"claude-sonnet-5-5","messages":[]}`
	parsed, err := ParseGatewayRequest(NewRequestBodyRef([]byte(unknownBody)), domain.PlatformAnthropic)
	require.NoError(t, err)
	require.Equal(t, "claude-sonnet-5-5", parsed.Model)
	fieldErr := ValidateParsedAnthropicMessagesTopLevelFields(parsed)
	require.EqualError(t, fieldErr, "extra: Extra inputs are not permitted")

	clone, err := parsed.CloneForBody(parsed.Body.Bytes())
	require.NoError(t, err)
	require.Same(t, fieldErr, ValidateParsedAnthropicMessagesTopLevelFields(clone))
	require.NoError(t, parsed.ReplaceBody([]byte(validBody)))
	require.NoError(t, ValidateParsedAnthropicMessagesTopLevelFields(parsed))
	require.Same(t, fieldErr, ValidateParsedAnthropicMessagesTopLevelFields(clone))

	parsed.Body.Replace([]byte(unknownBody))
	require.EqualError(t, ValidateParsedAnthropicMessagesTopLevelFields(parsed), fieldErr.Error())
	for _, body := range []string{"[]", "null", "true"} {
		require.NoError(t, parsed.ReplaceBody([]byte(body)))
		require.EqualError(t, ValidateParsedAnthropicMessagesTopLevelFields(parsed), "request body must be a JSON object")
	}
}
