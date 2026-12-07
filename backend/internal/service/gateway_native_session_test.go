//go:build unit

package service

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func nativeSessionRequest(t *testing.T, body string, keyID int64) *ParsedRequest {
	t.Helper()
	return mustParseSessionHashRequest(t, body, &SessionContext{APIKeyID: keyID})
}

func TestNativeAnthropicSession_PlainUserKeepsSignedConversationAccount(t *testing.T) {
	svc := &GatewayService{}
	first := nativeSessionRequest(t, `{"system":"Be concise","metadata":{"user_id":"customer-17"},"messages":[{"role":"user","content":"Solve this puzzle"}]}`, 11)
	next := nativeSessionRequest(t, `{"system":"Be concise","metadata":{"user_id":"customer-17"},"messages":[{"role":"user","content":"Solve this puzzle"},{"role":"assistant","content":[{"type":"thinking","thinking":"","signature":"opaque-upstream-signature"},{"type":"text","text":"Solved"}]},{"role":"user","content":"Continue"}]}`, 11)
	first.SessionContext.ClientIP, first.SessionContext.UserAgent = "10.0.0.1", "client/1.0"
	next.SessionContext.ClientIP, next.SessionContext.UserAgent = "10.0.0.2", "other-client/2.0"

	require.NotEmpty(t, svc.GenerateNativeAnthropicSessionHash(first))
	require.Equal(t, svc.GenerateNativeAnthropicSessionHash(first), svc.GenerateNativeAnthropicSessionHash(next))
	require.NotEqual(t, svc.GenerateSessionHash(first), svc.GenerateSessionHash(next), "legacy round-based routing is deliberately unchanged")
	next.MetadataUserID = "customer-18"
	require.NotEqual(t, svc.GenerateNativeAnthropicSessionHash(first), svc.GenerateNativeAnthropicSessionHash(next))
	next.MetadataUserID = first.MetadataUserID
	next.SessionContext.APIKeyID++
	require.NotEqual(t, svc.GenerateNativeAnthropicSessionHash(first), svc.GenerateNativeAnthropicSessionHash(next))
}

func TestNativeAnthropicSession_ExplicitIdentitiesAreKeyScoped(t *testing.T) {
	const ccMetadata = `user_a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2_account__session_123e4567-e89b-12d3-a456-426614174000`
	for _, identity := range []string{"plain", "cc", "cc-json", "header"} {
		t.Run(identity, func(t *testing.T) {
			first := nativeSessionRequest(t, `{"messages":[{"role":"user","content":"hello"}]}`, 11)
			next := nativeSessionRequest(t, `{"messages":[{"role":"user","content":"different"}]}`, 11)
			switch identity {
			case "plain":
				first.MetadataUserID, next.MetadataUserID = "client", "client"
			case "cc":
				first.MetadataUserID, next.MetadataUserID = ccMetadata, ccMetadata
			case "cc-json":
				const uid = `{"device_id":"client","account_uuid":"","session_id":"123e4567-e89b-12d3-a456-426614174000"}`
				first.MetadataUserID, next.MetadataUserID = uid, uid
			case "header":
				first.SessionContext.ClaudeCodeSessionID, next.SessionContext.ClaudeCodeSessionID = "client-session", "client-session"
			}
			svc := &GatewayService{}
			hash := svc.GenerateNativeAnthropicSessionHash(first)
			require.NotEmpty(t, hash)
			require.Equal(t, hash, svc.GenerateNativeAnthropicSessionHash(next))
			next.SessionContext.APIKeyID++
			require.NotEqual(t, hash, svc.GenerateNativeAnthropicSessionHash(next))
		})
	}
}

func TestNativeAnthropicSession_ExplicitPriority(t *testing.T) {
	svc := &GatewayService{}
	request := nativeSessionRequest(t, `{"metadata":{"user_id":"ordinary-user"},"messages":[{"role":"user","content":"hello"}]}`, 11)
	request.SessionContext.ClaudeCodeSessionID = "session-a"
	withHeader := svc.GenerateNativeAnthropicSessionHash(request)
	request.MetadataUserID = "different-ordinary-user"
	require.Equal(t, withHeader, svc.GenerateNativeAnthropicSessionHash(request), "explicit conversation header takes precedence over ordinary user identity")
	request.SessionContext.ClaudeCodeSessionID = "session-b"
	require.NotEqual(t, withHeader, svc.GenerateNativeAnthropicSessionHash(request))
	request.MetadataUserID = `{"device_id":"client","account_uuid":"","session_id":"123e4567-e89b-12d3-a456-426614174000"}`
	withCC := svc.GenerateNativeAnthropicSessionHash(request)
	request.SessionContext.ClaudeCodeSessionID = "session-c"
	require.Equal(t, withCC, svc.GenerateNativeAnthropicSessionHash(request), "embedded CC session keeps highest priority")
}

func TestNativeAnthropicSession_AnonymousContinuationStable(t *testing.T) {
	svc := &GatewayService{}
	for _, system := range []string{"", `"system":null,`, `"system":"",`, `"system":[],`, `"system":"instructions",`} {
		t.Run(system, func(t *testing.T) {
			first := nativeSessionRequest(t, `{`+system+`"messages":[{"role":"user","content":"first turn"}]}`, 11)
			next := nativeSessionRequest(t, `{`+system+`"messages":[{"role":"user","content":"first turn"},{"role":"assistant","content":"reply"},{"role":"user","content":"second turn"}]}`, 11)
			next.SessionContext.ClientIP, next.SessionContext.UserAgent = "10.0.0.3", "new-client"
			hash := svc.GenerateNativeAnthropicSessionHash(first)
			require.NotEmpty(t, hash)
			require.Equal(t, hash, svc.GenerateNativeAnthropicSessionHash(next))
			other := nativeSessionRequest(t, `{`+system+`"messages":[{"role":"user","content":"other first turn"}]}`, 11)
			require.NotEqual(t, hash, svc.GenerateNativeAnthropicSessionHash(other))
			next.SessionContext.APIKeyID++
			require.NotEqual(t, hash, svc.GenerateNativeAnthropicSessionHash(next))
		})
	}
}

func TestNativeAnthropicSession_AnonymousMultimodalAnchor(t *testing.T) {
	svc := &GatewayService{}
	first := nativeSessionRequest(t, `{"messages":[{"role":"user","content":[{"type":"text","text":"Describe"},{"type":"image","source":{"type":"url","url":"https://example.org/a.png"}}]}]}`, 11)
	next := nativeSessionRequest(t, `{"messages":[{"role":"user","content":[{"text":"Describe","type":"text"},{"source":{"url":"https://example.org/a.png","type":"url"},"type":"image"}]},{"role":"assistant","content":"image a"},{"role":"user","content":"Continue"}]}`, 11)
	other := nativeSessionRequest(t, `{"messages":[{"role":"user","content":[{"type":"text","text":"Describe"},{"type":"image","source":{"type":"url","url":"https://example.org/b.png"}}]}]}`, 11)
	hash := svc.GenerateNativeAnthropicSessionHash(first)
	require.Equal(t, hash, svc.GenerateNativeAnthropicSessionHash(next))
	require.NotEqual(t, hash, svc.GenerateNativeAnthropicSessionHash(other))
	text := nativeSessionRequest(t, `{"messages":[{"role":"user","content":"hello"}]}`, 11)
	block := nativeSessionRequest(t, `{"messages":[{"role":"user","content":[{"text":"hello","type":"text"}]}]}`, 11)
	require.Equal(t, svc.GenerateNativeAnthropicSessionHash(text), svc.GenerateNativeAnthropicSessionHash(block))
}

func TestNativeAnthropicSession_CachedSystemExcludesUserSuffix(t *testing.T) {
	svc := &GatewayService{}
	first := nativeSessionRequest(t, `{"system":[{"type":"text","text":"cached library","cache_control":{"type":"ephemeral","ttl":"5m"}}],"messages":[{"role":"user","content":"Question A"}]}`, 11)
	next := nativeSessionRequest(t, `{"system":[{"type":"text","text":"cached library","cache_control":{"type":"ephemeral","ttl":"1h"}}],"messages":[{"role":"user","content":"Question B"}]}`, 11)
	hash := svc.GenerateNativeAnthropicSessionHash(first)
	require.Equal(t, hash, svc.GenerateNativeAnthropicSessionHash(next), "user text after the cache breakpoint cannot select a different account")
	require.NotEqual(t, svc.GenerateSessionHash(first), svc.GenerateSessionHash(next), "legacy behavior is untouched")
	next.SessionContext.APIKeyID++
	require.NotEqual(t, hash, svc.GenerateNativeAnthropicSessionHash(next))
	next.SessionContext.APIKeyID = 11
	first.MetadataUserID, next.MetadataUserID = "user-a", "user-b"
	require.NotEqual(t, svc.GenerateNativeAnthropicSessionHash(first), svc.GenerateNativeAnthropicSessionHash(next), "an explicit user identity separates otherwise shared cache-affinity buckets")
}

func TestNativeAnthropicSession_CacheMarkerMigrationKeepsInitialPrefix(t *testing.T) {
	svc := &GatewayService{}
	variants := []string{
		`{"system":[{"type":"text","text":"library","cache_control":{"type":"ephemeral"}}],"messages":[{"role":"user","content":"hello"}]}`,
		`{"system":[{"type":"text","text":"library"},{"type":"text","text":"appendix","cache_control":{"type":"ephemeral"}}],"messages":[{"role":"user","content":"hello"}]}`,
		`{"system":[{"type":"text","text":"library"}],"messages":[{"role":"user","content":[{"type":"text","text":"hello","cache_control":{"type":"ephemeral"}}]}]}`,
		`{"system":[{"type":"text","text":"library","cache_control":{"type":"ephemeral"}},{"type":"text","text":"appendix","cache_control":{"type":"ephemeral"}}],"messages":[{"role":"user","content":"hello"}]}`,
	}
	first := svc.GenerateNativeAnthropicSessionHash(nativeSessionRequest(t, variants[0], 11))
	for _, body := range variants[1:] {
		require.Equal(t, first, svc.GenerateNativeAnthropicSessionHash(nativeSessionRequest(t, body, 11)))
	}
}

func TestNativeAnthropicSession_ToolCacheExcludesLaterPrompt(t *testing.T) {
	svc := &GatewayService{}
	const tool = `{"name":"lookup","input_schema":{"type":"object"},"cache_control":{"type":"ephemeral"}}`
	first := nativeSessionRequest(t, `{"tools":[`+tool+`],"system":"first system","messages":[{"role":"user","content":"Question A"}]}`, 11)
	next := nativeSessionRequest(t, `{"tools":[`+tool+`],"system":"different system","messages":[{"role":"user","content":"Question B"}]}`, 11)
	hash := svc.GenerateNativeAnthropicSessionHash(first)
	require.NotEmpty(t, hash)
	require.Equal(t, hash, svc.GenerateNativeAnthropicSessionHash(next))
	next.SessionContext.APIKeyID++
	require.NotEqual(t, hash, svc.GenerateNativeAnthropicSessionHash(next))
	other := nativeSessionRequest(t, `{"tools":[{"name":"other","input_schema":{"type":"object"},"cache_control":{"type":"ephemeral"}}],"messages":[{"role":"user","content":"Question A"}]}`, 11)
	require.NotEqual(t, hash, svc.GenerateNativeAnthropicSessionHash(other))
}

func TestNativeAnthropicSession_ToolBreakpointMigrationKeepsPrefix(t *testing.T) {
	svc := &GatewayService{}
	variants := []string{
		`{"tools":[{"name":"lookup","input_schema":{"type":"object"},"cache_control":{"type":"ephemeral"}}],"system":"library","messages":[{"role":"user","content":"hello"}]}`,
		`{"tools":[{"name":"lookup","input_schema":{"type":"object"}}],"system":[{"type":"text","text":"library","cache_control":{"type":"ephemeral"}}],"messages":[{"role":"user","content":"hello"}]}`,
		`{"tools":[{"name":"lookup","input_schema":{"type":"object"}}],"system":"library","messages":[{"role":"user","content":[{"type":"text","text":"hello","cache_control":{"type":"ephemeral"}}]}]}`,
		`{"tools":[{"name":"lookup","input_schema":{"type":"object"}}],"cache_control":{"type":"ephemeral"},"system":"library","messages":[{"role":"user","content":"hello"}]}`,
	}
	want := svc.GenerateNativeAnthropicSessionHash(nativeSessionRequest(t, variants[0], 11))
	for _, body := range variants[1:] {
		require.Equal(t, want, svc.GenerateNativeAnthropicSessionHash(nativeSessionRequest(t, body, 11)))
	}
}

func TestNativeAnthropicSession_AutomaticAndStructuredSystemCache(t *testing.T) {
	svc := &GatewayService{}
	first := nativeSessionRequest(t, `{"cache_control":{"type":"ephemeral"},"system":"library","messages":[{"role":"user","content":"a"}]}`, 11)
	next := nativeSessionRequest(t, `{"cache_control":{"type":"ephemeral","ttl":"1h"},"system":[{"type":"text","text":"library"}],"messages":[{"role":"user","content":"b"}]}`, 11)
	require.Equal(t, svc.GenerateNativeAnthropicSessionHash(first), svc.GenerateNativeAnthropicSessionHash(next))
	structured := nativeSessionRequest(t, `{"system":[{"type":"document","source":{"type":"text","data":"one"},"cache_control":{"type":"ephemeral"}}],"messages":[{"role":"user","content":"a"}]}`, 11)
	other := nativeSessionRequest(t, `{"system":[{"type":"document","source":{"data":"two","type":"text"},"cache_control":{"type":"ephemeral"}}],"messages":[{"role":"user","content":"a"}]}`, 11)
	require.NotEqual(t, svc.GenerateNativeAnthropicSessionHash(structured), svc.GenerateNativeAnthropicSessionHash(other), "non-text system anchors must not collapse into an empty text seed")
}

func TestNativeAnthropicSession_EmptyAndOtherProtocols(t *testing.T) {
	svc := &GatewayService{}
	require.Empty(t, svc.GenerateNativeAnthropicSessionHash(nil))
	require.Empty(t, svc.GenerateNativeAnthropicSessionHash(nativeSessionRequest(t, `{}`, 11)))
	gemini := mustParseGeminiSessionHashRequest(t, `{"contents":[{"role":"user","parts":[{"text":"hello"}]}]}`, &SessionContext{APIKeyID: 11})
	responses := mustParseResponsesSessionHashRequest(t, `{"input":"hello"}`, &SessionContext{APIKeyID: 11})
	for _, request := range []*ParsedRequest{gemini, responses} {
		require.Equal(t, svc.GenerateSessionHash(request), svc.GenerateNativeAnthropicSessionHash(request))
	}
}

func TestExplicitXSessionIDPriorityAndTenantIsolation(t *testing.T) {
	svc := &GatewayService{}
	turn1 := nativeSessionRequest(t, `{"metadata":{"user_id":"{\"device_id\":\"dev\",\"account_uuid\":\"\",\"session_id\":\"123e4567-e89b-12d3-a456-426614174000\"}"},"messages":[{"role":"user","content":"turn one"}]}`, 11)
	turn2 := nativeSessionRequest(t, `{"metadata":{"user_id":"other-user"},"messages":[{"role":"user","content":"completely different turn two"}]}`, 11)
	turn1.SessionContext.ExplicitSessionID = "bench-session-20k"
	turn1.SessionContext.ClaudeCodeSessionID = "cc-a"
	turn2.SessionContext.ExplicitSessionID = "bench-session-20k"
	turn2.SessionContext.ClaudeCodeSessionID = "cc-b"

	native1 := svc.GenerateNativeAnthropicSessionHash(turn1)
	native2 := svc.GenerateNativeAnthropicSessionHash(turn2)
	require.NotEmpty(t, native1)
	require.Equal(t, native1, native2, "x-session-id must bind multi-turn requests in MICRO native mode")

	legacy1 := svc.GenerateSessionHash(turn1)
	legacy2 := svc.GenerateSessionHash(turn2)
	require.NotEmpty(t, legacy1)
	require.Equal(t, legacy1, legacy2, "x-session-id must bind multi-turn requests in FULL/legacy mode")

	// Tenant isolation: another API key using the exact same x-session-id gets a different hash.
	turn2.SessionContext.APIKeyID = 12
	require.NotEqual(t, native1, svc.GenerateNativeAnthropicSessionHash(turn2))
	require.NotEqual(t, legacy1, svc.GenerateSessionHash(turn2))

	// Distinct x-session-id under the same API key gets a different hash.
	turn2.SessionContext.APIKeyID = 11
	turn2.SessionContext.ExplicitSessionID = "bench-session-other"
	require.NotEqual(t, native1, svc.GenerateNativeAnthropicSessionHash(turn2))
	require.NotEqual(t, legacy1, svc.GenerateSessionHash(turn2))
}
