package service

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/pkg/logger"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

func TestEnterpriseNativeToolOutcomes(t *testing.T) {
	for _, tc := range []struct{ name, body, expected string }{
		{"web_search", `[{"type":"web_search_result","url":"PRIVATE"}]`, "results"},
		{"web_search", `[]`, "empty"},
		{"web_search", `[{"url":"PRIVATE"}]`, "unknown"},
		{"web_search", `{"type":"web_search_tool_result_error","error_code":"too_many_requests"}`, "too_many_requests"},
		{"web_search", `{"type":"web_search_tool_result_error","error_code":"PRIVATE"}`, "error"},
		{"web_search", `{"type":"web_search_tool_result_error","error_code":"max_uses_exceeded"}`, "max_uses_exceeded"},
		{"web_fetch", `{"type":"web_fetch_result","url":"PRIVATE"}`, "fetch_result"},
		{"web_fetch", `{"type":"web_fetch_tool_result_error","error_code":"invalid_tool_input"}`, "invalid_tool_input"},
		{"code_execution", `{"type":"code_execution_result","return_code":0,"stdout":"PRIVATE"}`, "exit_zero"},
		{"code_execution", `{"type":"code_execution_result","return_code":"0"}`, "unknown"},
		{"code_execution", `{"type":"encrypted_code_execution_result","return_code":0,"encrypted_stdout":"PRIVATE"}`, "exit_zero"},
		{"code_execution", `{"type":"encrypted_code_execution_result","return_code":42,"encrypted_stdout":"PRIVATE"}`, "exit_nonzero"},
		{"code_execution", `{"type":"encrypted_code_execution_result","encrypted_stdout":"PRIVATE"}`, "unknown"},
		{"bash_code_execution", `{"type":"encrypted_code_execution_result","return_code":0}`, "unknown"},
		{"code_execution", `{"type":"code_execution_result","return_code":0.1}`, "unknown"},
		{"code_execution", `{"type":"code_execution_tool_result_error"}`, "error"},
		{"code_execution", `{"type":"code_execution_result","return_code":0,"error_code":"too_many_requests"}`, "unknown"},
		{"code_execution", `{"type":"code_execution_tool_result_error","error_code":"too_many_requests"}`, "too_many_requests"},
		{"code_execution", `{"type":"code_execution_result","return_code":3,"stderr":"PRIVATE"}`, "exit_nonzero"},
		{"bash_code_execution", `{"type":"bash_code_execution_result","return_code":0}`, "exit_zero"},
		{"bash_code_execution", `{"type":"bash_code_execution_tool_result_error","error_code":"too_many_requests"}`, "too_many_requests"},
		{"text_editor_code_execution", `{"type":"text_editor_code_execution_view_result","content":"PRIVATE"}`, "editor_result"},
		{"bash_code_execution", `{"type":"bash_code_execution_tool_result_error","error_code":"execution_time_exceeded"}`, "execution_time_exceeded"},
		{"bash_code_execution", `{"type":"bash_code_execution_tool_result_error","error_code":"output_file_too_large"}`, "output_file_too_large"},
		{"text_editor_code_execution", `{"type":"text_editor_code_execution_tool_result_error","error_code":"file_not_found"}`, "file_not_found"},
		{"advisor", `{"type":"advisor_redacted_result","encrypted_content":"PRIVATE"}`, "advisor_result"},
		{"advisor", `{"type":"advisor_tool_result_error","error_code":"unavailable"}`, "unavailable"},
	} {
		t.Run(tc.name+"_"+tc.expected, func(t *testing.T) {
			s := new(messageResponseShape)
			s.message(gjson.Parse(fmt.Sprintf(`{"content":[{"type":"server_tool_use","name":%q,"id":"srv_PRIVATE"},{"type":%q,"tool_use_id":"srv_PRIVATE","content":%s}]}`, tc.name, tc.name+"_tool_result", tc.body)))
			require.NotNil(t, s.nativeTools)
			require.Equal(t, []string{tc.name + "." + tc.expected}, s.nativeTools.outcomes)
			require.Equal(t, tc.expected == "too_many_requests", s.nativeTools.limited == 1)
			require.NotContains(t, fmt.Sprintf("%+v", s.nativeTools), "PRIVATE")
		})
	}
}

func TestEnterpriseNativeToolCorrelation(t *testing.T) {
	s := new(messageResponseShape)
	s.message(gjson.Parse(`{"content":[{"type":"tool_use","name":"code_execution","id":"fake"},{"type":"text","text":"too_many_requests"},{"type":"server_tool_use","name":"PRIVATE","id":"other"}]}`))
	require.Nil(t, s.nativeTools)
	s.message(gjson.Parse(`{"content":[
 {"type":"server_tool_use","name":"web_search","id":"search"},
 {"type":"server_tool_use","name":"code_execution","id":"exec"},
 {"type":"server_tool_use","name":"web_search","id":"search"},
 {"type":"server_tool_use","name":"code_execution","id":null},
 {"type":"web_search_tool_result","tool_use_id":"exec","content":[{"type":"web_search_result","url":"PRIVATE"}]},
 {"type":"code_execution_tool_result","tool_use_id":"fake","content":{"type":"code_execution_tool_result_error","error_code":"too_many_requests"}},
 {"type":"code_execution_tool_result","tool_use_id":"exec","content":{"type":"code_execution_result","return_code":0}},
 {"type":"code_execution_tool_result","tool_use_id":"exec","content":{"type":"code_execution_tool_result_error","error_code":"too_many_requests"}},
 {"type":"web_search_tool_result","tool_use_id":"search","content":[]}
 ]}`))
	o := s.nativeTools
	require.Equal(t, []string{"code_execution.exit_zero", "web_search.empty"}, o.outcomes)
	require.Equal(t, 5, o.unmatched)
	require.Zero(t, o.limited)
	for i := 0; i < 100; i++ {
		s.event(fmt.Sprintf(`{"type":"content_block_start","content_block":{"type":"server_tool_use","name":"web_search","id":"x%d"}}`, i))
	}
	s.block(gjson.Parse(`{"type":"server_tool_use","name":"web_search","id":"` + strings.Repeat("x", 257) + `"}`))
	require.Equal(t, 6, o.unmatched)
	require.Len(t, o.calls, maxObservedNativeTools)
	require.True(t, o.truncated)
}

func TestEnterpriseNativeToolForward(t *testing.T) {
	blocks := []string{
		`{"type":"server_tool_use","id":"srv_PRIVATE_s","name":"web_search","input":{"query":"PRIVATE"}}`,
		`{"type":"web_search_tool_result","tool_use_id":"srv_PRIVATE_s","content":[{"type":"web_search_result","url":"PRIVATE"}]}`,
		`{"type":"server_tool_use","id":"srv_PRIVATE_e","name":"bash_code_execution","input":{"command":"PRIVATE"}}`,
		`{"type":"bash_code_execution_tool_result","tool_use_id":"srv_PRIVATE_e","content":{"type":"bash_code_execution_tool_result_error","error_code":"too_many_requests"}}`,
		`{"type":"text","text":"PRIVATE"}`,
	}
	for _, tc := range []struct {
		name                          string
		stream, passthrough, explicit bool
	}{
		{"json", false, false, false},
		{"sse", true, false, false},
		{"explicit_json", false, false, true},
		{"explicit_sse", true, false, true},
		{"apikey_json", false, true, true},
		{"apikey_sse", true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stream := tc.stream
			wantSearch, wantExec := "web_search_20260209", "absent"
			content := blocks
			body := fmt.Sprintf(`{"model":"claude-opus-5-5","max_tokens":256,"stream":%t,"messages":[{"role":"user","content":"PRIVATE"}],"tools":[{"type":"web_search_20260209","name":"web_search"}]}`, stream)
			if tc.explicit {
				wantSearch, wantExec = "absent", "code_execution_20250825"
				body = strings.Replace(body, `"web_search_20260209","name":"web_search"`, `"code_execution_20250825","name":"code_execution"`, 1)
				content = blocks[2:]
			}
			typ := "application/json"
			raw := `{"type":"message","model":"claude-opus-5-5","content":[` + strings.Join(content, ",") + `],"stop_reason":"end_turn","usage":{"input_tokens":23,"output_tokens":61}}`
			if stream {
				typ = "text/event-stream"
				raw = "event: message_start\ndata: " + `{"type":"message_start","message":{"type":"message","content":[],"usage":{"input_tokens":23}}}` + "\n\n"
				for i, b := range content {
					if tc.explicit {
						b = strings.Replace(b, `,"content":`, ",\ndata: \"content\":", 1)
					}
					raw += fmt.Sprintf("event: content_block_start\ndata: "+`{"type":"content_block_start","index":%d,"content_block":%s}`+"\n\nevent: content_block_stop\ndata: "+`{"type":"content_block_stop","index":%d}`+"\n\n", i, b, i)
				}
				raw += "event: message_delta\ndata: " + `{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":61}}` + "\n\nevent: message_stop\ndata: " + `{"type":"message_stop"}` + "\n\n"
			}
			u := &protocolFixtureUpstream{respond: func(*http.Request, []byte) (*http.Response, error) {
				return protocolFixtureResponse(200, typ, raw), nil
			}}
			svc, account := newProtocolFixtureService(t, u)
			if tc.passthrough {
				account.Type = AccountTypeAPIKey
				account.Credentials = map[string]any{"api_key": "PRIVATE"}
				account.Extra = map[string]any{"anthropic_passthrough": true}
			}
			core, logs := observer.New(zap.InfoLevel)
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			ctx := context.WithValue(context.Background(), trustedClaudeInjectionModeContextKey{}, ClaudeInjectionModeZero)
			c.Request = httptest.NewRequest("POST", "/v1/messages", strings.NewReader(body)).WithContext(logger.IntoContext(ctx, zap.New(core)))
			c.Request.Header.Set("Anthropic-Version", "2023-06-01")
			finish := ObserveEnterpriseMessages(c, 11, []byte(body))
			parsed, err := ParseGatewayRequest(NewRequestBodyRef([]byte(body)), PlatformAnthropic)
			require.NoError(t, err)
			res, err := svc.Forward(c.Request.Context(), c, account, parsed)
			require.NoError(t, err)
			finish()
			require.Len(t, u.bodies, 1)
			require.JSONEq(t, gjson.Get(body, "tools").Raw, gjson.GetBytes(u.bodies[0], "tools").Raw)
			require.Equal(t, 200, rec.Code)
			require.Equal(t, raw, rec.Body.String())
			require.Equal(t, 23, res.Usage.InputTokens)
			require.Equal(t, 61, res.Usage.OutputTokens)
			events := logs.FilterMessage("gateway.messages_response_shape").All()
			require.Len(t, events, 1)
			fields := events[0].ContextMap()
			require.EqualValues(t, 1, fields["server_tool_rate_limited"])
			require.Equal(t, wantSearch, fields["server_tool_search_declaration"])
			require.Equal(t, "absent", fields["server_tool_fetch_declaration"])
			require.Equal(t, wantExec, fields["server_tool_execution_declaration"])
			require.EqualValues(t, 0, fields["server_tool_pending"])
			require.EqualValues(t, 0, fields["server_tool_unmatched"])
			encoded, err := json.Marshal(fields)
			require.NoError(t, err)
			require.NotContains(t, string(encoded), "PRIVATE")
			want := `["web_search.results","bash_code_execution.too_many_requests"]`
			if tc.explicit {
				want = `["bash_code_execution.too_many_requests"]`
			}
			require.JSONEq(t, want, gjson.GetBytes(encoded, "server_tool_outcomes").Raw)
		})
	}
}

func TestEnterpriseNativeToolContinuation(t *testing.T) {
	const call = `{"type":"server_tool_use","name":"web_search","id":"srv_1","input":{"query":"PRIVATE"}}`
	const result = `{"type":"web_search_tool_result","tool_use_id":"srv_1","content":{"type":"web_search_tool_result_error","error_code":"too_many_requests"}}`
	const a = `{"role":"assistant","content":[` + call + `]}`
	const u = `{"role":"user","content":[{"type":"tool_result","tool_use_id":"tool_1","content":"PRIVATE"}]}`
	for _, tc := range []struct {
		name, wire string
		valid      bool
	}{
		{"pending", a + "," + u, true},
		{"assistant_tail", a, true},
		{"chained", `{"role":"assistant","content":[` + strings.Replace(result, "srv_1", "srv_0", 1) + "," + call + `]}` + "," + u, true},
		{"reused", `{"role":"assistant","content":[` + result + "," + call + `]}` + "," + u, false},
		{"stale", a + "," + u + "," + u, false},
		{"wrong_name", strings.Replace(a, "web_search", "code_execution", 1) + "," + u, false},
		{"wrong_id", strings.Replace(a, "srv_1", "srv_2", 1) + "," + u, false},
		{"wrong_role", strings.Replace(a, "assistant", "user", 1) + "," + u, false},
		{"already_completed", `{"role":"assistant","content":[` + call + "," + result + `]}` + "," + u, false},
		{"duplicate_call", `{"role":"assistant","content":[` + call + "," + call + `]}` + "," + u, false},
		{"none", "", false},
		{"too_large", strings.Repeat(" ", 2<<20) + a, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := new(messageResponseShape)
			s.event(`{"type":"content_block_start","index":0,"content_block":` + result + `}`)
			o := s.nativeTools
			require.NotNil(t, o)
			require.Equal(t, 1, o.unmatched)
			wire := []byte(`{"messages":[` + tc.wire + `]}`)
			o.correlateContinuation(wire)
			o.correlateContinuation(wire)
			require.Empty(t, o.outcomes)
			if tc.valid {
				require.Equal(t, []string{"web_search.too_many_requests"}, o.continued)
				require.Equal(t, 1, o.limited)
				require.Zero(t, o.unmatched)
			} else {
				require.Empty(t, o.continued)
				require.Zero(t, o.limited)
				require.Equal(t, 1, o.unmatched)
			}
			require.NotContains(t, fmt.Sprintf("%+v", o), "PRIVATE")
		})
	}
}

func TestEnterpriseNativeToolDeclarations(t *testing.T) {
	const search = `{"type":"web_search_20260318","name":"web_search","allowed_callers":["direct"]}`
	const code = `{"name":"code_execution","type":"code_execution_20260521"}`
	const fetch = `{"type":"web_fetch_20260309","name":"web_fetch","allowed_callers":["code_execution_20260120"]}`
	tools := func(decls ...string) string { return `{"tools":[` + strings.Join(decls, ",") + `]}` }
	none := nativeToolDeclarations{"absent", "absent", "absent"}
	invalid := nativeToolDeclarations{"unknown", "unknown", "unknown"}
	for _, tc := range []struct {
		name, raw string
		want      nativeToolDeclarations
	}{
		{"absent", `{"messages":[{"content":"PRIVATE"}]}`, none},
		{"empty", tools(), none},
		{"custom", tools(`{"name":"web_search","input_schema":{"type":"object"}}`, `{"name":"code_execution","type":"custom"}`), none},
		{"other", tools(`{"name":"PRIVATE","type":"PRIVATE"}`, `{"name":"advisor","type":"advisor_20260301"}`), none},
		{"legacy", tools(`{"type":"web_search_20250305","name":"web_search"}`), nativeToolDeclarations{"web_search_20250305", "absent", "absent"}},
		{"mixed", tools(fetch, code, search), nativeToolDeclarations{"web_search_20260318.direct", "web_fetch_20260309.programmatic", "code_execution_20260521"}},
		{"bad_json", `{"tools":[}`, invalid},
		{"null", `{"tools":null}`, invalid},
		{"bad_root", `[]`, invalid},
		{"bad_tool", tools(`false`), invalid},
		{"bad_type", tools(`{"name":"web_search","type":99}`), invalid},
		{"repeated_tools", `{"tools":[],"\u0074ools":[` + code + `]}`, invalid},
		{"repeated_name", tools(`{"type":"code_execution_20260521","name":"code_execution","na\u006de":"PRIVATE"}`), invalid},
		{"repeated_type", tools(`{"type":null,"name":"code_execution","type":"code_execution_20260521"}`), invalid},
		{"repeated_callers", tools(strings.Replace(search, `"allowed_callers":`, `"allowed_callers":null,"allowed_callers":`, 1)), invalid},
		{"ambiguous", tools(search, search), invalid},
		{"mismatch", tools(strings.Replace(code, `"code_execution"`, `"PRIVATE"`, 1)), invalid},
		{"unsupported", tools(strings.Replace(search, "20260318", "PRIVATE", 1)), invalid},
		{"invalid_caller", tools(strings.Replace(search, `"direct"`, `"PRIVATE"`, 1)), invalid},
		{"dual", tools(strings.Replace(search, `"direct"`, `"direct","code_execution_20260120"`, 1), code), nativeToolDeclarations{"web_search_20260318.mixed", "absent", "code_execution_20260521"}},
		{"dual_reverse", tools(strings.Replace(fetch, `"code_execution_20260120"`, `"code_execution_20250825","direct"`, 1)), nativeToolDeclarations{"absent", "web_fetch_20260309.mixed", "absent"}},
		{"no_caller", tools(strings.Replace(search, `"direct"`, "", 1)), invalid},
		{"duplicate_caller", tools(strings.Replace(search, `"direct"`, `"direct","direct"`, 1)), invalid},
		{"multiple", tools(strings.Replace(search, `"direct"`, `"direct","PRIVATE"`, 1)), invalid},
		{"unpaired_surrogate", tools(`{"name":"\udfff"}`), invalid},
		{"bad_encoding", tools("{\"name\":\"\xff\"}"), invalid},
		{"many_custom", tools(strings.Repeat(`{"type":"custom","name":"PRIVATE"},`, 32) + code), nativeToolDeclarations{"absent", "absent", "code_execution_20260521"}},
		{"over_count", tools(strings.Repeat("{},", 1024) + search), invalid},
		{"at_limit", tools(strings.Repeat("{},", 1023) + code), nativeToolDeclarations{"absent", "absent", "code_execution_20260521"}},
		{"large", strings.Repeat(" ", 2<<20) + tools(code), nativeToolDeclarations{"oversize", "oversize", "oversize"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(tc.raw)
			got := inspectNativeToolDeclarations(raw)
			require.Equal(t, tc.raw, string(raw))
			clear(raw)
			require.Equal(t, tc.want, got)
			require.NotContains(t, fmt.Sprint(got), "PRIVATE")
		})
	}
}
