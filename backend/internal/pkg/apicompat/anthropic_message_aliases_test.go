package apicompat

import (
	"fmt"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestMessageAliasesPreserveEveryCanaryLimit(t *testing.T) {
	for _, key := range []string{"max_completion_tokens", "max_output_tokens"} {
		for n := 1; n <= 32000; n++ {
			raw := []byte(fmt.Sprintf(`{"%s":%d,"model":"claude-sonnet-5-5"}`, key, n))
			out, fields, err := RectifyAnthropicMessageAliases(raw, false)
			if err != nil || len(fields) != 1 || fields[0] != key || gjson.GetBytes(out, "max_tokens").Raw != strconv.Itoa(n) || gjson.GetBytes(out, key).Exists() {
				t.Fatalf("%s limit %d: %s %v", key, n, out, err)
			}
		}
	}
}

func TestMessageAliasesAtomic(t *testing.T) {
	const schema = `{"type":"json_schema","schema":{"type":"object","properties":{},"additionalProperties":false}}`
	const native = `"model":"claude-opus-5-5","messages":[{"role":"user","content":"stop"}],"max_tokens":64,`
	for _, tc := range []struct {
		name, in, want string
		beta           bool
	}{
		{"both equal", `"max_completion_tokens":64,"max_output_tokens":64,"stop":"E\\N\"D"`, `"stop_sequences":["E\\N\"D"]`, false},
		{"stop array", `"stop":["A","B"],"tool_choice":"auto"`, `"stop_sequences":["A","B"],"tool_choice":{"type":"auto"}`, false},
		{"same escaped stop", `"stop":"\u0045ND","stop_sequences":["END"]`, `"stop_sequences":["END"]`, false},
		{"same escaped effort", `"reasoning_effort":"low","output_config":{"effort":"l\u006fw"}`, `"output_config":{"effort":"low"}`, false},
		{"none", `"tool_choice":"none","stop":"END","stop_sequences":[ "END" ]`, `"tool_choice":{"type":"none"},"stop_sequences":["END"]`, false},
		{"low", `"reasoning_effort":"low","output_config":{"something":true}`, `"output_config":{"effort":"low","something":true}`, false},
		{"deduplicate effort", `"reasoning_effort":"high","output_config":{"effort":"high"}`, `"output_config":{"effort":"high"}`, false},
		{"legacy", `"output_format":` + schema, `"output_config":{"format":` + schema + `}`, true},
		{"declared schema", `"response_format":` + schema + `,"output_config":{"format":` + schema + `}`, `"output_config":{"format":` + schema + `}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := "{" + native + tc.in + "}"
			raw := []byte(original)
			out, fields, err := RectifyAnthropicMessageAliases(raw, tc.beta)
			require.NoError(t, err)
			require.NotEmpty(t, fields)
			require.JSONEq(t, "{"+native+tc.want+"}", string(out))
			require.Equal(t, original, string(raw))
			again, changed, err := RectifyAnthropicMessageAliases(out, tc.beta)
			require.NoError(t, err)
			require.Empty(t, changed)
			require.Nil(t, again)
		})
	}
	for _, bad := range []string{
		`"max_tokens":-3,"max_completion_tokens":32`, `"max_completion_tokens":64,"max_output_tokens":65.1`,
		`"max_tokens":128,"max_completion_tokens":64,"thinking":{"budget_tokens":65}`,
		`"max_tokens":0,"max_output_tokens":65`, `"max_completion_tokens":64,"max_output_tokens":"32"`,
		`"max_output_tokens":0`, `"max_output_tokens":-1`, `"max_output_tokens":32001`, `"max_completion_tokens":"12"`,
		`"max_output_tokens":1.000000000000001`, `"max_completion_tokens":1e2`, `"max_output_tokens":null`,
		`"max_completion_tokens":18446744073709551616`, `"tool_choice":"none"`, `"max_tokens":64,"max_output_tokens":null`,
		`"max_output_tokens":64,"stop":""`, `"max_output_tokens":64,"stop":[]`, `"max_output_tokens":64,"stop":[1]`,
		`"max_output_tokens":64,"stop":"abc","stop_sequences":["ABC"]`, `"max_output_tokens":64,"tool_choice":"required"`,
		`"max_output_tokens":64,"stop":"ok","reasoning_effort":"high"`, `"max_output_tokens":64,"reasoning_effort":"none"`,
		`"max_output_tokens":64,"reasoning_effort":"low","output_config":{"effort":"high"}`,
		`"max_output_tokens":64,"reasoning_effort":"low","output_config":null`,
		`"max_output_tokens":64,"response_format":` + schema, `"max_output_tokens":64,"output_format":` + schema,
		`"max_output_tokens":64,"output_config":{"format":{}},"response_format":` + schema,
		`"max_output_tokens":64,"response_format":{"type":"json_schema","json_schema":{"name":"x","schema":{}}}`,
	} {
		raw := []byte(`{"model":"claude-sonnet-5-5",` + bad + "}")
		out, fields, err := RectifyAnthropicMessageAliases(raw, false)
		require.Error(t, err, bad)
		require.Nil(t, out)
		require.Empty(t, fields)
	}
}

func TestMessageAliasesForcedToolAuto(t *testing.T) {
	const prefix = `{"model":"claude-opus-5-5","max_tokens":32000,"thinking":{"type":"adaptive"},"tools":[{"name":"lookup","input_schema":{"type":"object"}}],"messages":[{"role":"user","content":"test"}],"tool_choice":`
	for _, tc := range []struct{ choice, want string }{
		{`"required"`, `{"type":"auto"}`},
		{`{"type":"any"}`, `{"type":"auto"}`},
		{`{"type":"tool","name":"lookup","disable_parallel_tool_use":true}`, `{"type":"auto","disable_parallel_tool_use":true}`},
		{`{"type":"any","disable_parallel_tool_use":false}`, `{"type":"auto","disable_parallel_tool_use":false}`},
		{`{"type":"function","name":"lookup"}`, `{"type":"auto"}`},
		{`{"type":"function","function":{"name":"lookup"}}`, `{"type":"auto"}`},
		{`{"type":"custom","name":"lookup"}`, `{"type":"auto"}`},
		{`{"type":"namespace","name":"lookup"}`, `{"type":"auto"}`},
	} {
		t.Run(tc.choice, func(t *testing.T) {
			raw := []byte(prefix + tc.choice + "}")
			out, fields, err := RectifyAnthropicMessageAliases(raw, false)
			require.NoError(t, err)
			require.Equal(t, []string{"tool_choice"}, fields)
			require.JSONEq(t, prefix+tc.want+"}", string(out))
			require.Equal(t, prefix+tc.choice+"}", string(raw))
			again, changed, err := RectifyAnthropicMessageAliases(out, false)
			require.NoError(t, err)
			require.Empty(t, changed)
			require.Nil(t, again)
		})
	}
	for _, invalid := range []string{
		`{"type":"tool"}`, `{"type":"any","disable_parallel_tool_use":"false"}`,
		`{"type":"tool","name":"lookup","max_uses":1}`, `{"type":"any","type":"none"}`,
		`{"type":"function","function":{"name":"lookup","strict":true}}`,
		`{"type":"function","function":{"name":"lookup","name":"other"}}`,
	} {
		out, _, err := RectifyAnthropicMessageAliases([]byte(prefix+invalid+"}"), false)
		require.Error(t, err, invalid)
		require.Nil(t, out)
	}
}

func TestMessageAliasesKeepSmallestLimitAndOtherBytes(t *testing.T) {
	const nested = `"messages": [ {"role":"user","content":", token \"max_tokens\":1234"} ]`
	for _, first := range []string{`"max_tokens"`, `"max_ou\u0074put_tokens"`, `"max_completion_tokens"`} {
		for _, last := range []string{`"max_tokens"`, `"max_ou\u0074put_tokens"`, `"max_completion_tokens"`} {
			if first == last {
				continue
			}
			for _, limits := range [][2]string{{"1", "32000"}, {"64", "1"}, {"32", "32"}} {
				prefix := " \n{ \"model\":\"claude-opus-5-5\", "
				body := prefix + first + " : " + limits[0] + ", " + nested + ", " + last + " : " + limits[1] + " }\n"
				a, _ := strconv.Atoi(limits[0])
				b, _ := strconv.Atoi(limits[1])
				out, _, err := RectifyLargeAnthropicMessageAliases([]byte(body))
				require.NoError(t, err)
				require.Equal(t, prefix+`"max_tokens" : `+strconv.Itoa(min(a, b))+", "+nested+" }\n", string(out))
			}
		}
	}
}
