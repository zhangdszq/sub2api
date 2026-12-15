package service

import (
	"bytes"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

const preflightHistory = `{"model":"claude-haiku-5-5","max_tokens":8,"thinking":{"type":"adaptive"},"system":"fixed","messages":[{"role":"user","content":"start"},{"role":"assistant","content":[%s]},{"role":"user","content":"continue"}]}`
const plainReply = `{"type":"text", "text":"ok", "cache_control":{"type":"ephemeral"}}`
const emptySig = `{"type":"thinking","thinking":"private","signature":""}`
const opaqueSig = `{"type":"thinking","thinking":"","signature":"opaque+/a=="}`

func preflightBody(t testing.TB, src string) *ParsedRequest {
	t.Helper()
	parsed, err := ParseGatewayRequest(NewRequestBodyRef([]byte(src)), PlatformAnthropic)
	require.NoError(t, err)
	return parsed
}

func TestPreflightThinkingSignatures(t *testing.T) {
	for _, tc := range []struct{ name, bad string }{
		{"empty", emptySig},
		{"null", `{"type":"thinking","signature":null}`},
		{"missing", `{"type":"thinking","thinking":""}`},
		{"whitespace", `{"type":"thinking","signature":" \t\n"}`},
		{"dummy", `{"type":"thinking","signature":"skip_thought_signature_validator"}`},
		{"number", `{"signature":123,"type":"thinking"}`},
		{"escaped", `{"sign\u0061ture":"","t\u0079pe":"th\u0069nking","thinking":""}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			earlier := opaqueSig + "," + plainReply
			src := fmt.Sprintf(preflightHistory, earlier+","+tc.bad+","+tc.bad)
			p := preflightBody(t, src)
			out, n, err := p.PreflightThinkingSignatures()
			require.NoError(t, err)
			require.Equal(t, 2, n)
			require.Equal(t, fmt.Sprintf(preflightHistory, earlier), string(out))
			require.Equal(t, src, string(p.Body.Bytes()))
			require.NoError(t, p.ReplaceBody(out))
			require.Equal(t, 8, p.MaxTokens)
			require.Equal(t, "ok", gjson.GetBytes(p.MessagesRaw(), "1.content.1.text").Str)
			again, n, err := p.PreflightThinkingSignatures()
			require.NoError(t, err)
			require.Nil(t, again)
			require.Zero(t, n)
		})
	}
}

func TestPreflightThinkingUnchanged(t *testing.T) {
	for _, src := range []string{
		fmt.Sprintf(preflightHistory, opaqueSig+","+plainReply),
		fmt.Sprintf(preflightHistory, `{"type":"thinking","signature":"x","thinking":""}`),
		fmt.Sprintf(preflightHistory, `{"type":"redacted_thinking","data":"opaque"}`),
		fmt.Sprintf(preflightHistory, `{"type":"tool_use","name":"f","input":`+emptySig+`}`),
		strings.Replace(fmt.Sprintf(preflightHistory, emptySig), "assistant", "user", 1),
		strings.Replace(fmt.Sprintf(preflightHistory, emptySig), "claude-haiku-5-5", "other", 1),
		`{"model":"claude-haiku-5-5","messages":[],"thinking":{"type":"adaptive"}}`,
	} {
		p := preflightBody(t, src)
		out, n, err := p.PreflightThinkingSignatures()
		require.NoError(t, err)
		require.Nil(t, out)
		require.Zero(t, n)
		require.Equal(t, src, string(p.Body.Bytes()))
	}
}

func TestPreflightThinkingUnsafeHistory(t *testing.T) {
	base := fmt.Sprintf(preflightHistory, emptySig+","+plainReply)
	for _, src := range []string{
		fmt.Sprintf(preflightHistory, emptySig),
		strings.Replace(base, plainReply, `{"type":"text","text":" "}`, 1),
		strings.Replace(base, plainReply, plainReply+`,{"type":"tool_use","id":"a","name":"lookup","input":{}}`, 1),
		strings.Replace(base, `"continue"`, `[{"type":"tool_result","tool_use_id":"a","content":"ok"}]`, 1),
		strings.Replace(base, plainReply, plainReply+","+opaqueSig, 1),
		strings.Replace(base, plainReply, plainReply+`,{"type":"redacted_thinking","data":"s"}`, 1),
		strings.Replace(base, `"signature":""`, `"signature":"","cache_control":{"type":"ephemeral"}`, 1),
		strings.Replace(base, `,{"role":"user","content":"continue"}`, "", 1),
		strings.TrimSuffix(base, "]}") + `,{"role":"assistant","content":[` + opaqueSig + `]}]}`,
	} {
		p := preflightBody(t, src)
		out, n, err := p.PreflightThinkingSignatures()
		require.ErrorContains(t, err, "messages.1.content.0")
		require.NotContains(t, err.Error(), "private")
		require.Nil(t, out)
		require.Zero(t, n)
		require.Equal(t, src, string(p.Body.Bytes()))
	}
}

func TestPreflightThinkingMultipleTurns(t *testing.T) {
	const prefix = `{ "model":"claude-sonnet-5-5","tools":[{"name":"n","input_schema":{"type":"object","maximum":9007199254740993}}],"max_tokens":1, "mess\u0061ges": [ `
	const suffix = ` ], "metadata":{"user_id":"user"} }`
	const text = `{"text":"done","type":"text"}`
	const tail = `] }, {"role":"user","content":[{"type":"text","text":"continue"}]}`
	head := `{"role":"assistant","content":[`
	input := head + emptySig + ",   " + text + tail
	clean := head + text + tail
	src := prefix + strings.Repeat(input+",", 3000) + input + suffix
	p := preflightBody(t, src)
	out, n, err := p.PreflightThinkingSignatures()
	require.NoError(t, err)
	require.Equal(t, 3001, n)
	require.True(t, bytes.Equal([]byte(prefix+strings.Repeat(clean+",", 3000)+clean+suffix), out))
}

func TestPreflightThinkingOneUpstreamCall(t *testing.T) {
	for _, bad := range []bool{true, false} {
		blocks := opaqueSig + "," + plainReply
		if bad {
			blocks = emptySig + "," + plainReply
		}
		src := fmt.Sprintf(preflightHistory, blocks)
		p := preflightBody(t, src)
		clean, _, err := p.PreflightThinkingSignatures()
		require.NoError(t, err)
		if bad {
			require.NotNil(t, clean)
			require.NoError(t, p.ReplaceBody(clean))
		} else {
			require.Nil(t, clean)
		}
		upstream := &protocolFixtureUpstream{respond: func(_ *http.Request, body []byte) (*http.Response, error) {
			require.Equal(t, gjson.GetBytes(p.Body.Bytes(), "messages").Raw, gjson.GetBytes(body, "messages").Raw)
			require.Equal(t, "8", gjson.GetBytes(body, "max_tokens").Raw)
			require.Equal(t, `{"type":"adaptive"}`, gjson.GetBytes(body, "thinking").Raw)
			if !bad {
				return protocolFixtureResponse(400, "application/json", `{"type":"error","error":{"type":"invalid_request_error","message":"Invalid signature in thinking block"}}`), nil
			}
			require.False(t, bytes.Contains(body, []byte("private")))
			return protocolFixtureResponse(200, "application/json", `{"id":"msg_fixture","type":"message","role":"assistant","model":"claude-haiku-5-5","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":9,"output_tokens":1}}`), nil
		}}
		svc, account := newProtocolFixtureService(t, upstream)
		account.Type = AccountTypeOAuth
		rec, err := protocolFixtureCall(t, svc, account, string(p.Body.Bytes()), "")
		if bad {
			require.NoError(t, err)
			require.Equal(t, 200, rec.Code)
		} else {
			require.Error(t, err)
			require.Equal(t, 400, rec.Code)
			require.Equal(t, "false", rec.Header().Get("X-Should-Retry"))
		}
		require.Len(t, upstream.bodies, 1)
	}
}

func BenchmarkThinkingPreflight(b *testing.B) {
	for _, n := range []int{1, 100, 1000} {
		for _, sig := range []string{opaqueSig, emptySig} {
			part := `{"role":"assistant","content":[` + sig + "," + plainReply + `]},{"role":"user","content":"go"}`
			p := preflightBody(b, `{"model":"claude-haiku-5-5","messages":[`+strings.Repeat(part+",", n-1)+part+`]}`)
			b.Run(fmt.Sprintf("turns_%d/repair_%v", n, sig == emptySig), func(b *testing.B) {
				b.ReportAllocs()
				b.SetBytes(int64(len(p.Body.Bytes())))
				for b.Loop() {
					_, _, err := p.PreflightThinkingSignatures()
					if err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}
