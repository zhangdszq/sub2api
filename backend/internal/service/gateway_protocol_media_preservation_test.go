package service

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

// This real, self-generated PDF is a transport fixture, not evidence that a
// provider can recognize its 3.5pt text. The simulated provider deliberately
// returns the same B-to-8 misreading observed during the live media audit.
func TestProtocolPreservationRasterPDFBytesAndUpstreamMisreading(t *testing.T) {
	const fixtureSHA256 = "e9f60feaeb537c8941b5368b06e4aebd819266de54a3c4e576ebe748875a058e"
	pdf, err := os.ReadFile(filepath.Join("testdata", "protocol_media", "document_a4_raster.pdf"))
	require.NoError(t, err)
	require.Len(t, pdf, 45506)
	require.Equal(t, fixtureSHA256, fmt.Sprintf("%x", sha256.Sum256(pdf)))

	const question = `Inspect the attached document. Return ONLY a JSON object with exactly these keys: "left_shape", "left_color", "right_shape", "right_color", "code". Use lowercase English names for shapes/colors and copy the tiny verification code exactly. Do not infer a missing code; use an empty string if it cannot be read.`
	request, err := json.Marshal(map[string]any{
		"model":      "claude-opus-5-5",
		"max_tokens": 1024,
		"messages": []any{map[string]any{
			"role": "user",
			"content": []any{
				map[string]any{"type": "document", "source": map[string]any{
					"type": "base64", "media_type": "application/pdf", "data": base64.StdEncoding.EncodeToString(pdf),
				}},
				map[string]any{"type": "text", "text": question},
			},
		}},
	})
	require.NoError(t, err)

	const upstreamText = "```json\n{\"left_shape\":\"circle\",\"left_color\":\"red\",\"right_shape\":\"square\",\"right_color\":\"blue\",\"code\":\"MICA-F80B6E\"}\n```"
	response, err := json.Marshal(map[string]any{
		"id": "msg_raster_pdf_transport_fixture", "type": "message", "role": "assistant", "model": "claude-opus-5-5",
		"content": []any{
			map[string]any{"type": "thinking", "thinking": "", "signature": "synthetic-raster-transport-signature"},
			map[string]any{"type": "text", "text": upstreamText},
		},
		"stop_reason": "end_turn", "stop_sequence": nil,
		"usage": map[string]any{"input_tokens": 1737, "output_tokens": 294, "output_tokens_details": map[string]any{"thinking_tokens": 235}},
	})
	require.NoError(t, err)

	upstream := &protocolFixtureUpstream{respond: func(req *http.Request, wireBody []byte) (*http.Response, error) {
		// protocolFixtureCall invokes Forward with a trusted MICRO enterprise
		// context. This assertion guards against testing a preservation bypass.
		require.True(t, IsAnthropicProtocolPreserved(req.Context()))
		require.Equal(t, http.MethodPost, req.Method)
		require.Equal(t, "/v1/messages", req.URL.Path)
		require.Equal(t, "2023-06-01", getHeaderRaw(req.Header, "anthropic-version"))
		require.Len(t, gjson.GetBytes(wireBody, "system").Array(), 2, "the normal MICRO request rewrite must execute")
		require.JSONEq(t, gjson.GetBytes(request, "messages").Raw, gjson.GetBytes(wireBody, "messages").Raw)
		require.Equal(t, "application/pdf", gjson.GetBytes(wireBody, "messages.0.content.0.source.media_type").String())

		forwardedPDF, decodeErr := base64.StdEncoding.DecodeString(gjson.GetBytes(wireBody, "messages.0.content.0.source.data").String())
		require.NoError(t, decodeErr)
		require.Equal(t, pdf, forwardedPDF, "the final transport must receive the original PDF bytes")
		require.Equal(t, fixtureSHA256, fmt.Sprintf("%x", sha256.Sum256(forwardedPDF)))
		return protocolFixtureResponse(http.StatusOK, "application/json", string(response)), nil
	}}
	svc, account := newProtocolFixtureService(t, upstream)
	rec, err := protocolFixtureCall(t, svc, account, string(request), "")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, rec.Code)
	require.Len(t, upstream.bodies, 1)
	require.Equal(t, response, rec.Body.Bytes(), "a provider's OCR error must remain visible, without correction or replacement")
	require.Equal(t, upstreamText, gjson.GetBytes(rec.Body.Bytes(), "content.1.text").String())
}
