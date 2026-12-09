package service

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

//go:embed testdata/protocol_acceptance/claude_messages_audit.py
var originalProtocolAuditScript []byte

type protocolAuditOriginalBodyKey struct{}

// TestProtocolPreservationOriginalPythonAudit verifies the unmodified customer's
// script can still exercise the actual native forwarding code. Inference,
// counts and cache responses here are synthetic, never provider evidence.
func TestProtocolPreservationOriginalPythonAudit(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is required for the unmodified customer script compatibility test")
	}
	sum := sha256.Sum256(originalProtocolAuditScript)
	require.Equal(t, "d8e1ac0cf32dabe2a7916c69de2e1a16a333373651fa50210fb9dfbf90d5cf81", hex.EncodeToString(sum[:]))

	var cacheMu sync.Mutex
	cacheSeen := make(map[string]bool)
	upstream := &protocolFixtureUpstream{respond: func(req *http.Request, wire []byte) (*http.Response, error) {
		original, _ := req.Context().Value(protocolAuditOriginalBodyKey{}).([]byte)
		if err := assertProtocolAuditWire(original, wire, strings.HasSuffix(req.URL.Path, "/count_tokens")); err != nil {
			return nil, err
		}
		if strings.HasSuffix(req.URL.Path, "/count_tokens") {
			return protocolFixtureResponse(200, "application/json", `{"input_tokens":50}`), nil
		}
		model := gjson.GetBytes(wire, "model").String()
		answer := protocolAuditFixtureAnswer(original)
		usage := map[string]any{"input_tokens": 50, "output_tokens": 4,
			"cache_read_input_tokens": 0, "cache_creation_input_tokens": 0,
			"cache_creation": map[string]any{"ephemeral_5m_input_tokens": 0, "ephemeral_1h_input_tokens": 0}}
		// Synthetic cache keyed by the original archive prefix, sufficient to
		// exercise the script's five reuse stages and preserve raw usage. It is
		// deliberately not an implementation of Anthropic caching/tokenization.
		prefix := gjson.GetBytes(original, "system.0.text").String()
		if strings.HasPrefix(prefix, "Library archive ") {
			cacheMu.Lock()
			seen := cacheSeen[prefix]
			cacheSeen[prefix] = true
			cacheMu.Unlock()
			usage["input_tokens"] = 7
			if seen {
				usage["cache_read_input_tokens"] = 1337
			} else {
				usage["cache_creation_input_tokens"] = 1337
				usage["cache_creation"] = map[string]any{"ephemeral_5m_input_tokens": 1337, "ephemeral_1h_input_tokens": 0}
			}
		}
		if gjson.GetBytes(wire, "stream").Bool() {
			return protocolFixtureResponse(200, "text/event-stream", protocolFixtureSSE(model, answer, model == "claude-fable-5-2", usage)), nil
		}
		response, err := json.Marshal(map[string]any{"id": "msg_synthetic_audit_fixture", "type": "message", "role": "assistant", "model": model,
			"content": []any{map[string]any{"type": "text", "text": answer}}, "stop_reason": "end_turn", "usage": usage})
		if err != nil {
			return nil, err
		}
		return protocolFixtureResponse(200, "application/json", string(response)), nil
	}}
	svc, account := newProtocolFixtureService(t, upstream)
	models := []string{"claude-sonnet-5-5", "claude-opus-5-5", "claude-haiku-5-5", "claude-fable-5-2", "claude-fable-5-1", "claude-sonnet-4-6"}
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(gin.Recovery())
	router.Use(func(c *gin.Context) {
		if c.GetHeader("Authorization") != "Bearer protocol-fixture-key" {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		c.Next()
	})
	router.GET("/v1/models", func(c *gin.Context) {
		data := make([]map[string]string, 0, len(models))
		for _, model := range models {
			data = append(data, map[string]string{"id": model, "type": "model"})
		}
		c.JSON(200, gin.H{"data": data, "has_more": false})
	})
	forward := func(c *gin.Context) {
		body, err := io.ReadAll(c.Request.Body)
		if err != nil {
			c.AbortWithStatus(http.StatusBadRequest)
			return
		}
		ctx := context.WithValue(c.Request.Context(), trustedClaudeInjectionModeContextKey{}, ClaudeInjectionModeMicro)
		ctx = context.WithValue(ctx, protocolAuditOriginalBodyKey{}, body)
		c.Request = c.Request.WithContext(ctx)
		parsed, err := ParseGatewayRequest(NewRequestBodyRef(body), PlatformAnthropic)
		if err == nil {
			if strings.HasSuffix(c.Request.URL.Path, "/count_tokens") {
				err = svc.ForwardCountTokens(ctx, c, account, parsed)
			} else {
				_, err = svc.Forward(ctx, c, account, parsed)
			}
		}
		if err != nil && !c.Writer.Written() {
			c.JSON(500, gin.H{"error": gin.H{"type": "fixture_failure", "message": err.Error()}})
		}
	}
	router.POST("/v1/messages", forward)
	router.POST("/v1/messages/count_tokens", forward)
	server := httptest.NewTLSServer(router)
	defer server.Close()

	dir := t.TempDir()
	script := filepath.Join(dir, "claude_messages_audit.py")
	certificate := filepath.Join(dir, "fixture-server.pem")
	output := filepath.Join(dir, "synthetic-audit")
	require.NoError(t, os.WriteFile(script, originalProtocolAuditScript, 0600))
	require.NoError(t, os.WriteFile(certificate, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600))
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, python, script, "--base-url", server.URL,
		"--all-models", "--stream-samples", "3", "--session-pair", "--no-session-header", "--no-retry-429", "--timeout", "5", "--out", output)
	cmd.Env = append(os.Environ(), "AUDIT_API_KEY=protocol-fixture-key", "SSL_CERT_FILE="+certificate,
		"NO_PROXY=127.0.0.1,localhost", "no_proxy=127.0.0.1,localhost")
	log, err := cmd.CombinedOutput()
	require.NoError(t, err, "original-script fixture run: %s", string(log))
	summary, err := os.ReadFile(filepath.Join(output, "summary.json"))
	require.NoError(t, err)
	require.Equal(t, int64(87), gjson.GetBytes(summary, "requests").Int())
	require.Equal(t, gjson.Null, gjson.GetBytes(summary, "stopped").Type)
	require.Len(t, gjson.GetBytes(summary, "models_with_generation").Array(), 6)
	var reuse, streams, exact, counts int
	for _, model := range gjson.GetBytes(summary, "models").Array() {
		for _, row := range model.Get("purity").Array() {
			require.Equal(t, int64(200), row.Get("http").Int(), row.Raw)
			if row.Get("expected").Type == gjson.String {
				require.True(t, row.Get("exact").Bool(), row.Raw)
				exact++
			}
			if row.Get("case").String() == "count_plain" {
				require.Equal(t, int64(50), row.Get("reported_input").Int())
				counts++
			}
		}
		for _, row := range model.Get("stream").Array() {
			require.True(t, row.Get("complete_sse").Bool(), row.Raw)
			require.True(t, row.Get("exact").Bool(), row.Raw)
			streams++
			exact++
		}
		for _, row := range model.Get("cache").Array() {
			require.Equal(t, int64(200), row.Get("http").Int(), row.Raw)
			if !strings.HasSuffix(row.Get("case").String(), "_cold") {
				require.True(t, row.Get("full_reuse").Bool(), row.Raw)
				reuse++
			}
		}
	}
	require.Equal(t, 41, exact)
	require.Equal(t, 15, streams)
	require.Equal(t, 25, reuse)
	require.Equal(t, 5, counts)
	upstream.mu.Lock()
	require.Len(t, upstream.bodies, 86, "all requests except the local model catalogue reach the forwarding transport")
	upstream.mu.Unlock()
	t.Log("SYNTHETIC ONLY: unmodified script exercised 87 HTTPS requests, 41 exact replies, 15 SSE, 25 fixture cache reads, 5 count calls; no provider capability claim")
}

func assertProtocolAuditWire(original, wire []byte, count bool) error {
	if len(original) == 0 {
		return fmt.Errorf("lost original request in forwarding context")
	}
	var client, sent map[string]any
	if err := json.Unmarshal(original, &client); err != nil {
		return err
	}
	if err := json.Unmarshal(wire, &sent); err != nil {
		return err
	}
	for key, value := range client {
		if key != "system" && !reflect.DeepEqual(value, sent[key]) {
			return fmt.Errorf("client %s changed in original-script request", key)
		}
	}
	if count && gjson.GetBytes(wire, "max_tokens").Exists() {
		return fmt.Errorf("count_tokens unexpectedly acquired max_tokens")
	}
	blocks := gjson.GetBytes(wire, "system").Array()
	start := 0
	if !count {
		if len(blocks) < 2 || !strings.HasPrefix(blocks[0].Get("text").String(), "x-anthropic-billing-header:") {
			return fmt.Errorf("existing MICRO billing block layout changed")
		}
		start++
	}
	if len(blocks) <= start || blocks[start].Get("text").String() != claudeCodeSystemPrompt {
		return fmt.Errorf("MICRO identity block must sit at system[%d]", start)
	}
	clientStart := start + 1
	originalSystem := gjson.GetBytes(original, "system")
	clientBlocks := originalSystem.Array()
	if originalSystem.Type == gjson.String {
		encoded, _ := json.Marshal(map[string]string{"type": "text", "text": originalSystem.String()})
		clientBlocks = []gjson.Result{gjson.ParseBytes(encoded)}
	}
	if len(blocks) != clientStart+len(clientBlocks) {
		return fmt.Errorf("client system block count changed")
	}
	for i, block := range clientBlocks {
		var a, b any
		_ = json.Unmarshal([]byte(block.Raw), &a)
		_ = json.Unmarshal([]byte(blocks[clientStart+i].Raw), &b)
		if !reflect.DeepEqual(a, b) {
			return fmt.Errorf("client system block %d changed (including cache marker)", i)
		}
	}
	return nil
}

func protocolAuditFixtureAnswer(original []byte) string {
	system := gjson.GetBytes(original, "system").String()
	if strings.Contains(system, "SYS_eb2a9069") {
		return "SYS_eb2a9069"
	}
	text := gjson.GetBytes(original, "messages.0.content").String()
	if strings.Contains(text, "MEM_eb2a9069") {
		return "MEM_eb2a9069"
	}
	if strings.Contains(text, "PROBE_eb2a9069") {
		return "PROBE_eb2a9069"
	}
	if strings.Contains(text, "explicit role") {
		return "Claude Code"
	}
	return "OK"
}
