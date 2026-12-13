package slsstore

import (
	"fmt"
	"strings"
	"testing"
)

func TestChunkFieldsPreservesAndBoundsCiphertext(t *testing.T) {
	data := strings.Repeat("abcdefgh", chunkSize/8+5)
	fields, err := chunkFields(map[string]string{"data": data, "meta": "meta"})
	if err != nil || fields["data_parts"] != "2" || fields["data"] != "" {
		t.Fatalf("unexpected chunked fields: %v", err)
	}
	var joined strings.Builder
	for i := 0; i < 2; i++ {
		part := fields[fmt.Sprintf("data_%03d", i)]
		if len(part) > chunkSize {
			t.Fatal("oversized field")
		}
		joined.WriteString(part)
	}
	if joined.String() != data || fields["meta"] != "meta" {
		t.Fatal("data changed")
	}
	if _, err := chunkFields(map[string]string{"data": strings.Repeat("x", maxChunks*chunkSize+1)}); err == nil {
		t.Fatal("oversized group must fail")
	}
}

func TestReplayAccessKey(t *testing.T) {
	t.Setenv("ANYTOKEN_REPLAY_SLS_ACCESS_KEY_ID", "test-id")
	t.Setenv("ANYTOKEN_REPLAY_SLS_ACCESS_KEY_SECRET", "")
	if _, err := replayCredentials(); err == nil {
		t.Fatal("incomplete AccessKey must fail before a write")
	}
	t.Setenv("ANYTOKEN_REPLAY_SLS_ACCESS_KEY_SECRET", "synthetic")
	p, err := replayCredentials()
	if err != nil {
		t.Fatal(err)
	}
	c, err := p.GetCredentials()
	if err != nil || c.AccessKeyID != "test-id" || c.AccessKeySecret != "synthetic" || c.SecurityToken != "" {
		t.Fatal("expected the configured replay AccessKey")
	}
}
