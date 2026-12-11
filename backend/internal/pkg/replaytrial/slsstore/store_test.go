package slsstore

import "testing"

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
