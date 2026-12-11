package main

import (
	"strings"
	"testing"
)

func TestCredentialScrubbingAndAnOrdinaryLog(t *testing.T) {
	for _, v := range []string{cleanValue("message", `GET /login?code=privatevalue&next=test`), cleanValue("extra", `{"nested":{"access_token":"privatevalue","request_body":"privatevalue"}}`), cleanValue("message", `logger {"password":"privatevalue"}`)} {
		if strings.Contains(v, "privatevalue") {
			t.Fatal("sensitive value survived")
		}
	}
	if cleanValue("message", "upstream timed out") != "upstream timed out" {
		t.Fatal("ordinary event changed")
	}
}
