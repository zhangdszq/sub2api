package repository

import (
	"github.com/Wei-Shaw/sub2api/internal/service"
	"strings"
	"testing"
	"time"
)

func TestArchiveQueryIsolationAndReadback(t *testing.T) {
	u := int64(117)
	f := &service.OpsSystemLogFilter{Level: "ERROR", Host: "bad\" | select x", RequestID: "abc-1", AccountID: &u}
	a, local := makeArchiveQuery(f, time.Now())
	if !local || strings.Contains(a.search, "select") || !strings.Contains(a.search, "ops_visible:1") || !strings.Contains(a.search, "account_id:117") {
		t.Fatalf("bad predicate %s", a.search)
	}
	v, e := archiveRow(map[string]string{"ops_id": "7", "created_at": "2026-12-11T10:40:22.123456Z", "request_id": "abc-1", "account_id": "117", "extra": `{"count":3}`})
	if e != nil || v.ID != 7 || v.UserID != nil || *v.AccountID != 117 || v.CreatedAt.Nanosecond() != 123456000 || v.Extra["count"] != float64(3) {
		t.Fatal("bad archive row", e)
	}
	re, e := archiveMatcher("Ti_e%out")
	if e != nil || !re.MatchString("time went OUT") {
		t.Fatal("bad SQL wildcard compatibility")
	}
}
