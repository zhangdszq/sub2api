package main

import (
	"fmt"
	"github.com/Wei-Shaw/sub2api/internal/pkg/replaytrial/slsstore"
	sls "github.com/aliyun/aliyun-log-go-sdk"
	"time"
)

func (w writer) index() error {
	idx, e := w.client.GetIndex(slsstore.Project, store)
	if e != nil {
		return fmt.Errorf("index lookup %s", category(e))
	}
	if idx.Keys == nil {
		idx.Keys = map[string]sls.IndexKey{}
	}
	added := false
	for k, t := range map[string]string{"event_id": "text", "ops_id": "long", "event_us": "long", "api_key_id": "long", "source_kind": "text", "platform": "text", "model": "text"} {
		if current, ok := idx.Keys[k]; ok {
			if current.Type != t {
				return fmt.Errorf("unexpected index type for %s", k)
			}
			continue
		}
		idx.Keys[k] = sls.IndexKey{Type: t, Token: []string{}, DocValue: true}
		added = true
	}
	if added {
		if e := w.client.UpdateIndex(slsstore.Project, store, *idx); e != nil {
			return fmt.Errorf("index extension %s", category(e))
		}
	}
	fmt.Println("index ready")
	return nil
}
func (w writer) status() error {
	from := time.Now().Add(-30 * 24 * time.Hour).Unix()
	to := time.Now().Unix() + 1
	for _, topic := range []string{"ops-rds", "journal-master", "journal-anytoken-api001", "journal-anytoken-api002", "journal-anytoken-api003", "nginx-master", "nginx-anytoken-api001", "nginx-anytoken-api002", "nginx-anytoken-api003"} {
		r, e := w.client.GetHistograms(slsstore.Project, store, topic, from, to, "*")
		if e != nil {
			return fmt.Errorf("histogram %s", category(e))
		}
		fmt.Println(topic, r.Progress, r.Count)
	}
	return nil
}
