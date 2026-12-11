package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/replaytrial/slsstore"
	"github.com/lib/pq"
	"gopkg.in/yaml.v3"
	_ "modernc.org/sqlite"
)

type stores struct{ source, state *sql.DB }

func databases() (stores, error) {
	var cfg struct {
		Database struct {
			Host, User, Password, DBName, SSLMode string
			Port                                  int
		}
	}
	data, e := os.ReadFile("/opt/sub2api/data/config.yaml")
	if e != nil || yaml.Unmarshal(data, &cfg) != nil {
		return stores{}, errors.New("cannot load application DB configuration")
	}
	d := cfg.Database
	u := url.URL{Scheme: "postgres", Host: fmt.Sprintf("%s:%d", d.Host, d.Port), Path: "/" + d.DBName, User: url.UserPassword(d.User, d.Password)}
	q := url.Values{}
	q.Set("sslmode", d.SSLMode)
	q.Set("connect_timeout", "5")
	q.Set("application_name", "app_log_archive")
	q.Set("options", "-c statement_timeout=10000 -c lock_timeout=1000")
	u.RawQuery = q.Encode()
	source, e := sql.Open("postgres", u.String())
	if e != nil {
		return stores{}, errors.New("cannot open application DB")
	}
	source.SetMaxOpenConns(2)
	state, e := sql.Open("sqlite", "/var/lib/anytoken-log-archive/rds.sqlite")
	if e != nil {
		return stores{}, e
	}
	state.SetMaxOpenConns(1)
	_, e = state.Exec("CREATE TABLE IF NOT EXISTS delivered(id INTEGER PRIMARY KEY, confirmed INTEGER NOT NULL DEFAULT 0)")
	return stores{source, state}, e
}
func num(s int64) string { return strconv.FormatInt(s, 10) }
func (w writer) rds(mode string) error {
	st, e := databases()
	if e != nil {
		return e
	}
	defer st.source.Close()
	defer st.state.Close()
	if mode == "rds-stats" {
		var rows, expired, ageSeconds, allocated int64
		if err := st.source.QueryRow(`SELECT count(*), count(*) FILTER (WHERE created_at < now()-interval '24 hours'),
			COALESCE(EXTRACT(EPOCH FROM now()-min(created_at))::bigint,0),pg_total_relation_size('ops_system_logs')
			FROM ops_system_logs`).Scan(&rows, &expired, &ageSeconds, &allocated); err != nil {
			return fmt.Errorf("read operations log statistics: %T", err)
		}
		fmt.Printf("rows=%d older_24h=%d oldest_age_seconds=%d allocated_bytes=%d\n", rows, expired, ageSeconds, allocated)
		return nil
	}
	query := "SELECT id FROM ops_system_logs WHERE created_at>=now()-interval '30 days'"
	if mode == "rds-prune" {
		query += " AND created_at < now()-interval '23 hours 55 minutes'"
	}
	rows, e := st.source.Query(query + " ORDER BY id")
	if e != nil {
		return fmt.Errorf("read source IDs: %T", e)
	}
	var all []int64
	for rows.Next() {
		var v int64
		if e := rows.Scan(&v); e != nil {
			return e
		}
		all = append(all, v)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return e
	}
	rows, e = st.state.Query("SELECT id,confirmed FROM delivered")
	if e != nil {
		return e
	}
	state := map[int64]int{}
	for rows.Next() {
		var id int64
		var done int
		if e := rows.Scan(&id, &done); e != nil {
			return e
		}
		state[id] = done
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return e
	}
	pending := []int64{}
	for _, id := range all {
		v, ok := state[id]
		if mode == "rds" && !ok || mode == "rds-verify" && ok && v == 0 || mode == "rds-prune" && ok && v == 1 {
			pending = append(pending, id)
		}
	}
	count := 0
	for i := 0; i < len(pending); i += 200 {
		ids := pending[i:min(i+200, len(pending))]
		switch mode {
		case "rds":
			rows, e := st.source.Query("SELECT id,created_at,to_jsonb(t)::text FROM ops_system_logs t WHERE id=ANY($1) ORDER BY id", pq.Array(ids))
			if e != nil {
				return fmt.Errorf("archive fetch: %T", e)
			}
			b := batch{Topic: "ops-rds"}
			present := []int64{}
			for rows.Next() {
				var id int64
				var stamp time.Time
				var raw string
				if e := rows.Scan(&id, &stamp, &raw); e != nil {
					return e
				}
				m := map[string]any{}
				d := json.NewDecoder(strings.NewReader(raw))
				d.UseNumber()
				if e := d.Decode(&m); e != nil {
					return errors.New("malformed operation record")
				}
				f := map[string]string{"ops_visible": "1", "event_id": "ops-" + num(id), "ops_id": num(id), "event_us": num(stamp.UnixMicro()), "service": "sub2api", "source_kind": "ops", "created_at": stamp.UTC().Format(time.RFC3339Nano)}
				for _, k := range []string{"level", "component", "message", "host", "request_id", "client_request_id", "user_id", "api_key_id", "account_id", "model", "platform", "extra"} {
					if v := m[k]; v != nil {
						switch x := v.(type) {
						case string:
							f[k] = x
						case json.Number:
							f[k] = x.String()
						default:
							val, e := json.Marshal(v)
							if e != nil {
								return e
							}
							f[k] = string(val)
						}
					}
				}
				b.Events = append(b.Events, event{stamp.Unix(), f})
				present = append(present, id)
			}
			e = rows.Err()
			rows.Close()
			if e != nil {
				return e
			}
			if e = w.put(b); e != nil {
				return e
			}
			if e = mark(st.state, present, false); e != nil {
				return e
			}
			count += len(present)
		case "rds-verify":
			// Bound by the actual source IDs. Gaps are possible after a deletion or a late commit.
			parts := make([]string, len(ids))
			for n, v := range ids {
				parts[n] = num(v)
			}
			q := "ops_visible: 1 | SELECT ops_id FROM log WHERE ops_id IN (" + strings.Join(parts, ",") + ") GROUP BY ops_id LIMIT 200"
			r, e := w.client.GetLogs(slsstore.Project, store, "ops-rds", time.Now().Add(-30*24*time.Hour).Unix(), time.Now().Unix()+2, q, 200, 0, false)
			if e != nil {
				return fmt.Errorf("verify operation IDs: %s", category(e))
			}
			if !r.IsComplete() {
				return errors.New("SLS verification incomplete")
			}
			seen := map[int64]bool{}
			for _, row := range r.Logs {
				v, e := strconv.ParseInt(row["ops_id"], 10, 64)
				if e != nil {
					return errors.New("bad operation ID from SLS")
				}
				seen[v] = true
			}
			present := []int64{}
			for _, v := range ids {
				if seen[v] {
					present = append(present, v)
				}
			}
			if e = mark(st.state, present, true); e != nil {
				return e
			}
			count += len(present)
		case "rds-prune":
			if _, e := os.Stat("/etc/anytoken-log-archive/prune-verified"); e != nil {
				return errors.New("archive pruning is disabled")
			}
			// Remove only immutable rows already read back by their exact primary key.
			r, e := st.source.Exec("DELETE FROM ops_system_logs WHERE id=ANY($1) AND created_at < now()-interval '23 hours 55 minutes'", pq.Array(ids))
			if e != nil {
				return fmt.Errorf("prune operation rows: %T", e)
			}
			n, _ := r.RowsAffected()
			count += int(n)
		}
	}
	// Only numeric delivery receipts live here. Keep receipts bounded by source retention.
	if mode == "rds-prune" {
		var oldest sql.NullInt64
		if err := st.source.QueryRow("SELECT min(id) FROM ops_system_logs").Scan(&oldest); err != nil {
			return fmt.Errorf("read oldest source ID: %T", err)
		}
		if oldest.Valid {
			_, e = st.state.Exec("DELETE FROM delivered WHERE id < ?", oldest.Int64)
		}
		if e != nil {
			return e
		}
	}
	fmt.Printf("mode=%s source=%d pending=%d processed=%d\n", mode, len(all), len(pending), count)
	return nil
}
func mark(db *sql.DB, ids []int64, verified bool) error {
	tx, e := db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	s := "INSERT OR IGNORE INTO delivered(id) VALUES(?)"
	if verified {
		s = "UPDATE delivered SET confirmed=1 WHERE id=?"
	}
	p, e := tx.Prepare(s)
	if e != nil {
		return e
	}
	defer p.Close()
	for _, i := range ids {
		if _, e = p.Exec(i); e != nil {
			return e
		}
	}
	return tx.Commit()
}
