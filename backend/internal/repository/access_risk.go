package repository

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/service"
)

var _ service.AccessRepository = (*opsRepository)(nil)

func (r *opsRepository) InsertAccessEvents(ctx context.Context, events []service.AccessEvent) error {
	payload, err := json.Marshal(events)
	if err != nil {
		return err
	}
	_, err = r.db.ExecContext(ctx, `INSERT INTO gateway_access_events
 (occurred_at,client_ip,status,upstream,platform,category,model,route,request_id,local_rejection)
 SELECT "time",ip,status,upstream,platform,category,model,route,"requestId","localRejection"
 FROM jsonb_to_recordset($1::jsonb) AS t("time" timestamptz, ip inet, status int, upstream int,
 platform text, category text, model text, route text, "requestId" text, "localRejection" jsonb)`, string(payload))
	return err
}

func (r *opsRepository) PruneAccessEvents(ctx context.Context) error {
	// Commit each batch separately so a timeout cannot roll back earlier work.
	for {
		result, err := r.db.ExecContext(ctx, `DELETE FROM gateway_access_events WHERE id IN (
   SELECT id FROM gateway_access_events WHERE occurred_at < now()-interval '24 hours'
   ORDER BY occurred_at,id LIMIT 5000 FOR UPDATE SKIP LOCKED)`)
		if err != nil {
			return err
		}
		n, err := result.RowsAffected()
		if err != nil || n < 5000 {
			return err
		}
	}
}

func (r *opsRepository) BlockedIPs(ctx context.Context) (map[string]time.Time, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT host(client_ip),blocked_at FROM gateway_blocked_ips`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make(map[string]time.Time)
	for rows.Next() {
		var ip string
		var at time.Time
		if err := rows.Scan(&ip, &at); err != nil {
			return nil, err
		}
		result[ip] = at
	}
	return result, rows.Err()
}

func (r *opsRepository) SetIPBlocked(ctx context.Context, ip string, blocked bool) error {
	query := `DELETE FROM gateway_blocked_ips WHERE client_ip=$1::inet`
	if blocked {
		query = `INSERT INTO gateway_blocked_ips(client_ip) VALUES ($1::inet) ON CONFLICT DO NOTHING`
	}
	_, err := r.db.ExecContext(ctx, query, ip)
	return err
}

func (r *opsRepository) AccessReport(ctx context.Context, f service.AccessFilter) (*service.AccessReport, error) {
	tx, err := r.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	const filter = ` FROM gateway_access_events WHERE occurred_at >= now()-interval '24 hours'
 AND ($1::text='' OR client_ip=nullif($1,'')::inet)
 AND ($2::int=0 OR status=$2 OR upstream=$2)
 AND ($3::text='' OR platform=$3)`
	args := []any{f.IP, f.Status, f.Platform}
	rows, err := tx.QueryContext(ctx, "SELECT category,count(*)"+filter+" GROUP BY category", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	report := &service.AccessReport{Events: []service.AccessEvent{}, Counts: map[string]int{}}
	for rows.Next() {
		var category string
		var count int
		if err := rows.Scan(&category, &count); err != nil {
			return nil, err
		}
		report.Counts[category] = count
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	events, err := tx.QueryContext(ctx, `SELECT id::text,occurred_at,host(client_ip),status,upstream,platform,category,model,route,request_id`+filter+
		` AND ($4::text='' OR category=$4) ORDER BY occurred_at DESC,id DESC LIMIT 20 OFFSET $5`,
		append(args, f.Category, (f.Page-1)*20)...)
	if err != nil {
		return nil, err
	}
	defer events.Close()
	for events.Next() {
		var e service.AccessEvent
		if err := events.Scan(&e.ID, &e.Time, &e.IP, &e.Status, &e.Upstream, &e.Platform, &e.Category, &e.Model, &e.Route, &e.RequestID); err != nil {
			return nil, err
		}
		report.Events = append(report.Events, e)
	}
	if err := events.Err(); err != nil {
		return nil, err
	}
	return report, tx.Commit()
}

// AccessError correlates an existing event with the ops log on demand. Request
// IDs are client-controllable, so never pick an arbitrary row on a collision.
// The two records are timestamped in the same middleware after the response.
func (r *opsRepository) AccessError(ctx context.Context, id int64) (*service.AccessEvent, *service.OpsErrorLogDetail, error) {
	rows, err := r.db.QueryContext(ctx, `
 SELECT e.id::text, e.category, e.status, e.upstream, e.local_rejection, e.route, COALESCE(o.request_path,''), o.id,
        COALESCE(o.error_phase,''), COALESCE(o.error_type,''), COALESCE(o.error_message,''),
        o.account_id, o.upstream_latency_ms, o.upstream_status_code, COALESCE(o.upstream_error_message,''),
        COALESCE(o.upstream_errors::text,'')
 FROM gateway_access_events e
 LEFT JOIN ops_error_logs o ON e.local_rejection IS NULL AND e.category <> 'blocked' AND e.request_id <> '' AND o.request_id=e.request_id
   AND o.created_at BETWEEN e.occurred_at - interval '1 second' AND e.occurred_at + interval '1 second'
   AND (o.request_path=e.route OR e.route LIKE '%/*%' OR e.route LIKE '%/:%')
   AND CASE WHEN e.status=200 AND e.upstream=0 THEN o.status_code>=400
            ELSE o.status_code=e.status END
 WHERE e.id=$1 AND e.occurred_at >= now()-interval '24 hours'
 LIMIT 2`, id)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, nil, rows.Err()
	}
	var e service.AccessEvent
	var o service.OpsErrorLogDetail
	var matched sql.NullInt64
	var local []byte
	if err = rows.Scan(&e.ID, &e.Category, &e.Status, &e.Upstream, &local, &e.Route, &o.RequestPath, &matched, &o.Phase, &o.Type, &o.Message,
		&o.AccountID, &o.UpstreamLatencyMs, &o.UpstreamStatusCode, &o.UpstreamErrorMessage, &o.UpstreamErrors); err != nil {
		return nil, nil, err
	}
	if len(local) > 0 {
		if err := json.Unmarshal(local, &e.LocalRejection); err != nil {
			return nil, nil, err
		}
	}
	if rows.Next() || !matched.Valid || !accessRouteMatches(e.Route, o.RequestPath) {
		return &e, nil, rows.Err()
	}
	return &e, &o, rows.Err()
}

// Match Gin's segment and terminal catch-all templates without persisting IDs
// from concrete paths, or interpreting user input as a regular expression.
func accessRouteMatches(route, path string) bool {
	if route == path {
		return true
	}
	for {
		part, rest, more := strings.Cut(route, "/")
		value, suffix, hasNext := strings.Cut(path, "/")
		if strings.HasPrefix(part, "*") && !more {
			return true
		}
		if more != hasNext || (part != value && !(strings.HasPrefix(part, ":") && value != "")) {
			return false
		}
		if !more {
			return true
		}
		route, path = rest, suffix
	}
}
