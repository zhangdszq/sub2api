package repository

import (
	"context"
	"database/sql"
	"encoding/json"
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
 (occurred_at,client_ip,status,upstream,platform,category,model,route,request_id)
 SELECT "time",ip,status,upstream,platform,category,model,route,"requestId"
 FROM jsonb_to_recordset($1::jsonb) AS t("time" timestamptz, ip inet, status int, upstream int,
 platform text, category text, model text, route text, "requestId" text)`, string(payload))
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
