package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hbriffaux/dfir-orc/backend/internal/cases"
	"github.com/hbriffaux/dfir-orc/backend/internal/httpx"
)

// HTTP investigation view: every access log request kept by the weblogs
// engine (ADR 0028).

type httpRequestRow struct {
	ID        int64      `json:"id"`
	TS        *time.Time `json:"ts"`
	TZKnown   bool       `json:"tz_known"`
	Server    string     `json:"server"`
	Site      string     `json:"site,omitempty"`
	VHost     string     `json:"vhost,omitempty"`
	ServerIP  string     `json:"server_ip,omitempty"`
	ClientIP  string     `json:"client_ip"`
	Username  string     `json:"username,omitempty"`
	Method    string     `json:"method"`
	URIStem   string     `json:"uri_stem"`
	URIQuery  string     `json:"uri_query,omitempty"`
	Status    *int32     `json:"status"`
	BytesOut  *int64     `json:"bytes_out"`
	BytesIn   *int64     `json:"bytes_in"`
	TimeTaken *int32     `json:"time_taken"`
	UserAgent string     `json:"user_agent,omitempty"`
	Referer   string     `json:"referer,omitempty"`
	Flagged   bool       `json:"flagged"`
	File      string     `json:"file"`
	Line      int        `json:"line"`
}

// httpRun returns the last completed weblogs run of a collection that kept
// requests, 0 when there is none.
func httpRun(ctx context.Context, db *pgxpool.Pool, collID int64) (int64, map[string]any, error) {
	var id int64
	var raw []byte
	err := db.QueryRow(ctx, `SELECT id, stats FROM analysis_runs WHERE collection_id=$1 AND engine='weblogs' AND status='done'
		AND stats ? 'requests' ORDER BY id DESC LIMIT 1`, collID).Scan(&id, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil, nil
	}
	if err != nil {
		return 0, nil, err
	}
	var stats map[string]any
	_ = json.Unmarshal(raw, &stats)
	return id, stats, nil
}

// httpFilters reads the filters shared by the list and the statistics.
func httpFilters(r *http.Request, run int64) (*filterBuilder, error) {
	q := r.URL.Query()
	f := &filterBuilder{}
	f.add("run_id=?", run)
	if v := strings.TrimSpace(q.Get("q")); v != "" {
		f.add("(uri_stem ILIKE ? OR uri_query ILIKE ?)", like(v), like(v))
	}
	if v := strings.TrimSpace(q.Get("ip")); v != "" {
		f.add("client_ip=?", v)
	}
	if v := strings.TrimSpace(q.Get("uri")); v != "" {
		f.add("uri_stem=?", v)
	}
	if v := strings.TrimSpace(q.Get("method")); v != "" {
		f.add("method=?", strings.ToUpper(v))
	}
	if v := strings.TrimSpace(q.Get("status")); v != "" {
		switch {
		case len(v) == 3 && strings.HasSuffix(strings.ToLower(v), "xx") && v[0] >= '1' && v[0] <= '5':
			c := int32(v[0]-'0') * 100
			f.add("status >= ? AND status < ?", c, c+100)
		default:
			n, err := strconv.Atoi(v)
			if err != nil {
				return nil, httpx.Errorf(http.StatusBadRequest, "code HTTP invalide : "+v)
			}
			f.add("status=?", int32(n))
		}
	}
	if v := strings.TrimSpace(q.Get("ua")); v != "" {
		f.add("user_agent ILIKE ?", like(v))
	}
	if v := q.Get("site"); v != "" {
		f.add("site=?", v)
	}
	if q.Get("flagged") == "1" {
		f.add("flagged")
	}
	if t, ok := parseTimeParam(q.Get("from")); ok {
		f.add("ts >= ?", t)
	}
	if t, ok := parseTimeParam(q.Get("to")); ok {
		f.add("ts <= ?", t)
	}
	return f, nil
}

func (s *Server) listHTTPRequests(w http.ResponseWriter, r *http.Request) error {
	c, id, err := s.pathItem(r, cases.Collection)
	if err != nil {
		return err
	}
	ctx := r.Context()
	run, stats, err := httpRun(ctx, c.DB, id)
	if err != nil {
		return err
	}
	resp := map[string]any{"run_id": run, "stats": stats, "total": 0, "total_capped": false, "items": []httpRequestRow{}}
	if run == 0 {
		httpx.JSON(w, http.StatusOK, resp)
		return nil
	}
	f, err := httpFilters(r, run)
	if err != nil {
		return err
	}
	order := "ASC"
	if r.URL.Query().Get("order") == "desc" {
		order = "DESC"
	}
	limit, offset := httpx.QueryInt(r, "limit", 200, 1000), httpx.QueryInt(r, "offset", 0, 0)
	if offset > 100000 {
		return httpx.Errorf(http.StatusBadRequest, "trop loin dans les résultats : affinez les filtres")
	}
	var total int64
	if err := c.DB.QueryRow(ctx, `SELECT count(*) FROM (SELECT 1 FROM http_requests`+f.where()+` LIMIT 100001) t`, f.args...).Scan(&total); err != nil {
		return err
	}
	args := append(f.args, limit, offset)
	rows, err := c.DB.Query(ctx, fmt.Sprintf(`SELECT id, ts, tz_known, server, site, vhost, server_ip, client_ip, username, method, uri_stem,
		uri_query, status, bytes_out, bytes_in, time_taken, user_agent, referer, flagged, file, line
		FROM http_requests %s ORDER BY ts %s NULLS LAST, id %s LIMIT $%d OFFSET $%d`, f.where(), order, order, len(args)-1, len(args)), args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	items := []httpRequestRow{}
	for rows.Next() {
		var h httpRequestRow
		if err := rows.Scan(&h.ID, &h.TS, &h.TZKnown, &h.Server, &h.Site, &h.VHost, &h.ServerIP, &h.ClientIP, &h.Username, &h.Method,
			&h.URIStem, &h.URIQuery, &h.Status, &h.BytesOut, &h.BytesIn, &h.TimeTaken, &h.UserAgent, &h.Referer, &h.Flagged, &h.File, &h.Line); err != nil {
			return err
		}
		items = append(items, h)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	resp["total"], resp["total_capped"], resp["items"] = total, total > 100000, items
	httpx.JSON(w, http.StatusOK, resp)
	return nil
}

type httpIPStat struct {
	IP       string     `json:"ip"`
	Count    int64      `json:"count"`
	First    *time.Time `json:"first"`
	Last     *time.Time `json:"last"`
	Errors   int64      `json:"errors"`
	Writes   int64      `json:"writes"`
	Flagged  int64      `json:"flagged"`
	URIs     int64      `json:"uris"`
	BytesOut int64      `json:"bytes_out"`
	Agents   int64      `json:"agents"`
}

type httpURIStat struct {
	URI     string     `json:"uri"`
	Count   int64      `json:"count"`
	IPs     int64      `json:"ips"`
	Errors  int64      `json:"errors"`
	Writes  int64      `json:"writes"`
	Flagged int64      `json:"flagged"`
	First   *time.Time `json:"first"`
}

type httpCount struct {
	Key   string `json:"key"`
	Count int64  `json:"count"`
}

type httpBucket struct {
	T       time.Time `json:"t"`
	Count   int64     `json:"count"`
	Errors  int64     `json:"errors"`
	Flagged int64     `json:"flagged"`
}

var ipSorts = map[string]string{
	"count": "count(*) DESC", "errors": "errors DESC, count(*) DESC", "flagged": "flagged DESC, count(*) DESC",
	"writes": "writes DESC, count(*) DESC", "uris": "uris DESC", "first": "min(ts) ASC NULLS LAST", "rare": "count(*) ASC, min(ts)",
}

var uriSorts = map[string]string{
	"count": "count(*) DESC", "rare": "count(*) ASC, min(ts)", "errors": "errors DESC, count(*) DESC",
	"flagged": "flagged DESC, count(*) DESC", "writes": "writes DESC, count(*) DESC", "first": "min(ts) ASC NULLS LAST",
}

const (
	errorsExpr  = `count(*) FILTER (WHERE status >= 400)`
	writesExpr  = `count(*) FILTER (WHERE method NOT IN ('GET','HEAD','OPTIONS',''))`
	flaggedExpr = `count(*) FILTER (WHERE flagged)`
)

// httpStats aggregates the filtered requests: per client IP, per URL, per
// status, method and user agent, and over time.
func (s *Server) httpStats(w http.ResponseWriter, r *http.Request) error {
	c, id, err := s.pathItem(r, cases.Collection)
	if err != nil {
		return err
	}
	ctx := r.Context()
	run, _, err := httpRun(ctx, c.DB, id)
	if err != nil {
		return err
	}
	resp := map[string]any{"run_id": run}
	if run == 0 {
		httpx.JSON(w, http.StatusOK, resp)
		return nil
	}
	f, err := httpFilters(r, run)
	if err != nil {
		return err
	}
	q := r.URL.Query()
	where := f.where()

	var total int64
	var first, last *time.Time
	if err := c.DB.QueryRow(ctx, `SELECT count(*), min(ts), max(ts) FROM http_requests`+where, f.args...).Scan(&total, &first, &last); err != nil {
		return err
	}
	resp["total"], resp["first"], resp["last"] = total, first, last

	ipSort := ipSorts[q.Get("ip_sort")]
	if ipSort == "" {
		ipSort = ipSorts["count"]
	}
	rows, err := c.DB.Query(ctx, `SELECT client_ip, count(*), min(ts), max(ts), `+errorsExpr+` AS errors, `+writesExpr+` AS writes, `+flaggedExpr+` AS flagged,
		count(DISTINCT uri_stem) AS uris, COALESCE(sum(bytes_out), 0)::bigint, count(DISTINCT user_agent)
		FROM http_requests`+where+` GROUP BY client_ip ORDER BY `+ipSort+`, client_ip LIMIT 100`, f.args...)
	if err != nil {
		return err
	}
	ips, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (httpIPStat, error) {
		var x httpIPStat
		err := row.Scan(&x.IP, &x.Count, &x.First, &x.Last, &x.Errors, &x.Writes, &x.Flagged, &x.URIs, &x.BytesOut, &x.Agents)
		return x, err
	})
	if err != nil {
		return err
	}
	var nIPs int64
	if err := c.DB.QueryRow(ctx, `SELECT count(DISTINCT client_ip) FROM http_requests`+where, f.args...).Scan(&nIPs); err != nil {
		return err
	}
	resp["ips"], resp["ip_count"] = ips, nIPs

	uriSort := uriSorts[q.Get("uri_sort")]
	if uriSort == "" {
		uriSort = uriSorts["count"]
	}
	rows, err = c.DB.Query(ctx, `SELECT uri_stem, count(*), count(DISTINCT client_ip), `+errorsExpr+` AS errors, `+writesExpr+` AS writes,
		`+flaggedExpr+` AS flagged, min(ts)
		FROM http_requests`+where+` GROUP BY uri_stem ORDER BY `+uriSort+`, uri_stem LIMIT 100`, f.args...)
	if err != nil {
		return err
	}
	uris, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (httpURIStat, error) {
		var x httpURIStat
		err := row.Scan(&x.URI, &x.Count, &x.IPs, &x.Errors, &x.Writes, &x.Flagged, &x.First)
		return x, err
	})
	if err != nil {
		return err
	}
	resp["uris"] = uris

	counts := func(expr string, n int) ([]httpCount, error) {
		rows, err := c.DB.Query(ctx, `SELECT `+expr+` AS k, count(*) FROM http_requests`+where+` GROUP BY k ORDER BY count(*) DESC, k LIMIT `+strconv.Itoa(n), f.args...)
		if err != nil {
			return nil, err
		}
		return pgx.CollectRows(rows, pgx.RowToStructByPos[httpCount])
	}
	if resp["statuses"], err = counts(`COALESCE(status::text, '')`, 40); err != nil {
		return err
	}
	if resp["methods"], err = counts(`method`, 20); err != nil {
		return err
	}
	if resp["agents"], err = counts(`user_agent`, 30); err != nil {
		return err
	}
	if resp["sites"], err = counts(`site`, 20); err != nil {
		return err
	}

	// Histogram: by hour up to two weeks, by day beyond.
	unit := "hour"
	if first != nil && last != nil && last.Sub(*first) > 14*24*time.Hour {
		unit = "day"
	}
	rows, err = c.DB.Query(ctx, `SELECT date_trunc('`+unit+`', ts AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' AS t, count(*), `+errorsExpr+`, `+flaggedExpr+`
		FROM http_requests`+where+` AND ts IS NOT NULL GROUP BY t ORDER BY t`, f.args...)
	if err != nil {
		return err
	}
	hist, err := pgx.CollectRows(rows, pgx.RowToStructByPos[httpBucket])
	if err != nil {
		return err
	}
	resp["unit"], resp["histogram"] = unit, hist
	httpx.JSON(w, http.StatusOK, resp)
	return nil
}
