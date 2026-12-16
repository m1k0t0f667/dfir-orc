package analysis

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hbriffaux/dfir-orc/backend/internal/weblogs"
)

// maxHTTPRequests bounds the requests kept per collection for the HTTP
// investigation view (ADR 0028); the rules still read every line.
const maxHTTPRequests = 5_000_000

// requestSink receives every parsed access log line.
type requestSink interface {
	add(ev weblogs.Event, ts time.Time, flagged bool) error
	full() bool
}

var httpRequestCols = []string{"collection_id", "run_id", "ts", "tz_known", "server", "site", "vhost", "server_ip", "client_ip", "username",
	"method", "uri_stem", "uri_query", "status", "bytes_out", "bytes_in", "time_taken", "user_agent", "referer", "flagged", "file", "line"}

type requestWriter struct {
	ctx   context.Context
	db    *pgxpool.Pool
	coll  int64
	run   int64
	guard func() error
	rows  [][]any
	total int
	err   error
}

func (s *Service) newRequestWriter(ctx context.Context, db *pgxpool.Pool, coll, run int64) *requestWriter {
	return &requestWriter{ctx: ctx, db: db, coll: coll, run: run, guard: s.diskGuard}
}

func (w *requestWriter) full() bool { return w.total >= maxHTTPRequests }

func (w *requestWriter) add(ev weblogs.Event, ts time.Time, flagged bool) error {
	if w.err != nil {
		return w.err
	}
	if w.full() {
		return nil
	}
	w.rows = append(w.rows, httpRequestRow(w.coll, w.run, ev, ts, flagged))
	w.total++
	if len(w.rows) >= 5000 {
		return w.flush()
	}
	return nil
}

func (w *requestWriter) flush() error {
	if w.err != nil || len(w.rows) == 0 {
		return w.err
	}
	if w.guard != nil {
		if w.err = w.guard(); w.err != nil {
			return w.err
		}
	}
	_, w.err = w.db.CopyFrom(w.ctx, pgx.Identifier{"http_requests"}, httpRequestCols, pgx.CopyFromRows(w.rows))
	w.rows = w.rows[:0]
	return w.err
}

// httpRequestRow maps the Sigma web taxonomy fields of a parsed line to the
// columns of http_requests.
func httpRequestRow(coll, run int64, ev weblogs.Event, ts time.Time, flagged bool) []any {
	f := ev.Fields
	get := func(k string, n int) string {
		v := f[k]
		if a, ok := ev.Alt[k]; ok {
			v = a // IIS writes the spaces of headers as "+"
		}
		return clip(v, n)
	}
	var t any
	if !ts.IsZero() {
		t = ts
	}
	method := strings.ToUpper(get("cs-method", 32))
	return []any{coll, run, t, ev.TZKnown, ev.Server, get("s-sitename", 200), get("cs-host", 255), get("s-ip", 64),
		get("c-ip", 64), get("cs-username", 255), method, get("cs-uri-stem", 2048), get("uri-query-string", 4096),
		num(f["sc-status"], 32), num(f["sc-bytes"], 64), num(f["cs-bytes"], 64), num(f["time-taken"], 32),
		get("cs-user-agent", 1024), get("cs-referer", 2048), flagged, clip(ev.File, 1024), ev.Line}
}

// num parses a decimal log field; nil (NULL) when absent or invalid.
func num(s string, bits int) any {
	n, err := strconv.ParseInt(s, 10, bits)
	if err != nil || n < 0 {
		return nil
	}
	if bits == 32 {
		return int32(n)
	}
	return n
}
