package analysis

import (
	"context"
	"strings"
	"testing"

	"github.com/hbriffaux/dfir-orc/backend/internal/casestest"
)

// Every access log line goes to http_requests, the routine ones included.
func TestIntegrationHTTPRequests(t *testing.T) {
	ctx := context.Background()
	m := casestest.New(t)
	c := casestest.Case(t, m, "http")
	pool := c.DB
	id := casestest.Collection(t, m, c, "sp01")
	run := casestest.Int(t, pool, `INSERT INTO analysis_runs (collection_id, engine, status) VALUES ($1,'weblogs','running') RETURNING id`, id)
	root := t.TempDir()
	writeLog(t, root, "GetThis_Default/IIS_log/1A2B3C4D5E6F7A8B_1000000000ABC_2000000000DEF_3_u_ex261201.log_{00000000-0000-0000-0000-000000000000}.data", orcIISLog)
	writeLog(t, root, "GetThis_Additional/dfirlab_iis_httperr/1A2B3C4D5E6F7A8B_1000000000AB1_2000000000DE1_3_httperr1.log_{00000000-0000-0000-0000-000000000000}.data", orcHTTPErr)

	svc := &Service{Cases: m}
	req := svc.newRequestWriter(ctx, pool, id, run)
	var log strings.Builder
	stats, skip, err := runWebLogsRequests(ctx, nil, nil, root, "SP01", &memEvents{}, &memFindings{}, req, &log)
	if err == nil {
		err = req.flush()
	}
	if err != nil || skip != "" {
		t.Fatalf("err=%v skip=%q\n%s", err, skip, log.String())
	}
	if stats["requests"] != 5 {
		t.Fatalf("stats %v\n%s", stats, log.String())
	}
	if n := casestest.Int(t, pool, `SELECT count(*) FROM http_requests WHERE run_id=$1`, run); n != 5 {
		t.Fatalf("%d rows", n)
	}
	var ua, query, server string
	var status, taken int
	if err := pool.QueryRow(ctx, `SELECT user_agent, uri_query, status, time_taken, server FROM http_requests
		WHERE run_id=$1 AND uri_stem='/_layouts/15/ToolPane.aspx'`, run).Scan(&ua, &query, &status, &taken, &server); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ua, "Mozilla/5.0 (Windows NT 10.0; Win64") || query != "DisplayMode=Edit&a=/ToolPane.aspx" || status != 401 || taken != 31 || server != "iis" {
		t.Fatalf("row: %q %q %d %d %q", ua, query, status, taken, server)
	}
	// HTTP.sys rejections are kept, with their query string.
	if n := casestest.Int(t, pool, `SELECT count(*) FROM http_requests WHERE run_id=$1 AND server='httperr' AND uri_query='cmd=whoami' AND status=400`, run); n != 1 {
		t.Fatalf("httperr rows: %d", n)
	}
	// The routine GET is kept here although the timeline skips it.
	if n := casestest.Int(t, pool, `SELECT count(*) FROM http_requests WHERE run_id=$1 AND uri_stem='/_layouts/15/start.aspx' AND NOT flagged`, run); n != 1 {
		t.Fatalf("routine GET: %d", n)
	}
}
