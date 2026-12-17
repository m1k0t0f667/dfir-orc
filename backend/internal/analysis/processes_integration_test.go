package analysis

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/hbriffaux/dfir-orc/backend/internal/casestest"
)

// Memory processes become a linked tree, with a detection for the shell
// started by the IIS worker.
func TestIntegrationProcesses(t *testing.T) {
	ctx := context.Background()
	m := casestest.New(t)
	c := casestest.Case(t, m, "ptree")
	pool := c.DB
	id := casestest.Collection(t, m, c, "web01")
	var memRun, run int64
	if err := pool.QueryRow(ctx, `INSERT INTO analysis_runs (collection_id, engine, status) VALUES ($1,'memory','done') RETURNING id`, id).Scan(&memRun); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `INSERT INTO analysis_runs (collection_id, engine, status) VALUES ($1,'processes','running') RETURNING id`, id).Scan(&run); err != nil {
		t.Fatal(err)
	}
	ev := func(art string, d map[string]any) {
		raw, _ := json.Marshal(d)
		casestest.Exec(t, pool, `INSERT INTO events (collection_id, run_id, artifact, message, data) VALUES ($1,$2,$3,'',$4)`, id, memRun, art, raw)
	}
	procs := []map[string]any{
		{"PID": 4, "PPID": 0, "ImageFileName": "System", "CreateTime": "2026-11-13T08:00:00+00:00"},
		{"PID": 700, "PPID": 4, "ImageFileName": "services.exe", "CreateTime": "2026-11-13T08:00:05+00:00"},
		{"PID": 2100, "PPID": 700, "ImageFileName": "w3wp.exe", "CreateTime": "2026-11-13T09:00:00+00:00"},
		{"PID": 3300, "PPID": 2100, "ImageFileName": "cmd.exe", "CreateTime": "2026-11-13T14:00:16+00:00"},
		{"PID": 3310, "PPID": 3300, "ImageFileName": "whoami.exe", "CreateTime": "2026-11-13T14:00:17+00:00"},
	}
	for _, p := range procs {
		p["image"] = "mem.raw"
		ev(memArtifactProcesses, p)
		ev(memArtifactScan, p) // psscan finds the same processes
	}
	ev(memArtifactCmdlines, map[string]any{"PID": 3300, "Args": `cmd.exe /c "cd /d c:\inetpub && whoami"`})

	w := newFindingWriter(ctx, pool, id, run, EngineProcesses)
	var log strings.Builder
	stats, skip, err := runProcesses(ctx, pool, id, run, t.TempDir(), "web01", w, &log)
	if err != nil || skip != "" {
		t.Fatalf("err=%v skip=%q log=%s", err, skip, log.String())
	}
	if err := w.flush(); err != nil {
		t.Fatal(err)
	}
	if stats["processes"] != 5 {
		t.Fatalf("stats %v\n%s", stats, log.String())
	}
	if n := casestest.Int(t, pool, `SELECT count(*) FROM processes WHERE run_id=$1`, run); n != 5 {
		t.Fatalf("%d processes", n)
	}
	// whoami → cmd → w3wp → services → System.
	var chain string
	if err := pool.QueryRow(ctx, `WITH RECURSIVE up AS (
			SELECT node, parent_node, name, 1 AS d FROM processes WHERE run_id=$1 AND pid=3310
			UNION ALL SELECT p.node, p.parent_node, p.name, up.d+1 FROM processes p JOIN up ON p.run_id=$1 AND p.node=up.parent_node)
		SELECT string_agg(name, '<' ORDER BY d) FROM up`, run).Scan(&chain); err != nil {
		t.Fatal(err)
	}
	if chain != "whoami.exe<cmd.exe<w3wp.exe<services.exe<system" {
		t.Fatalf("chain %q", chain)
	}
	var cmd string
	if err := pool.QueryRow(ctx, `SELECT command_line FROM processes WHERE run_id=$1 AND pid=3300`, run).Scan(&cmd); err != nil || !strings.Contains(cmd, "whoami") {
		t.Fatalf("command line %q %v", cmd, err)
	}
	if n := casestest.Int(t, pool, `SELECT count(*) FROM findings WHERE run_id=$1 AND rule_id='dfirlab-proc-server-child' AND data->'process'->>'pid'='3300'`, run); n != 1 {
		t.Fatalf("%d server-child findings", n)
	}
}
