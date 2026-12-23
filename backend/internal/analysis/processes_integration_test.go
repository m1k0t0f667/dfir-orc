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

// A Linux image: psscan gives no start time and lists every thread.
func TestIntegrationProcessesLinuxMemory(t *testing.T) {
	ctx := context.Background()
	m := casestest.New(t)
	c := casestest.Case(t, m, "ptree-linux")
	pool := c.DB
	id := casestest.Collection(t, m, c, "srv-web01")
	memRun := casestest.Int(t, pool, `INSERT INTO analysis_runs (collection_id, engine, status) VALUES ($1,'memory','done') RETURNING id`, id)
	run := casestest.Int(t, pool, `INSERT INTO analysis_runs (collection_id, engine, status) VALUES ($1,'processes','running') RETURNING id`, id)
	ev := func(art string, d map[string]any) {
		d["image"] = "memory_dump/avml.lime"
		raw, _ := json.Marshal(d)
		casestest.Exec(t, pool, `INSERT INTO events (collection_id, run_id, artifact, message, data) VALUES ($1,$2,$3,'',$4)`, id, memRun, art, raw)
	}
	for _, p := range [][3]any{{1, 0, "systemd"}, {773, 1, "cron"}, {812, 1, "udisksd"}} {
		ev(memArtifactProcesses, map[string]any{"PID": p[0], "TID": p[0], "PPID": p[1], "COMM": p[2], "CREATION TIME": "2026-11-30T08:00:00.095413+00:00"})
		ev(memArtifactScan, map[string]any{"PID": p[0], "TID": p[0], "PPID": p[1], "COMM": p[2], "EXIT_STATE": "TASK_RUNNING"})
	}
	// Threads of udisksd, and a process only the scan finds (ended, or hidden).
	ev(memArtifactScan, map[string]any{"PID": 812, "TID": 815, "PPID": 1, "COMM": "gmain", "EXIT_STATE": "TASK_RUNNING"})
	ev(memArtifactScan, map[string]any{"PID": 812, "TID": 816, "PPID": 1, "COMM": "pool-udisksd", "EXIT_STATE": "TASK_RUNNING"})
	ev(memArtifactScan, map[string]any{"PID": 950, "TID": 950, "PPID": 773, "COMM": "sh", "EXIT_STATE": "EXIT_DEAD"})

	w := newFindingWriter(ctx, pool, id, run, EngineProcesses)
	var log strings.Builder
	stats, skip, err := runProcesses(ctx, pool, id, run, t.TempDir(), "srv-web01", w, &log)
	if err != nil || skip != "" {
		t.Fatalf("err=%v skip=%q log=%s", err, skip, log.String())
	}
	var names string
	if err := pool.QueryRow(ctx, `SELECT string_agg(name || ':' || pid, ' ' ORDER BY pid) FROM processes WHERE run_id=$1`, run).Scan(&names); err != nil {
		t.Fatal(err)
	}
	if names != "systemd:1 cron:773 udisksd:812 sh:950" {
		t.Fatalf("processes %q, stats %v", names, stats)
	}
	// The process the scan alone finds hangs under its parent, and the others kept their start time.
	if n := casestest.Int(t, pool, `SELECT count(*) FROM processes k JOIN processes p ON p.run_id=k.run_id AND p.node=k.parent_node WHERE k.run_id=$1 AND k.pid=950 AND p.pid=773`, run); n != 1 {
		t.Fatal("scan-only process not linked to its parent")
	}
	if n := casestest.Int(t, pool, `SELECT count(*) FROM processes WHERE run_id=$1 AND started_at IS NOT NULL`, run); n != 3 {
		t.Fatalf("%d processes with a start time", n)
	}
}
