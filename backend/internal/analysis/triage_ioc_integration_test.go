package analysis

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hbriffaux/dfir-orc/backend/internal/db"
	"github.com/hbriffaux/dfir-orc/backend/internal/jobs"
)

// Runs against a disposable database:
//
//	DFIRLAB_TEST_DB=postgres://postgres:test@127.0.0.1:55432/t go test ./internal/analysis -run Integration -v
func testDB(t *testing.T) *pgxpool.Pool {
	url := os.Getenv("DFIRLAB_TEST_DB")
	if url == "" {
		t.Skip("set DFIRLAB_TEST_DB to run database tests")
	}
	ctx := context.Background()
	pool, err := db.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func mustExec(t *testing.T, pool *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

func mustInt(t *testing.T, pool *pgxpool.Pool, sql string, args ...any) int64 {
	t.Helper()
	var n int64
	if err := pool.QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return n
}

func TestIntegrationTriageAndIOC(t *testing.T) {
	pool := testDB(t)
	ctx := context.Background()
	mustExec(t, pool, `TRUNCATE users, cases, collections, iocs, finding_suppressions, jobs RESTART IDENTITY CASCADE`)
	uid := mustInt(t, pool, `INSERT INTO users (username, password_hash, role) VALUES ('ana','x','analyst') RETURNING id`)
	caseID := mustInt(t, pool, `INSERT INTO cases (name) VALUES ('CMNSMS') RETURNING id`)
	other := mustInt(t, pool, `INSERT INTO cases (name) VALUES ('autre') RETURNING id`)
	c1 := mustInt(t, pool, `INSERT INTO collections (case_id, name, original_filename, hostname, status) VALUES ($1,'s92','a.zip','s92','ready') RETURNING id`, caseID)
	c2 := mustInt(t, pool, `INSERT INTO collections (case_id, name, original_filename, hostname, status) VALUES ($1,'s75','b.zip','s75','ready') RETURNING id`, caseID)
	c3 := mustInt(t, pool, `INSERT INTO collections (case_id, name, original_filename, hostname, status) VALUES ($1,'x','c.zip','x','ready') RETURNING id`, other)

	run := func(coll int64, engine string) int64 {
		return mustInt(t, pool, `INSERT INTO analysis_runs (collection_id, engine, status) VALUES ($1,$2,'done') RETURNING id`, coll, engine)
	}
	ts := time.Date(2026, 11, 13, 14, 1, 25, 0, time.UTC)
	for _, c := range []int64{c1, c2, c3} {
		r := run(c, EngineWebLogs)
		for i, msg := range []string{"POST /93/model/x.php → 500 | client: 10.1.2.3", "GET / → 200 | client: 10.1.2.30", "client: 110.1.2.3"} {
			mustExec(t, pool, `INSERT INTO events (collection_id, run_id, ts, artifact, message, data) VALUES ($1,$2,$3,'WebLogs.Access',$4,'{}')`,
				c, r, ts.Add(time.Duration(i)*time.Second), msg)
		}
	}

	// Fingerprint is set on COPY and stable across runs.
	r1 := run(c1, EngineHayabusa)
	w := newFindingWriter(ctx, pool, c1, r1, EngineHayabusa)
	_ = w.add(Finding{TS: &ts, Severity: "high", RuleTitle: "Suspicious", RuleID: "abc", Host: "s92", Target: "cmd.exe", Data: []byte(`{"ip":"10.1.2.3"}`)})
	_ = w.add(Finding{TS: &ts, Severity: "medium", RuleTitle: "Noisy", RuleID: "n1", Host: "s92", Target: "svc.exe", Data: []byte(`{}`)})
	if err := w.flush(); err != nil {
		t.Fatal(err)
	}
	var fp string
	_ = pool.QueryRow(ctx, `SELECT fingerprint FROM findings WHERE rule_title='Suspicious'`).Scan(&fp)
	if len(fp) != 32 {
		t.Fatalf("fingerprint not set: %q", fp)
	}
	mustExec(t, pool, `INSERT INTO finding_triage (collection_id, fingerprint, status, note, updated_by) VALUES ($1,$2,'true_positive','confirmé',$3)`, c1, fp, uid)
	mustExec(t, pool, `INSERT INTO finding_suppressions (case_id, engine, rule_title, reason) VALUES ($1,'hayabusa','Noisy','bruit connu')`, caseID)

	// A new run replaces the findings (ADR 0006): triage and suppression survive.
	r2 := run(c1, EngineHayabusa)
	w = newFindingWriter(ctx, pool, c1, r2, EngineHayabusa)
	_ = w.add(Finding{TS: &ts, Severity: "high", RuleTitle: "Suspicious", RuleID: "abc", Host: "s92", Target: "cmd.exe", Data: []byte(`{"ip":"10.1.2.3"}`)})
	_ = w.add(Finding{TS: &ts, Severity: "medium", RuleTitle: "Noisy", RuleID: "n1", Host: "s92", Target: "svc.exe", Data: []byte(`{}`)})
	_ = w.flush()
	mustExec(t, pool, `DELETE FROM findings WHERE run_id=$1`, r1)
	var st, note string
	if err := pool.QueryRow(ctx, `SELECT triage_status, triage_note FROM findings_triaged WHERE rule_title='Suspicious'`).Scan(&st, &note); err != nil {
		t.Fatal(err)
	}
	if st != "true_positive" || note != "confirmé" {
		t.Fatalf("triage lost after re-run: %s %q", st, note)
	}
	if st := mustInt(t, pool, `SELECT count(*) FROM findings_triaged WHERE rule_title='Noisy' AND triage_status='suppressed'`); st != 1 {
		t.Fatalf("suppression not applied: %d", st)
	}

	// IOC engine: boundaries, case scope, findings of other engines.
	dir := t.TempDir()
	s := &Service{DB: pool, Q: jobs.New(pool), Root: dir}
	for _, c := range []int64{c1, c2, c3} {
		_ = os.MkdirAll(s.FilesDir(c), 0o755)
	}
	mustExec(t, pool, `INSERT INTO iocs (case_id, type, value, created_by) VALUES ($1,'ip','10.1.2.3',$2)`, caseID, uid)
	n, err := s.HuntIOCs(ctx, &caseID)
	if err != nil || n != 2 {
		t.Fatalf("HuntIOCs = %d, %v", n, err)
	}
	runPending := func() {
		rows, _ := pool.Query(ctx, `SELECT id FROM analysis_runs WHERE engine='ioc' AND status='queued'`)
		var ids []int64
		for rows.Next() {
			var id int64
			_ = rows.Scan(&id)
			ids = append(ids, id)
		}
		rows.Close()
		for _, id := range ids {
			p, _ := json.Marshal(RunPayload{RunID: id})
			if err := s.Run(ctx, p); err != nil {
				t.Fatal(err)
			}
		}
	}
	runPending()
	// c1: one event + one hayabusa finding (data contains the IP); c2: one event; c3: other case.
	for coll, want := range map[int64]int64{c1: 2, c2: 1, c3: 0} {
		if got := mustInt(t, pool, `SELECT count(*) FROM findings WHERE engine='ioc' AND collection_id=$1`, coll); got != want {
			t.Errorf("collection %d: %d IOC findings, want %d", coll, got, want)
		}
	}
	// Outdated() of the other engines needs the source registry: out of scope here.
	mustExec(t, pool, `UPDATE analysis_runs SET status='failed' WHERE engine<>'ioc'`)
	out, err := s.Outdated(ctx, c1)
	if err != nil || out[EngineIOC] {
		t.Fatalf("ioc should be up to date: %v %v", out, err)
	}
	// A new IOC makes the run outdated; a global IOC applies to every case.
	mustExec(t, pool, `INSERT INTO iocs (type, value) VALUES ('domain','evil.example.com')`)
	if out, _ := s.Outdated(ctx, c1); !out[EngineIOC] {
		t.Fatalf("ioc run should be outdated after a new IOC")
	}
	// Any other engine finishing chains the IOC engine.
	r3 := run(c3, EngineTimeline)
	mustExec(t, pool, `UPDATE analysis_runs SET status='running' WHERE id=$1`, r3)
	if err := s.finish(ctx, r3, c3, EngineTimeline, nil, nil, "", nil); err != nil {
		t.Fatal(err)
	}
	if got := mustInt(t, pool, `SELECT count(*) FROM analysis_runs WHERE collection_id=$1 AND engine='ioc' AND status='queued'`, c3); got != 1 {
		t.Fatalf("IOC engine not chained: %d", got)
	}
	// Re-running keeps the IOC finding triage (stable fingerprint).
	mustExec(t, pool, `INSERT INTO finding_triage (collection_id, fingerprint, status) SELECT collection_id, fingerprint, 'benign' FROM findings WHERE engine='ioc' AND collection_id=$1`, c2)
	if _, err := s.Start(ctx, c2, []string{EngineIOC}, nil); err != nil {
		t.Fatal(err)
	}
	runPending()
	if got := mustInt(t, pool, `SELECT count(*) FROM findings_triaged WHERE engine='ioc' AND collection_id=$1 AND triage_status='benign'`, c2); got != 1 {
		t.Fatalf("IOC triage lost after re-run: %d", got)
	}
}

// A Linux Velociraptor row with NUL characters used to fail the whole
// Timeline run: "invalid byte sequence for encoding UTF8: 0x00 (SQLSTATE 22021)".
func TestIntegrationNULBytes(t *testing.T) {
	pool := testDB(t)
	ctx := context.Background()
	mustExec(t, pool, `TRUNCATE cases, collections RESTART IDENTITY CASCADE`)
	caseID := mustInt(t, pool, `INSERT INTO cases (name) VALUES ('nul') RETURNING id`)
	coll := mustInt(t, pool, `INSERT INTO collections (case_id, name, original_filename, hostname, status) VALUES ($1,'l','l.zip','l','ready') RETURNING id`, caseID)
	run := mustInt(t, pool, `INSERT INTO analysis_runs (collection_id, engine, status) VALUES ($1,$2,'running') RETURNING id`, coll, EngineTimeline)

	dir := t.TempDir()
	line := `{"Pid":1,"CommandLine":"/bin/sh\u0000-c\u0000id","Name":"sh\u0000","Path":"C:\\u0000x"}`
	if err := os.WriteFile(dir+"/Linux.Sys.Pslist.json", []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	w := &eventWriter{ctx: ctx, db: pool, coll: coll, run: run}
	if _, err := indexJSONL(ctx, dir+"/Linux.Sys.Pslist.json", "Linux.Sys\x00.Pslist", w); err != nil {
		t.Fatal(err)
	}
	if err := w.flush(); err != nil {
		t.Fatalf("COPY: %v", err)
	}
	var art, msg, path string
	if err := pool.QueryRow(ctx, `SELECT artifact, message, data->>'Path' FROM events WHERE run_id=$1`, run).Scan(&art, &msg, &path); err != nil {
		t.Fatal(err)
	}
	if art != "Linux.Sys.Pslist" || !strings.Contains(msg, "/bin/sh-cid") || path != `C:\u0000x` {
		t.Fatalf("got %q %q %q", art, msg, path)
	}
	// The run log and error are text columns too.
	if err := (&Service{DB: pool}).finish(ctx, run, coll, EngineTimeline, nil, map[string]any{"a\x00": 1}, "log\x00"+strings.Repeat("é", 40000), errors.New("boom\x00")); err == nil {
		t.Fatal("finish must return the run error")
	}
	if n := mustInt(t, pool, `SELECT count(*) FROM analysis_runs WHERE id=$1 AND status='failed' AND error='boom'`, run); n != 1 {
		t.Fatal("run error not stored")
	}
}
