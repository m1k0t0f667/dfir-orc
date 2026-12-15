package analysis

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/hbriffaux/dfir-orc/backend/internal/cases"
	"github.com/hbriffaux/dfir-orc/backend/internal/casestest"
	"github.com/hbriffaux/dfir-orc/backend/internal/jobs"
)

var mustExec, mustInt = casestest.Exec, casestest.Int

func TestIntegrationTriageAndIOC(t *testing.T) {
	m := casestest.New(t)
	ctx := context.Background()
	uid := casestest.User(t, m, "ana", "x", "analyst")
	ca, other := casestest.Case(t, m, "CMNSMS"), casestest.Case(t, m, "autre")
	c1, c2, c3 := casestest.Collection(t, m, ca, "s92"), casestest.Collection(t, m, ca, "s75"), casestest.Collection(t, m, other, "x")
	of := map[int64]*cases.Case{c1: ca, c2: ca, c3: other}
	pool := ca.DB

	run := func(coll int64, engine string) int64 {
		return mustInt(t, of[coll].DB, `INSERT INTO analysis_runs (collection_id, engine, status) VALUES ($1,$2,'done') RETURNING id`, coll, engine)
	}
	ts := time.Date(2026, 11, 13, 14, 1, 25, 0, time.UTC)
	for _, c := range []int64{c1, c2, c3} {
		r := run(c, EngineWebLogs)
		for i, msg := range []string{"POST /93/model/x.php → 500 | client: 10.1.2.3", "GET / → 200 | client: 10.1.2.30", "client: 110.1.2.3"} {
			mustExec(t, of[c].DB, `INSERT INTO events (collection_id, run_id, ts, artifact, message, data) VALUES ($1,$2,$3,'WebLogs.Access',$4,'{}')`,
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
	casestest.Item(t, m, ca, cases.Suppression, `INSERT INTO finding_suppressions (id, engine, rule_title, reason) VALUES ($1,'hayabusa','Noisy','bruit connu')`)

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
	s := &Service{DB: m.DB, Cases: m, Q: jobs.New(m.DB)}
	for id, c := range of {
		_ = os.MkdirAll(c.FilesDir(id), 0o755)
	}
	casestest.Item(t, m, ca, cases.IOC, `INSERT INTO iocs (id, type, value, created_by) VALUES ($1,'ip','10.1.2.3',$2)`, uid)
	n, err := s.HuntIOCs(ctx, ca)
	if err != nil || n != 2 {
		t.Fatalf("HuntIOCs = %d, %v", n, err)
	}
	runPending := func() {
		rows, _ := m.DB.Query(ctx, `DELETE FROM jobs WHERE kind='analysis.run' RETURNING payload`)
		list, err := pgx.CollectRows(rows, pgx.RowTo[json.RawMessage])
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range list {
			if err := s.Run(ctx, p); err != nil {
				t.Fatal(err)
			}
		}
	}
	runPending()
	// c1: one event + one hayabusa finding (data contains the IP); c2: one event; c3: other case.
	for coll, want := range map[int64]int64{c1: 2, c2: 1, c3: 0} {
		if got := mustInt(t, of[coll].DB, `SELECT count(*) FROM findings WHERE engine='ioc' AND collection_id=$1`, coll); got != want {
			t.Errorf("collection %d: %d IOC findings, want %d", coll, got, want)
		}
	}
	// Outdated() of the other engines needs the source registry: out of scope here.
	mustExec(t, pool, `UPDATE analysis_runs SET status='failed' WHERE engine<>'ioc'`)
	out, err := s.Outdated(ctx, ca, c1)
	if err != nil || out[EngineIOC] {
		t.Fatalf("ioc should be up to date: %v %v", out, err)
	}
	// A new IOC makes the run outdated; a global IOC applies to every case,
	// which copies it the next time it is opened.
	mustExec(t, m.DB, `INSERT INTO iocs (type, value) VALUES ('domain','evil.example.com')`)
	if ca, err = m.Open(ctx, ca.ID); err != nil {
		t.Fatal(err)
	}
	if other, err = m.Open(ctx, other.ID); err != nil {
		t.Fatal(err)
	}
	if out, _ := s.Outdated(ctx, ca, c1); !out[EngineIOC] {
		t.Fatalf("ioc run should be outdated after a new IOC")
	}
	// Any other engine finishing chains the IOC engine.
	r3 := run(c3, EngineTimeline)
	mustExec(t, other.DB, `UPDATE analysis_runs SET status='running' WHERE id=$1`, r3)
	if err := s.finish(ctx, other, r3, c3, EngineTimeline, nil, nil, "", nil); err != nil {
		t.Fatal(err)
	}
	if got := mustInt(t, other.DB, `SELECT count(*) FROM analysis_runs WHERE collection_id=$1 AND engine='ioc' AND status='queued'`, c3); got != 1 {
		t.Fatalf("IOC engine not chained: %d", got)
	}
	// Re-running keeps the IOC finding triage (stable fingerprint).
	mustExec(t, pool, `INSERT INTO finding_triage (collection_id, fingerprint, status) SELECT collection_id, fingerprint, 'benign' FROM findings WHERE engine='ioc' AND collection_id=$1`, c2)
	if _, err := s.Start(ctx, ca, c2, []string{EngineIOC}, nil); err != nil {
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
	m := casestest.New(t)
	ctx := context.Background()
	c := casestest.Case(t, m, "nul")
	coll, pool := casestest.Collection(t, m, c, "l"), c.DB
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
	if err := (&Service{DB: m.DB, Cases: m}).finish(ctx, c, run, coll, EngineTimeline, nil, map[string]any{"a\x00": 1}, "log\x00"+strings.Repeat("é", 40000), errors.New("boom\x00")); err == nil {
		t.Fatal("finish must return the run error")
	}
	if n := mustInt(t, pool, `SELECT count(*) FROM analysis_runs WHERE id=$1 AND status='failed' AND error='boom'`, run); n != 1 {
		t.Fatal("run error not stored")
	}
}
