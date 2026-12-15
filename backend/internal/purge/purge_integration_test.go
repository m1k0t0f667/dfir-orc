package purge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hbriffaux/dfir-orc/backend/internal/active"
	"github.com/hbriffaux/dfir-orc/backend/internal/cases"
	"github.com/hbriffaux/dfir-orc/backend/internal/casestest"
)

var exec, count = casestest.Exec, casestest.Int

func setup(t *testing.T) *Service {
	m := casestest.New(t)
	casestest.NoRecycle(t, m.DB)
	return New(m, active.New(), 0)
}

// onDisk counts marker in the files of the server, when they are readable
// (local PostgreSQL). It returns -1 otherwise.
func onDisk(t *testing.T, pool *pgxpool.Pool, marker string) int {
	var dir string
	if err := pool.QueryRow(context.Background(), `SELECT current_setting('data_directory')`).Scan(&dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadDir(filepath.Join(dir, "base")); err != nil {
		return -1
	}
	n := 0
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			b, _ := os.ReadFile(p)
			n += bytes.Count(b, []byte(marker))
		}
		return nil
	})
	return n
}

const secret, kept = "PREUVE_A_EFFACER", "PREUVE_CONSERVEE"

// fill creates a case with one collection, one collector and a trace of the
// marker everywhere the application writes one.
func fill(t *testing.T, s *Service, m string) (c *cases.Case, coll, build int64) {
	ctx := context.Background()
	c = casestest.Case(t, s.Cases, m+" dossier")
	pool := c.DB
	coll = casestest.Collection(t, s.Cases, c, m)
	build = casestest.Item(t, s.Cases, c, cases.Collector, `INSERT INTO collectors (id, name, tool, os, arch, options) VALUES ($1,$2,'uac','unix','any',jsonb_build_object('p',$2::text))`, m)
	run := count(t, pool, `INSERT INTO analysis_runs (collection_id, engine, status, log) VALUES ($1,'timeline','done',$2) RETURNING id`, coll, m)
	for i := 0; i < 4; i++ {
		exec(t, pool, `INSERT INTO events (collection_id, run_id, ts, artifact, message, data)
			SELECT $1,$2,now(),'a',$3||' '||g, jsonb_build_object('k',$3||g) FROM generate_series(1,2500) g`, coll, run, m)
	}
	exec(t, pool, `INSERT INTO findings (collection_id, run_id, engine, severity, rule_title, host, target) VALUES ($1,$2,'yara','high','r',$3,$3)`, coll, run, m)
	exec(t, pool, `INSERT INTO finding_triage (collection_id, fingerprint, note) SELECT collection_id, fingerprint, $2 FROM findings WHERE collection_id=$1`, coll, m)
	ioc := casestest.Item(t, s.Cases, c, cases.IOC, `INSERT INTO iocs (id, type, value) VALUES ($1,'string',$2)`, m)
	casestest.Item(t, s.Cases, c, cases.Suppression, `INSERT INTO finding_suppressions (id, engine, rule_title, reason) VALUES ($1,'yara','r',$2)`, m)
	exec(t, s.DB, `INSERT INTO jobs (kind, payload, status) VALUES ('collection.ingest', jsonb_build_object('collection_id',$1::bigint),'failed'),
		('analysis.run', jsonb_build_object('run_id',$2::bigint,'collection_id',$1::bigint),'failed')`, coll, run)
	for _, x := range []struct {
		action, target string
		details        map[string]any
	}{
		{"case.create", m + " dossier", map[string]any{"id": c.ID}}, {"case.report", m, map[string]any{"id": c.ID}},
		{"collection.upload", m, map[string]any{"id": coll, "size": 42}},
		{"collection.unlock", "", map[string]any{"id": coll, "archives": m}},
		{"collector.create", m, map[string]any{"id": build}}, {"ioc.create", m, map[string]any{"id": ioc}},
		{"finding.triage", "", map[string]any{"rule": m, "collection_id": coll}},
	} {
		s.Cases.Audit(ctx, c, x.action, x.target, x.details)
	}
	for _, d := range []string{filepath.Join(c.FilesDir(coll), "ro"), c.CollectorDir(build)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "f"), []byte(m), 0o400); err != nil {
			t.Fatal(err)
		}
		// Read-only directories exist in real archives.
		if err := os.Chmod(d, 0o500); err != nil {
			t.Fatal(err)
		}
	}
	return
}

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }

func TestIntegrationDeleteCase(t *testing.T) {
	s := setup(t)
	ctx := context.Background()
	uid := casestest.User(t, s.Cases, "chef", "x", "admin")
	a, collA, buildA := fill(t, s, secret)
	b, collB, buildB := fill(t, s, kept)
	named := `SELECT count(*) FROM audit_log WHERE target LIKE $1 OR details::text LIKE $1`
	// What happens in a case is detailed in that case only.
	if n, m := count(t, s.DB, named, "%PREUVE%"), count(t, b.DB, named, "%"+kept+"%"); n != 0 || m != 7 {
		t.Fatalf("audit: %d entries name evidence in the control database, %d in the case", n, m)
	}

	if _, err := s.Request(ctx, KindCase, a.ID, "autre nom", uid, "chef"); err == nil || !strings.Contains(err.Error(), "ne correspond pas") {
		t.Fatalf("wrong name accepted: %v", err)
	}
	if n := count(t, s.DB, `SELECT count(*) FROM cases WHERE deleting_at IS NOT NULL`); n != 0 {
		t.Fatal("a refused request must not lock the case")
	}

	// Work in progress: it writes until it is cancelled.
	wctx, end := s.Active.Begin(ctx, active.Collection(collA))
	late := filepath.Join(a.CollectionDir(collA), "late")
	go func() {
		defer end()
		<-wctx.Done()
		time.Sleep(100 * time.Millisecond)
		_ = os.MkdirAll(late, 0o755)
	}()

	d, err := s.Request(ctx, KindCase, a.ID, " "+secret+" dossier ", uid, "chef")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Request(ctx, KindCase, a.ID, secret+" dossier", uid, "chef"); err == nil {
		t.Fatal("second request accepted")
	}
	// Locked: it cannot be opened, and nothing can be added any more.
	if _, err := s.Cases.Open(ctx, a.ID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("case being deleted opened: %v", err)
	}
	if _, err := s.Cases.ForItem(ctx, cases.Collection, collA); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("collection of a case being deleted opened: %v", err)
	}
	if _, err := s.Cases.NewItem(ctx, cases.Collection, a.ID); err == nil || !strings.Contains(err.Error(), "DL001") {
		t.Fatalf("item added to a case being deleted: %v", err)
	}
	if _, err := s.DB.Exec(ctx, `UPDATE case_items SET case_id=$1 WHERE case_id=$2`, a.ID, b.ID); err == nil || !strings.Contains(err.Error(), "DL001") {
		t.Fatalf("item moved to a case being deleted: %v", err)
	}

	if err := s.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	if d, err = s.Get(ctx, d.ID); err != nil || d.Status != "done" {
		t.Fatalf("status %s %q, %v", d.Status, d.Error, err)
	}
	if d.Report.Collections[0].Events != 10000 || d.Report.Collections[0].SHA256 != "abc123" || d.Report.IOCs != 1 || d.Report.Findings != 1 {
		t.Fatalf("report %+v", d.Report)
	}
	if md := Certificate(d); strings.Contains(md, secret) || !strings.Contains(md, "terminée et vérifiée") || !strings.Contains(md, "abc123") {
		t.Fatalf("certificate:\n%s", md)
	}
	for _, p := range []string{a.Dir, a.CollectionDir(collA), a.CollectorDir(buildA)} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("%s still there: %v", p, err)
		}
	}
	if n := count(t, s.DB, `SELECT count(*) FROM pg_database WHERE datname=$1`, s.Cases.DatabaseName(a.UUID)); n != 0 {
		t.Fatal("the database of the case is still there")
	}
	if n := count(t, s.DB, `SELECT count(*) FROM audit_log WHERE action='collection.upload' AND details->>'size'='42'`); n != 2 {
		t.Fatal("audit entries must stay, without names")
	}
	switch n := onDisk(t, s.DB, secret); n {
	case -1:
		t.Log("server files not readable: disk check skipped")
	case 0:
		t.Log("no copy left on disk (tables, statistics, WAL)")
	default:
		t.Fatalf("%d copies left in the files of PostgreSQL", n)
	}

	// The other case is untouched.
	if n := count(t, b.DB, `SELECT count(*) FROM events WHERE collection_id=$1`, collB); n != 10000 {
		t.Fatalf("other case: %d events", n)
	}
	if n := count(t, s.DB, `SELECT (SELECT count(*) FROM jobs)+(SELECT count(*) FROM case_items)+(SELECT count(*) FROM cases)`); n != 7 {
		t.Fatalf("other case: %d rows", n)
	}
	if n := count(t, b.DB, named, "%"+kept+"%"); n != 7 {
		t.Fatalf("other case: %d audit entries", n)
	}
	if _, err := os.Stat(filepath.Join(b.CollectorDir(buildB), "f")); err != nil {
		t.Fatal(err)
	}
	if l, err := s.Orphans(ctx); err != nil || len(l) != 0 {
		t.Fatalf("orphans %v %v", l, err)
	}
}

// The tables of the case become empty: ANALYZE alone would keep the values it
// had sampled in them.
func TestIntegrationDeleteLastCollection(t *testing.T) {
	s := setup(t)
	ctx := context.Background()
	uid := casestest.User(t, s.Cases, "ana", "x", "analyst")
	c := casestest.Case(t, s.Cases, "dossier")
	coll := casestest.Collection(t, s.Cases, c, secret)
	run := count(t, c.DB, `INSERT INTO analysis_runs (collection_id, engine, status) VALUES ($1,'yara','done') RETURNING id`, coll)
	exec(t, c.DB, `INSERT INTO findings (collection_id, run_id, engine, severity, rule_title, target)
		SELECT $1,$2,'yara','high','r',$3||' '||g FROM generate_series(1,100) g`, coll, run, secret)
	exec(t, c.DB, `ANALYZE`)
	sampled := `SELECT count(*) FROM pg_stats WHERE schemaname='public' AND histogram_bounds::text LIKE $1`
	if count(t, c.DB, sampled, "%"+secret+"%") == 0 {
		t.Fatal("nothing sampled: the test proves nothing")
	}
	d, err := s.Request(ctx, KindCollection, coll, "", uid, "ana")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	// Before any other query on the case: reading it may write the journal.
	if n := onDisk(t, s.DB, secret); n > 0 {
		t.Fatalf("%d copies left in the files of PostgreSQL", n)
	}
	if d, err = s.Get(ctx, d.ID); err != nil || d.Status != "done" {
		t.Fatalf("status %s %q, %v", d.Status, d.Error, err)
	}
	if n := count(t, c.DB, sampled, "%"+secret+"%"); n != 0 {
		t.Fatalf("%d columns still sampled", n)
	}
}

func TestIntegrationIncompleteThenRetry(t *testing.T) {
	s := setup(t)
	ctx := context.Background()
	uid := casestest.User(t, s.Cases, "ana", "x", "analyst")
	c, coll, build := fill(t, s, secret)
	pool := s.DB

	// Work that ignores its cancellation: the deletion must not claim success.
	s.StopTimeout = 100 * time.Millisecond
	_, end := s.Active.Begin(ctx, active.Collection(coll))
	d, err := s.Request(ctx, KindCollection, coll, "", uid, "ana")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	if d, _ = s.Get(ctx, d.ID); d.Status != "failed" || !strings.Contains(d.Error, "ne s'arrête pas") {
		t.Fatalf("status %s %q", d.Status, d.Error)
	}
	if _, err := os.Stat(c.FilesDir(coll)); err != nil {
		t.Fatal("files erased under running work")
	}
	end()

	// Storage that cannot be cleaned: reported, then replayed.
	exec(t, pool, `ALTER SYSTEM SET wal_recycle=on`)
	exec(t, pool, `SELECT pg_reload_conf()`)
	time.Sleep(300 * time.Millisecond)
	if _, err := s.Retry(ctx, d.ID); err != nil {
		t.Fatal(err)
	}
	_ = s.Drain(ctx)
	if d, _ = s.Get(ctx, d.ID); d.Status != "failed" || !strings.Contains(d.Error, "wal_recycle") {
		t.Fatalf("status %s %q", d.Status, d.Error)
	}
	if !strings.Contains(Certificate(d), "INCOMPLÈTE") {
		t.Fatal("certificate of an incomplete deletion must say so")
	}
	exec(t, pool, `ALTER SYSTEM SET wal_recycle=off`)
	exec(t, pool, `SELECT pg_reload_conf()`)
	time.Sleep(300 * time.Millisecond)
	if _, err := s.Retry(ctx, d.ID); err != nil {
		t.Fatal(err)
	}
	_ = s.Drain(ctx)
	if d, _ = s.Get(ctx, d.ID); d.Status != "done" || d.Report.Collections[0].Events != 10000 {
		t.Fatalf("status %s %q %+v", d.Status, d.Error, d.Report)
	}
	// Only the collection went away.
	if n := count(t, c.DB, `SELECT (SELECT count(*) FROM collections)*10+(SELECT count(*) FROM collectors)`); n != 1 {
		t.Fatalf("collections and collectors left: %d", n)
	}
	named := `SELECT count(*) FROM audit_log WHERE action LIKE $1 AND (target LIKE $2 OR details::text LIKE $2)`
	if a, b := count(t, c.DB, named, "coll%tion.%", "%"+secret+"%")+count(t, c.DB, named, "finding.%", "%"+secret+"%"), count(t, c.DB, named, "collector.%", "%"+secret+"%"); a != 0 || b != 1 {
		t.Fatalf("audit of the case: %d entries still name the collection, %d the collector", a, b)
	}
	if n := count(t, c.DB, `SELECT count(*) FROM audit_log WHERE action='collection.upload' AND details->>'size'='42'`); n != 1 {
		t.Fatal("audit entries must stay, without names")
	}

	if _, err := s.Request(ctx, KindCollector, build, "", uid, "ana"); err != nil {
		t.Fatal(err)
	}
	_ = s.Drain(ctx)
	if n := count(t, pool, `SELECT count(*) FROM deletions WHERE status='done'`); n != 2 {
		t.Fatalf("%d deletions done", n)
	}

	// Databases and directories without a case.
	for _, d := range []string{filepath.Join(s.Cases.Root, "inconnu", "files"), filepath.Join(filepath.Dir(s.Cases.Root), "collections", "999", "files")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	stray := s.Cases.DatabaseName("00000000-0000-0000-0000-000000000000")
	exec(t, pool, `CREATE DATABASE `+stray)
	want := "cases/inconnu collections/999 database/" + stray
	if l, err := s.Orphans(ctx); err != nil || strings.Join(l, " ") != want {
		t.Fatalf("orphans %v %v", l, err)
	}
	if l, err := s.EraseOrphans(ctx); err != nil || len(l) != 3 {
		t.Fatalf("erase orphans %v %v", l, err)
	}
	if l, _ := s.Orphans(ctx); len(l) != 0 {
		t.Fatalf("orphans left %v", l)
	}
}

// Names are not unique: deleting an item must not blank the audit entries of
// another item of the same name.
func TestIntegrationAuditHomonyms(t *testing.T) {
	s := setup(t)
	ctx := context.Background()
	uid := casestest.User(t, s.Cases, "ana", "x", "analyst")
	c := casestest.Case(t, s.Cases, "homonyme")
	collector := func() int64 {
		id := casestest.Item(t, s.Cases, c, cases.Collector, `INSERT INTO collectors (id, name, tool, os, arch) VALUES ($1,'homonyme','uac','unix','any')`)
		s.Cases.Audit(ctx, c, "collector.create", "homonyme", map[string]any{"id": id})
		return id
	}
	first, second := collector(), collector()
	if _, err := s.Request(ctx, KindCollector, first, "", uid, "ana"); err != nil {
		t.Fatal(err)
	}
	if err := s.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	var left string
	if err := c.DB.QueryRow(ctx, `SELECT string_agg(details->>'id', ',') FROM audit_log WHERE target='homonyme'`).Scan(&left); err != nil || left != itoa(second) {
		t.Fatalf("entries still named: %q, want only %d (%v)", left, second, err)
	}
}

// A case that cannot be opened any more can still be erased.
func TestIntegrationDeleteDamagedCase(t *testing.T) {
	s := setup(t)
	ctx := context.Background()
	uid := casestest.User(t, s.Cases, "chef", "x", "admin")
	c, _, _ := fill(t, s, secret)
	s.Cases.Close()
	exec(t, s.DB, `DROP DATABASE `+s.Cases.DatabaseName(c.UUID)+` WITH (FORCE)`)
	d, err := s.Request(ctx, KindCase, c.ID, c.Name, uid, "chef")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	if d, _ = s.Get(ctx, d.ID); d.Status != "done" {
		t.Fatalf("status %s %q", d.Status, d.Error)
	}
	if _, err := os.Lstat(c.Dir); !os.IsNotExist(err) {
		t.Fatal("directory still there")
	}
}
