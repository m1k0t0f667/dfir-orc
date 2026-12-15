package purge

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hbriffaux/dfir-orc/backend/internal/active"
	"github.com/hbriffaux/dfir-orc/backend/internal/db"
)

// Runs against a disposable database (its wal_recycle setting is changed):
//
//	DFIRLAB_TEST_DB=postgres://postgres:test@127.0.0.1:55432/t go test ./internal/purge -run Integration -v
func setup(t *testing.T) (*Service, *pgxpool.Pool) {
	url := os.Getenv("DFIRLAB_TEST_DB")
	if url == "" {
		t.Skip("set DFIRLAB_TEST_DB to run database tests")
	}
	ctx := context.Background()
	pool, err := db.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`TRUNCATE users, cases, collections, collectors, iocs, finding_suppressions, jobs, audit_log, deletions RESTART IDENTITY CASCADE`,
		`ALTER SYSTEM SET wal_recycle=off`, `ALTER SYSTEM SET min_wal_size='32MB'`, `SELECT pg_reload_conf()`,
	} {
		exec(t, pool, q)
	}
	time.Sleep(300 * time.Millisecond) // reload
	root := t.TempDir()
	t.Cleanup(func() { // fill leaves read-only directories
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, _ error) error {
			if d != nil && d.IsDir() {
				_ = os.Chmod(p, 0o700)
			}
			return nil
		})
	})
	return New(pool, active.New(), filepath.Join(root, "collections"), filepath.Join(root, "collectors"), 0), pool
}

func exec(t *testing.T, pool *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

func count(t *testing.T, pool *pgxpool.Pool, sql string, args ...any) (n int64) {
	t.Helper()
	if err := pool.QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return n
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
func fill(t *testing.T, s *Service, pool *pgxpool.Pool, m string) (caseID, coll, build int64) {
	caseID = count(t, pool, `INSERT INTO cases (name, description) VALUES ($1,$1) RETURNING id`, m+" dossier")
	coll = count(t, pool, `INSERT INTO collections (case_id, name, original_filename, hostname, status, sha256, size)
		VALUES ($1,$2,$2,$2,'ready','abc123',42) RETURNING id`, caseID, m)
	build = count(t, pool, `INSERT INTO collectors (case_id, name, tool, os, arch, options) VALUES ($1,$2,'uac','unix','any',jsonb_build_object('p',$2::text)) RETURNING id`, caseID, m)
	run := count(t, pool, `INSERT INTO analysis_runs (collection_id, engine, status, log) VALUES ($1,'timeline','done',$2) RETURNING id`, coll, m)
	for i := 0; i < 4; i++ {
		exec(t, pool, `INSERT INTO events (collection_id, run_id, ts, artifact, message, data)
			SELECT $1,$2,now(),'a',$3||' '||g, jsonb_build_object('k',$3||g) FROM generate_series(1,2500) g`, coll, run, m)
	}
	exec(t, pool, `INSERT INTO findings (collection_id, run_id, engine, severity, rule_title, host, target) VALUES ($1,$2,'yara','high','r',$3,$3)`, coll, run, m)
	exec(t, pool, `INSERT INTO finding_triage (collection_id, fingerprint, note) SELECT collection_id, fingerprint, $2 FROM findings WHERE collection_id=$1`, coll, m)
	ioc := count(t, pool, `INSERT INTO iocs (case_id, type, value) VALUES ($1,'string',$2) RETURNING id`, caseID, m)
	exec(t, pool, `INSERT INTO finding_suppressions (case_id, engine, rule_title, reason) VALUES ($1,'yara','r',$2)`, caseID, m)
	exec(t, pool, `INSERT INTO jobs (kind, payload, status, error) VALUES ('collection.ingest', jsonb_build_object('collection_id',$1::bigint),'failed',$3),
		('analysis.run', jsonb_build_object('run_id',$2::bigint),'failed',$3)`, coll, run, m)
	exec(t, pool, `INSERT INTO audit_log (action, target, details) VALUES
		('case.create', $1||' dossier', '{}'), ('case.report', $1, jsonb_build_object('id',$2::bigint)),
		('collection.upload', $1, jsonb_build_object('id',$3::bigint,'size',42)),
		('collection.unlock', '', jsonb_build_object('id',$3::bigint,'archives',$1::text)),
		('collector.create', $1, jsonb_build_object('id',$4::bigint)), ('collector.export_velociraptor', $1, '{}'),
		('ioc.create', $1, jsonb_build_object('id',$5::bigint,'case_id',$2::bigint)),
		('finding.triage', '', jsonb_build_object('rule',$1::text,'collection_id',$3::bigint))`, m, caseID, coll, build, ioc)
	for _, d := range []string{filepath.Join(s.CollectionsDir, itoa(coll), "files", "ro"), filepath.Join(s.CollectorsDir, itoa(build))} {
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
	s, pool := setup(t)
	ctx := context.Background()
	uid := count(t, pool, `INSERT INTO users (username, password_hash, role) VALUES ('chef','x','admin') RETURNING id`)
	a, collA, buildA := fill(t, s, pool, secret)
	b, collB, buildB := fill(t, s, pool, kept)
	// The seeded rows of the kept case, to compare afterwards.
	auditB := count(t, pool, `SELECT count(*) FROM audit_log WHERE target LIKE $1 OR details::text LIKE $1`, "%"+kept+"%")

	if _, err := s.Request(ctx, KindCase, a, "autre nom", uid, "chef"); err == nil || !strings.Contains(err.Error(), "ne correspond pas") {
		t.Fatalf("wrong name accepted: %v", err)
	}
	if n := count(t, pool, `SELECT count(*) FROM cases WHERE deleting_at IS NOT NULL`); n != 0 {
		t.Fatal("a refused request must not lock the case")
	}

	// Work in progress: it writes until it is cancelled.
	wctx, end := s.Active.Begin(ctx, active.Collection(collA))
	late := filepath.Join(s.CollectionsDir, itoa(collA), "late")
	go func() {
		defer end()
		<-wctx.Done()
		time.Sleep(100 * time.Millisecond)
		_ = os.MkdirAll(late, 0o755)
	}()

	d, err := s.Request(ctx, KindCase, a, " "+secret+" dossier ", uid, "chef")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Request(ctx, KindCase, a, secret+" dossier", uid, "chef"); err == nil {
		t.Fatal("second request accepted")
	}
	// Locked: nothing can be added any more.
	for _, q := range []string{
		`INSERT INTO collections (case_id, name, original_filename) VALUES ($1,'x','x')`,
		`INSERT INTO collectors (case_id, name, tool, os, arch) VALUES ($1,'x','uac','x','x')`,
		`UPDATE collections SET case_id=$1 WHERE case_id=` + itoa(b),
		`INSERT INTO analysis_runs (collection_id, engine) SELECT id, 'yara' FROM collections WHERE case_id=$1`,
	} {
		if _, err := pool.Exec(ctx, q, a); err == nil || !strings.Contains(err.Error(), "DL001") {
			t.Fatalf("%s: %v", q, err)
		}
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
	for _, p := range []string{filepath.Join(s.CollectionsDir, itoa(collA)), filepath.Join(s.CollectorsDir, itoa(buildA))} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("%s still there: %v", p, err)
		}
	}
	if n := count(t, pool, `SELECT count(*) FROM audit_log WHERE target LIKE $1 OR details::text LIKE $1`, "%"+secret+"%"); n != 0 {
		t.Fatalf("%d audit entries still name the case", n)
	}
	if n := count(t, pool, `SELECT count(*) FROM audit_log WHERE action='collection.upload' AND details->>'size'='42'`); n != 2 {
		t.Fatal("audit entries must stay, without names")
	}
	switch n := onDisk(t, pool, secret); n {
	case -1:
		t.Log("server files not readable: disk check skipped")
	case 0:
		t.Log("no copy left on disk (tables, statistics, WAL)")
	default:
		t.Fatalf("%d copies left in the files of PostgreSQL", n)
	}

	// The other case is untouched.
	if n := count(t, pool, `SELECT count(*) FROM events WHERE collection_id=$1`, collB); n != 10000 {
		t.Fatalf("other case: %d events", n)
	}
	if n := count(t, pool, `SELECT (SELECT count(*) FROM jobs)+(SELECT count(*) FROM iocs)+(SELECT count(*) FROM finding_triage)+(SELECT count(*) FROM cases)`); n != 5 {
		t.Fatalf("other case: %d rows", n)
	}
	if n := count(t, pool, `SELECT count(*) FROM audit_log WHERE target LIKE $1 OR details::text LIKE $1`, "%"+kept+"%"); n != auditB {
		t.Fatalf("other case: %d audit entries, want %d", n, auditB)
	}
	if _, err := os.Stat(filepath.Join(s.CollectorsDir, itoa(buildB), "f")); err != nil {
		t.Fatal(err)
	}
}

func TestIntegrationIncompleteThenRetry(t *testing.T) {
	s, pool := setup(t)
	ctx := context.Background()
	uid := count(t, pool, `INSERT INTO users (username, password_hash, role) VALUES ('ana','x','analyst') RETURNING id`)
	_, coll, build := fill(t, s, pool, secret)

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
	if _, err := os.Stat(filepath.Join(s.CollectionsDir, itoa(coll), "files")); err != nil {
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
	if n := count(t, pool, `SELECT (SELECT count(*) FROM cases)+(SELECT count(*) FROM collectors)`); n != 2 {
		t.Fatalf("case or collector lost: %d", n)
	}

	if _, err := s.Request(ctx, KindCollector, build, "", uid, "ana"); err != nil {
		t.Fatal(err)
	}
	_ = s.Drain(ctx)
	if n := count(t, pool, `SELECT count(*) FROM deletions WHERE status='done'`); n != 2 {
		t.Fatalf("%d deletions done", n)
	}

	// Directories without a row.
	orphan := filepath.Join(s.CollectionsDir, "999", "files")
	if err := os.MkdirAll(orphan, 0o755); err != nil {
		t.Fatal(err)
	}
	if l, err := s.Orphans(ctx); err != nil || len(l) != 1 || l[0] != "collections/999" {
		t.Fatalf("orphans %v %v", l, err)
	}
	if l, err := s.EraseOrphans(ctx); err != nil || len(l) != 1 {
		t.Fatalf("erase orphans %v %v", l, err)
	}
	if l, _ := s.Orphans(ctx); len(l) != 0 {
		t.Fatalf("orphans left %v", l)
	}
}

// Names are not unique: deleting an item must not blank the audit entries of
// another item of the same name.
func TestIntegrationAuditHomonyms(t *testing.T) {
	s, pool := setup(t)
	ctx := context.Background()
	uid := count(t, pool, `INSERT INTO users (username, password_hash, role) VALUES ('ana','x','analyst') RETURNING id`)
	caseID := count(t, pool, `INSERT INTO cases (name) VALUES ('homonyme') RETURNING id`)
	collector := func() int64 {
		id := count(t, pool, `INSERT INTO collectors (case_id, name, tool, os, arch) VALUES ($1,'homonyme','uac','unix','any') RETURNING id`, caseID)
		exec(t, pool, `INSERT INTO audit_log (action, target, details) VALUES ('collector.create','homonyme',jsonb_build_object('id',$1::bigint))`, id)
		return id
	}
	first, second := collector(), collector()
	exec(t, pool, `INSERT INTO audit_log (action, target, created_at) VALUES
		('case.create','homonyme',now()-interval '1 day'), ('case.create','homonyme',now()), ('collector.export_velociraptor','homonyme',now())`)
	named := func(action string) int64 {
		return count(t, pool, `SELECT count(*) FROM audit_log WHERE action=$1 AND target='homonyme'`, action)
	}
	run := func(kind string, id int64, name string) {
		t.Helper()
		d, err := s.Request(ctx, kind, id, name, uid, "ana")
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Drain(ctx); err != nil {
			t.Fatal(err)
		}
		if d, err = s.Get(ctx, d.ID); err != nil || d.Status != "done" {
			t.Fatalf("status %s %q, %v", d.Status, d.Error, err)
		}
	}

	run(KindCollector, first, "")
	if n := count(t, pool, `SELECT count(*) FROM audit_log WHERE target='homonyme' AND details->>'id'=$1::text`, itoa(second)); n != 1 {
		t.Fatal("entry of the other collector blanked")
	}
	if a, b, c := named("collector.create"), named("collector.export_velociraptor"), named("case.create"); a != 1 || b != 1 || c != 2 {
		t.Fatalf("after the collector: %d %d %d entries named, want 1 1 2", a, b, c)
	}

	// The whole case, by an administrator: the older case keeps its entry.
	run(KindCase, caseID, "homonyme")
	if a, b, c := named("collector.create"), named("collector.export_velociraptor"), named("case.create"); a != 0 || b != 0 || c != 1 {
		t.Fatalf("after the case: %d %d %d entries named, want 0 0 1", a, b, c)
	}
}
