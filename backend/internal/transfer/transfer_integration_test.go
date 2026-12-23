package transfer

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hbriffaux/dfir-orc/backend/internal/active"
	"github.com/hbriffaux/dfir-orc/backend/internal/analysis"
	"github.com/hbriffaux/dfir-orc/backend/internal/cases"
	"github.com/hbriffaux/dfir-orc/backend/internal/casestest"
	"github.com/hbriffaux/dfir-orc/backend/internal/db"
	"github.com/hbriffaux/dfir-orc/backend/internal/jobs"
	"github.com/hbriffaux/dfir-orc/backend/internal/purge"
)

var exec, count = casestest.Exec, casestest.Int

// onDisk counts marker in the files of database oid, and in the WAL. It
// returns -1 when the files of the server are not readable.
func onDisk(t *testing.T, pool *pgxpool.Pool, marker string) int {
	var dir, oid string
	if err := pool.QueryRow(context.Background(), `SELECT current_setting('data_directory'), (SELECT oid::text FROM pg_database WHERE datname=current_database())`).
		Scan(&dir, &oid); err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadDir(filepath.Join(dir, "base", oid)); err != nil {
		return -1
	}
	n := 0
	for _, d := range []string{filepath.Join(dir, "base", oid), filepath.Join(dir, "pg_wal")} {
		_ = filepath.WalkDir(d, func(p string, e fs.DirEntry, err error) error {
			if err == nil && e.Type().IsRegular() {
				b, _ := os.ReadFile(p)
				if c := bytes.Count(b, []byte(marker)); c > 0 {
					n += c
					t.Logf("%d copies in %s", c, p)
				}
			}
			return nil
		})
	}
	return n
}

// old builds a control database as version 008 left it.
func old(t *testing.T) *pgxpool.Pool {
	pool := casestest.Empty(t)
	exec(t, pool, `CREATE TABLE schema_migrations (version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`)
	names, err := filepath.Glob("../db/migrations/00[1-8]_*.sql")
	if err != nil || len(names) != 8 {
		t.Fatalf("migrations 001 to 008: %v %v", names, err)
	}
	for _, n := range names {
		b, err := os.ReadFile(n)
		if err != nil {
			t.Fatal(err)
		}
		exec(t, pool, string(b))
		exec(t, pool, `INSERT INTO schema_migrations (version) VALUES ($1)`, "migrations/"+filepath.Base(n))
	}
	return pool
}

func TestIntegrationConversion(t *testing.T) {
	ctx := context.Background()
	pool := old(t)
	casestest.NoRecycle(t, pool)
	uid := count(t, pool, `INSERT INTO users (username, password_hash, role) VALUES ('ana','x','analyst') RETURNING id`)

	// Two cases, a collection without case, and everything that follows.
	const mark = "PREUVE_ANCIENNE"
	fill := func(caseID any, name string) int64 {
		coll := count(t, pool, `INSERT INTO collections (case_id, name, original_filename, hostname, status, uploaded_by) VALUES ($1,$2,'a.zip',$2,'ready',$3) RETURNING id`, caseID, name, uid)
		run := count(t, pool, `INSERT INTO analysis_runs (collection_id, engine, status) VALUES ($1,'timeline','done') RETURNING id`, coll)
		exec(t, pool, `INSERT INTO events (collection_id, run_id, ts, artifact, message, data)
			SELECT $1,$2,now(),'a',$3||' '||g, jsonb_build_object('k',$3) FROM generate_series(1,3000) g`, coll, run, mark+" "+name)
		exec(t, pool, `INSERT INTO findings (collection_id, run_id, engine, severity, rule_title, host, target) VALUES ($1,$2,'yara','high','r',$3,$3)`, coll, run, name)
		exec(t, pool, `INSERT INTO finding_triage (collection_id, fingerprint, status, note, updated_by) SELECT collection_id, fingerprint, 'true_positive', $2, $3 FROM findings WHERE collection_id=$1`, coll, "note "+name, uid)
		exec(t, pool, `INSERT INTO audit_log (user_id, action, target, details) VALUES ($1,'collection.upload',$2,jsonb_build_object('id',$3::bigint,'size',7))`, uid, mark+" "+name, coll)
		return coll
	}
	a := count(t, pool, `INSERT INTO cases (name, created_by) VALUES ('A',$1) RETURNING id`, uid)
	b := count(t, pool, `INSERT INTO cases (name, created_by) VALUES ('B',$1) RETURNING id`, uid)
	a1, b1, alone := fill(a, "a1"), fill(b, "b1"), fill(nil, "seule")
	build := count(t, pool, `INSERT INTO collectors (case_id, name, tool, os, arch, status) VALUES ($1,'k','uac','unix','any','queued') RETURNING id`, a)
	exec(t, pool, `INSERT INTO iocs (case_id, type, value) VALUES ($1,'string',$2), (NULL,'domain','global.example.org')`, a, mark)
	exec(t, pool, `INSERT INTO finding_suppressions (case_id, engine, rule_title, reason) VALUES ($1,'yara','bruit','propre'), (NULL,'yara','partout','global')`, b)
	// One run still has its job, the other lost it.
	live := count(t, pool, `INSERT INTO analysis_runs (collection_id, engine, status) VALUES ($1,'yara','queued') RETURNING id`, a1)
	exec(t, pool, `INSERT INTO analysis_runs (collection_id, engine, status) VALUES ($1,'weblogs','running')`, a1)
	exec(t, pool, `INSERT INTO jobs (kind, payload, status, error) VALUES ('analysis.run', jsonb_build_object('run_id',$1::bigint),'queued',''),
		('collection.ingest', jsonb_build_object('collection_id',$2::bigint),'failed',$3)`, live, b1, mark)
	// A deletion requested before the update.
	gone := fill(b, "partie")
	exec(t, pool, `UPDATE collections SET deleting_at=now() WHERE id=$1`, gone)
	exec(t, pool, `INSERT INTO deletions (kind, target_id, collection_ids, collector_ids, requested_by, requested_by_name) VALUES ('collection',$1,ARRAY[$1::bigint],'{}',$2,'ana')`, gone, uid)

	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	m := casestest.Manager(t, pool)
	data := filepath.Dir(m.Root)
	for _, p := range []string{"collections/" + itoa(a1), "collections/" + itoa(b1), "collections/" + itoa(alone), "collections/" + itoa(gone), "collectors/" + itoa(build)} {
		if err := os.MkdirAll(filepath.Join(data, p, "files"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(data, p, "files", "f"), []byte(p), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.Open(ctx, a); err != cases.ErrConverting {
		t.Fatalf("case opened before its conversion: %v", err)
	}

	// The first attempt fails on B only: something is in the way of its files.
	var uuidB string
	if err := pool.QueryRow(ctx, `SELECT uuid::text FROM cases WHERE id=$1`, b).Scan(&uuidB); err != nil {
		t.Fatal(err)
	}
	block := (&cases.Case{Dir: m.Dir(uuidB)}).CollectionDir(b1)
	if err := os.MkdirAll(block, 0o755); err != nil {
		t.Fatal(err)
	}
	conv := &Conversion{Cases: m}
	if err := conv.Run(ctx); err == nil {
		t.Fatal("conversion should have failed for B")
	}
	if _, err := m.Open(ctx, a); err != nil {
		t.Fatalf("A must be ready: %v", err)
	}
	if _, err := m.Open(ctx, b); err == nil || !strings.Contains(err.Error(), "existe déjà") {
		t.Fatalf("B must say why: %v", err)
	}
	del := purge.New(m, active.New(), 0)
	if _, err := del.Request(ctx, purge.KindCase, b, "B", uid, "ana"); err == nil {
		t.Fatal("a case not converted yet must not be deletable")
	}
	if n := count(t, pool, `SELECT count(*) FROM legacy.events`); n != 12000 {
		t.Fatalf("former tables must stay until the end: %d events", n)
	}

	// Next start.
	if err := os.Remove(block); err != nil {
		t.Fatal(err)
	}
	if err := conv.Run(ctx); err != nil {
		t.Fatal(err)
	}
	// Nothing about the evidence in the control database, nor on its disk. Checked
	// first: writing in a case puts its pages in the WAL, shared by all.
	if n := onDisk(t, pool, mark); n > 0 {
		t.Fatalf("%d copies left in the control database", n)
	} else if n < 0 {
		t.Log("server files not readable: disk check skipped")
	}
	if n := count(t, pool, `SELECT count(*) FROM cases WHERE state='ready' AND state_error=''`); n != 3 {
		t.Fatalf("%d cases ready", n)
	}
	if n := count(t, pool, `SELECT count(*) FROM pg_namespace WHERE nspname='legacy'`); n != 0 {
		t.Fatal("former tables still there")
	}
	ca, err := m.Open(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	cb, _ := m.Open(ctx, b)
	cu, err := m.ForItem(ctx, cases.Collection, alone)
	if err != nil || cu.Name != "À classer" {
		t.Fatalf("collection without case: %v %v", cu, err)
	}
	for _, x := range []struct {
		c    *cases.Case
		coll int64
		name string
		n    int64
	}{{ca, a1, "a1", 3000}, {cb, b1, "b1", 6000}, {cu, alone, "seule", 3000}} {
		if n := count(t, x.c.DB, `SELECT count(*) FROM events`); n != x.n {
			t.Fatalf("%s: %d events, want %d", x.name, n, x.n)
		}
		if n := count(t, x.c.DB, `SELECT count(*) FROM findings_triaged WHERE collection_id=$1 AND triage_status='true_positive' AND triage_note=$2 AND triage_updated_by='ana'`,
			x.coll, "note "+x.name); n != 1 {
			t.Fatalf("%s: triage lost", x.name)
		}
		if n := count(t, x.c.DB, `SELECT count(*) FROM audit_log WHERE target=$1`, mark+" "+x.name); n != 1 {
			t.Fatalf("%s: %d detailed audit entries", x.name, n)
		}
		if b, err := os.ReadFile(filepath.Join(x.c.FilesDir(x.coll), "f")); err != nil || string(b) != "collections/"+itoa(x.coll) {
			t.Fatalf("%s: files %q %v", x.name, b, err)
		}
		if n := count(t, x.c.DB, `SELECT count(*) FROM pg_indexes WHERE schemaname='public' AND tablename IN ('events','findings')`); n != 10 {
			t.Fatalf("%s: %d indexes", x.name, n)
		}
		// Sequences continue after the copied rows.
		exec(t, x.c.DB, `WITH r AS (INSERT INTO analysis_runs (collection_id, engine, status) VALUES ($1,'memory','done') RETURNING id)
			INSERT INTO events (collection_id, run_id, artifact, message, data) SELECT $1, id, 'a', 'm', '{}' FROM r`, x.coll)
	}
	if n := count(t, ca.DB, `SELECT (SELECT count(*) FROM iocs WHERE shared)*10 + (SELECT count(*) FROM iocs WHERE NOT shared)`); n != 11 {
		t.Fatalf("IOCs of A: %d", n)
	}
	if n := count(t, cb.DB, `SELECT (SELECT count(*) FROM finding_suppressions WHERE shared)*10 + (SELECT count(*) FROM finding_suppressions WHERE NOT shared)`); n != 11 {
		t.Fatalf("suppressions of B: %d", n)
	}
	if n := count(t, ca.DB, `SELECT count(*) FROM analysis_runs WHERE id=$1 AND status='queued'`, live); n != 1 {
		t.Fatal("waiting run lost")
	}
	if n := count(t, ca.DB, `SELECT (SELECT count(*) FROM analysis_runs WHERE engine='weblogs' AND status='failed') + (SELECT count(*) FROM collectors WHERE status='failed')`); n != 2 {
		t.Fatal("work without a job must be marked failed")
	}
	if n := count(t, pool, `SELECT count(*) FROM jobs WHERE payload->>'collection_id'=$1 AND kind='analysis.run'`, itoa(a1)); n != 1 {
		t.Fatal("job without its collection")
	}

	// The deletion requested before the update ends.
	if err := del.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	if l, err := del.List(ctx, 10); err != nil || l[0].Status != "done" || l[0].Report.Collections[0].Events != 3000 {
		t.Fatalf("pending deletion: %+v %v", l, err)
	}
	if n := count(t, cb.DB, `SELECT count(*) FROM collections`); n != 1 {
		t.Fatalf("B: %d collections", n)
	}
	if l, err := del.Orphans(ctx); err != nil || len(l) != 0 {
		t.Fatalf("orphans %v %v", l, err)
	}
	if err := conv.Run(ctx); err != nil {
		t.Fatalf("nothing left to convert: %v", err)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func TestIntegrationMove(t *testing.T) {
	ctx := context.Background()
	m := casestest.New(t)
	casestest.NoRecycle(t, m.DB)
	q := jobs.New(m.DB)
	an := &analysis.Service{DB: m.DB, Cases: m, Q: q, Active: active.New()}
	mv := &Mover{Cases: m, Analysis: an, Q: q, Active: an.Active}
	del := purge.New(m, an.Active, 0)
	a, b := casestest.Case(t, m, "A"), casestest.Case(t, m, "B")

	const mark = "PREUVE_DEPLACEE"
	fill := func(c *cases.Case, name string) int64 {
		id := casestest.Collection(t, m, c, name)
		run := count(t, c.DB, `INSERT INTO analysis_runs (collection_id, engine, status) VALUES ($1,'timeline','done') RETURNING id`, id)
		exec(t, c.DB, `INSERT INTO events (collection_id, run_id, ts, artifact, message, data) SELECT $1,$2,now(),'a',$3||g,'{}' FROM generate_series(1,2000) g`, id, run, name)
		exec(t, c.DB, `INSERT INTO findings (collection_id, run_id, engine, severity, rule_title, host, target) VALUES ($1,$2,'yara','high','r','h','t')`, id, run)
		exec(t, c.DB, `INSERT INTO finding_triage (collection_id, fingerprint, status, note) SELECT collection_id, fingerprint, 'benign', $2 FROM findings WHERE collection_id=$1`, id, name)
		m.Audit(ctx, c, "collection.upload", name, map[string]any{"id": id})
		if err := os.MkdirAll(c.FilesDir(id), 0o755); err != nil {
			t.Fatal(err)
		}
		// A file taken out of a memory image, and a first row so that the
		// numbers of the two cases differ.
		exec(t, c.DB, `INSERT INTO memory_extracts (collection_id, token, image, os, kind, pid, status) VALUES ($1,'jeton-'||$2,'mem.lime','linux','exe',412,'done')`, id, name)
		if err := os.MkdirAll(analysis.MemExtractDir(c, id, "jeton-"+name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(analysis.MemExtractDir(c, id, "jeton-"+name), "pid.412.dmp"), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(c.FilesDir(id), "f"), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
		return id
	}
	moved, stays, other := fill(a, mark), fill(a, "reste"), fill(b, "deja-la")
	casestest.Item(t, m, b, cases.IOC, `INSERT INTO iocs (id, type, value) VALUES ($1,'string','DEPLACEE')`)
	job := func() json.RawMessage {
		t.Helper()
		var p json.RawMessage
		if err := m.DB.QueryRow(ctx, `UPDATE jobs SET status='running' WHERE id=(SELECT max(id) FROM jobs WHERE kind='collection.move') RETURNING payload`).Scan(&p); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// Refused while an analysis is waiting.
	exec(t, a.DB, `INSERT INTO analysis_runs (collection_id, engine) VALUES ($1,'yara')`, moved)
	if err := mv.Request(ctx, a, moved, b.ID); err == nil {
		t.Fatal("move accepted during an analysis")
	}
	exec(t, a.DB, `DELETE FROM analysis_runs WHERE status='queued'`)
	// Refused while files are being taken out of its memory image.
	exec(t, a.DB, `UPDATE memory_extracts SET status='running' WHERE collection_id=$1`, moved)
	if err := mv.Request(ctx, a, moved, b.ID); err == nil {
		t.Fatal("move accepted during an extraction from memory")
	}
	exec(t, a.DB, `UPDATE memory_extracts SET status='done' WHERE collection_id=$1`, moved)
	if err := mv.Request(ctx, a, moved, b.ID); err != nil {
		t.Fatal(err)
	}
	for _, sql := range []string{`INSERT INTO analysis_runs (collection_id, engine) VALUES ($1,'yara')`, `UPDATE finding_triage SET note='x' WHERE collection_id=$1`,
		`INSERT INTO memory_extracts (collection_id, token, image, os, kind, pid) VALUES ($1,'pendant','mem.lime','linux','exe',1)`} {
		if _, err := a.DB.Exec(ctx, sql, moved); err == nil || !strings.Contains(err.Error(), "DL001") {
			t.Fatalf("%s accepted during a move: %v", sql, err)
		}
	}
	// Neither the collection nor the two cases can be deleted meanwhile.
	uid := count(t, m.DB, `SELECT min(id) FROM users`)
	for _, x := range []struct {
		kind string
		id   int64
		name string
	}{{purge.KindCollection, moved, ""}, {purge.KindCase, a.ID, "A"}, {purge.KindCase, b.ID, "B"}} {
		if _, err := del.Request(ctx, x.kind, x.id, x.name, uid, "test"); err == nil || !strings.Contains(err.Error(), "déplacement") {
			t.Fatalf("%s %d deleted during a move: %v", x.kind, x.id, err)
		}
	}

	p := job()
	if err := mv.Run(ctx, p); err != nil {
		t.Fatal(err)
	}
	// First: reading the other case may put its pages in the WAL (hint bits).
	if n := onDisk(t, a.DB, mark); n > 0 {
		t.Fatalf("%d copies left on the disk of the first case", n)
	}
	if c, err := m.ForItem(ctx, cases.Collection, moved); err != nil || c.ID != b.ID {
		t.Fatalf("collection in %v %v", c, err)
	}
	if n := count(t, b.DB, `SELECT count(*) FROM events e JOIN analysis_runs r ON r.id=e.run_id AND r.collection_id=e.collection_id WHERE e.collection_id=$1 AND message LIKE $2`, moved, mark+"%"); n != 2000 {
		t.Fatalf("%d events moved", n)
	}
	if n := count(t, b.DB, `SELECT count(*) FROM events WHERE collection_id=$1 AND message LIKE 'deja-la%'`, other); n != 2000 {
		t.Fatalf("other collection: %d events", n)
	}
	if n := count(t, b.DB, `SELECT count(*) FROM findings_triaged WHERE collection_id=$1 AND triage_status='benign' AND triage_note=$2`, moved, mark); n != 1 {
		t.Fatal("triage lost")
	}
	if n := count(t, b.DB, `SELECT count(*) FROM collections WHERE id=$1 AND status='ready'`, moved); n != 1 {
		t.Fatal("status not restored")
	}
	if x, err := os.ReadFile(filepath.Join(b.FilesDir(moved), "f")); err != nil || string(x) != mark {
		t.Fatalf("files %q %v", x, err)
	}
	if n := count(t, b.DB, `SELECT count(*) FROM memory_extracts WHERE collection_id=$1 AND token=$2 AND pid=412 AND status='done'`, moved, "jeton-"+mark); n != 1 {
		t.Fatalf("%d memory extractions moved", n)
	}
	if n := count(t, b.DB, `SELECT count(*) FROM memory_extracts`); n != 2 {
		t.Fatalf("%d memory extractions in the second case", n)
	}
	if x, err := os.ReadFile(filepath.Join(analysis.MemExtractDir(b, moved, "jeton-"+mark), "pid.412.dmp")); err != nil || string(x) != mark {
		t.Fatalf("extracted files %q %v", x, err)
	}
	if n := count(t, a.DB, `SELECT count(*) FROM memory_extracts WHERE collection_id=$1`, moved); n != 0 {
		t.Fatalf("%d memory extractions left in the first case", n)
	}
	if n := count(t, b.DB, `SELECT count(*) FROM analysis_runs WHERE collection_id=$1 AND engine='ioc' AND status='queued'`, moved); n != 1 {
		t.Fatal("IOCs of the new case not hunted")
	}
	// Nothing left in the first case, which keeps the rest.
	if n := count(t, a.DB, `SELECT count(*) FROM collections`); n != 1 {
		t.Fatalf("first case: %d collections", n)
	}
	if n := count(t, a.DB, `SELECT count(*) FROM events WHERE collection_id=$1`, stays); n != 2000 {
		t.Fatalf("first case: %d events", n)
	}
	if n, k := count(t, a.DB, `SELECT count(*) FROM audit_log WHERE target=$1`, mark), count(t, b.DB, `SELECT count(*) FROM audit_log WHERE target=$1`, mark); n != 0 || k != 1 {
		t.Fatalf("audit: %d left, %d moved", n, k)
	}
	// The job replayed after a crash changes nothing.
	exec(t, b.DB, `DELETE FROM analysis_runs WHERE status='queued'`)
	if err := mv.Run(ctx, p); err != nil {
		t.Fatal(err)
	}
	if n := count(t, b.DB, `SELECT count(*) FROM events`); n != 4000 {
		t.Fatalf("replay: %d events", n)
	}

	// A destination deleted meanwhile: the collection goes back to its case.
	exec(t, m.DB, `UPDATE jobs SET status='done'`)
	c := casestest.Case(t, m, "C")
	if err := mv.Request(ctx, a, stays, c.ID); err != nil {
		t.Fatal(err)
	}
	p = job()
	exec(t, m.DB, `UPDATE cases SET deleting_at=now() WHERE id=$1`, c.ID)
	if err := mv.Run(ctx, p); err == nil {
		t.Fatal("moved to a case being deleted")
	}
	if n := count(t, a.DB, `SELECT count(*) FROM collections WHERE id=$1 AND status='ready' AND error LIKE 'déplacement impossible%'`, stays); n != 1 {
		t.Fatal("collection not released")
	}
}

// Deleting in a case does not make the others wait.
func TestIntegrationOtherCasesKeepWorking(t *testing.T) {
	ctx := context.Background()
	m := casestest.New(t)
	a, b := casestest.Case(t, m, "A"), casestest.Case(t, m, "B")
	casestest.Collection(t, m, b, "x")
	tx, err := a.DB.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `LOCK TABLE collections, events, findings IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var n int
	if err := b.DB.QueryRow(qctx, `SELECT count(*) FROM collections`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("%d %v", n, err)
	}
}
