package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/cases"
	"github.com/hbriffaux/dfir-orc/backend/internal/casestest"
)

// What a case holds before it is deleted, and the progress of a deletion:
//
//	DFIRLAB_TEST_DB=postgres://postgres:test@127.0.0.1:55432/t go test ./internal/api -run IntegrationInventory -v
func TestIntegrationInventory(t *testing.T) {
	m := casestest.New(t)
	ctx := context.Background()
	hash, _ := auth.HashPassword("motdepasse-test")
	lea := casestest.User(t, m, "lea", hash, "lead")
	ana := casestest.User(t, m, "ana", hash, "analyst")
	leo := casestest.User(t, m, "leo", hash, "viewer")
	casestest.User(t, m, "zoe", hash, "lead") // a lead, but of no case here
	alpha, err := m.Create(ctx, "Alpha", "", lea)
	if err != nil {
		t.Fatal(err)
	}
	for id, role := range map[int64]string{ana: auth.RoleAnalyst, leo: auth.RoleViewer} {
		if err := m.AddMember(ctx, alpha.ID, id, role, nil); err != nil {
			t.Fatal(err)
		}
	}

	a1, a2 := casestest.Collection(t, m, alpha, "srv"), casestest.Collection(t, m, alpha, "poste")
	casestest.Exec(t, alpha.DB, `UPDATE collections SET size = CASE id WHEN $1 THEN 1000 ELSE 234 END`, a1)
	run := casestest.Int(t, alpha.DB, `INSERT INTO analysis_runs (collection_id, engine, status) VALUES ($1,'hayabusa','done') RETURNING id`, a1)
	casestest.Exec(t, alpha.DB, `INSERT INTO events (collection_id, run_id, artifact, message, data)
		SELECT $1, $2, 'evtx', 'événement ' || n, '{}' FROM generate_series(1, 7) n`, a1, run)
	casestest.Exec(t, alpha.DB, `INSERT INTO findings (collection_id, run_id, engine, severity, rule_title, rule_id, host, target, data) VALUES
		($1,$2,'yara','critical','Webshell','r1','srv','a.aspx','{}'), ($1,$2,'yara','high','PsExec','r2','srv','b','{}'), ($1,$2,'yara','low','Bruit','r3','srv','c','{}')`, a1, run)
	casestest.Exec(t, alpha.DB, `INSERT INTO finding_triage (collection_id, fingerprint, status) SELECT collection_id, fingerprint, 'benign' FROM findings WHERE rule_title <> 'Bruit'`)
	casestest.Exec(t, alpha.DB, `INSERT INTO iocs (id, shared, type, value) VALUES (1, false, 'ip', '203.0.113.47'), (2, true, 'domain', 'partage.example')`)
	casestest.Exec(t, alpha.DB, `INSERT INTO finding_suppressions (id, shared, engine, rule_title) VALUES (1, false, 'yara', 'Bruit')`)
	casestest.Item(t, m, alpha, cases.Collector, `INSERT INTO collectors (id, name, tool, os, arch) VALUES ($1,'Postes','orc','windows','x64')`)
	// 300 bytes in two files, one of them deep.
	deep := filepath.Join(alpha.FilesDir(a1), "C", "Windows")
	if err := os.MkdirAll(deep, 0o755); err != nil {
		t.Fatal(err)
	}
	for path, size := range map[string]int{filepath.Join(deep, "a.evtx"): 200, filepath.Join(alpha.Dir, "note"): 100} {
		if err := os.WriteFile(path, bytes.Repeat([]byte{1}, size), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// A job waits on a collection of the case, another on a collection of nobody.
	for _, id := range []int64{a2, 999999} {
		raw, _ := json.Marshal(map[string]any{"collection_id": id})
		casestest.Exec(t, m.DB, `INSERT INTO jobs (kind, payload, status) VALUES ('collection.ingest', $1, 'queued')`, raw)
	}

	srv := testServer(t, m)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	login := func(user string) func(path string, out any) int {
		jar, _ := cookiejar.New(nil)
		cl := &http.Client{Jar: jar}
		b, _ := json.Marshal(map[string]string{"username": user, "password": "motdepasse-test"})
		req, _ := http.NewRequest("POST", ts.URL+"/api/auth/login", bytes.NewReader(b))
		req.Header.Set(auth.CSRFHeader, "test")
		req.Header.Set("Content-Type", "application/json")
		if res, err := cl.Do(req); err != nil || res.StatusCode != 200 {
			t.Fatalf("login %s: %v", user, err)
		}
		return func(path string, out any) int {
			t.Helper()
			res, err := cl.Get(ts.URL + path)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			raw, _ := io.ReadAll(res.Body)
			if res.StatusCode < 300 {
				if err := json.Unmarshal(raw, out); err != nil {
					t.Fatalf("%s: %v in %s", path, err, raw)
				}
			}
			return res.StatusCode
		}
	}
	lead, analyst, viewer, other := login("lea"), login("ana"), login("leo"), login("zoe")
	inventory := "/api/cases/" + itoa(alpha.ID) + "/inventory"

	var got caseInventory
	if code := lead(inventory, &got); code != 200 {
		t.Fatalf("inventory = %d", code)
	}
	if got.DatabaseBytes < 1<<20 {
		t.Fatalf("a database is several megabytes, got %d", got.DatabaseBytes)
	}
	got.DatabaseBytes = 0
	want := caseInventory{Collections: 2, ArchiveBytes: 1234, Events: 7, Findings: 3, Triaged: 2, Suppressions: 1, IOCs: 1, Collectors: 1,
		Members: 3, Running: 1, DiskBytes: 300, DiskFiles: 2}
	if got != want {
		t.Fatalf("inventory\n got %+v\nwant %+v", got, want)
	}
	// Only who may delete the case reads what deleting it would erase.
	if code := analyst(inventory, &got); code != http.StatusForbidden {
		t.Fatalf("an analyst cannot delete the case: %d", code)
	}
	if code := other(inventory, &got); code != http.StatusForbidden && code != http.StatusNotFound {
		t.Fatalf("a lead of another case: %d", code)
	}

	// ---- one deletion: for who asked for it, and for who may follow them all
	del := func(kind, status string, target, by int64, errText string) int64 {
		return casestest.Int(t, m.DB, `INSERT INTO deletions (kind, target_id, status, step, error, requested_by, requested_by_name, finished_at)
			VALUES ($1, $2, $3, CASE WHEN $3 = 'running' THEN 'effacement des données' ELSE '' END, $5, $4, 'x',
				CASE WHEN $3 = 'done' THEN now() END) RETURNING id`, kind, target, status, by, errText)
	}
	running := del("case", "running", 41, leo, "")
	failed := del("collection", "failed", 42, leo, "disque plein\ntrace")
	done := del("collector", "done", 43, lea, "")
	type deletion struct {
		ID     int64
		Kind   string
		Status string
		Step   string
	}
	var d deletion
	if code := viewer("/api/deletions/"+itoa(running), &d); code != 200 || d.ID != running || d.Kind != "case" || d.Step != "effacement des données" {
		t.Fatalf("who asked for a deletion follows it: %d %+v", code, d)
	}
	if code := viewer("/api/deletions/"+itoa(done), &d); code != http.StatusNotFound {
		t.Fatalf("a reader does not follow the deletion of somebody else: %d", code)
	}
	if code := analyst("/api/deletions/"+itoa(done), &d); code != 200 || d.Status != "done" {
		t.Fatalf("an analyst may follow every deletion: %d %+v", code, d)
	}
	if code := analyst("/api/deletions/999999", &d); code != http.StatusNotFound {
		t.Fatalf("unknown deletion: %d", code)
	}

	// ---- activity: a deletion that failed waits, the others run or are done
	type item struct {
		Kind       string
		Status     string
		DeletionID int64 `json:"deletion_id"`
		TargetID   int64 `json:"target_id"`
		Error      string
	}
	type activity struct{ Waiting, Running, Done []item }
	pick := func(l []item) (out []item) {
		for _, i := range l {
			if i.DeletionID != 0 {
				out = append(out, i)
			}
		}
		return out
	}
	var a activity
	viewer("/api/activity", &a)
	if w := pick(a.Waiting); len(w) != 1 || w[0] != (item{"deletion.collection", "failed", failed, 42, "disque plein"}) {
		t.Fatalf("waiting: %+v", a.Waiting)
	}
	if r := pick(a.Running); len(r) != 1 || r[0] != (item{"deletion.case", "running", running, 41, ""}) {
		t.Fatalf("running: %+v", a.Running)
	}
	if len(pick(a.Done)) != 0 {
		t.Fatalf("the reader did not ask for the one that is done: %+v", a.Done)
	}
	lead("/api/activity", &a) // may follow them all
	if len(pick(a.Waiting)) != 1 || len(pick(a.Running)) != 1 || len(pick(a.Done)) != 1 || pick(a.Done)[0].DeletionID != done {
		t.Fatalf("lead: %+v", a)
	}
}
