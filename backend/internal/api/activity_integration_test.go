package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/cases"
	"github.com/hbriffaux/dfir-orc/backend/internal/casestest"
)

// The list of cases and the activity of a user:
//
//	DFIRLAB_TEST_DB=postgres://postgres:test@127.0.0.1:55432/t go test ./internal/api -run IntegrationActivity -v
func TestIntegrationActivity(t *testing.T) {
	m := casestest.New(t)
	ctx := context.Background()
	hash, _ := auth.HashPassword("motdepasse-test")
	casestest.User(t, m, "ana", hash, "analyst")
	casestest.User(t, m, "max", hash, "admin") // member of no case
	leo := casestest.User(t, m, "leo", hash, "viewer")
	zoe := casestest.User(t, m, "zoe", hash, "analyst")
	alpha := casestest.Case(t, m, "Alpha") // created by ana, its first member
	if err := m.AddMember(ctx, alpha.ID, leo, auth.RoleViewer, nil); err != nil {
		t.Fatal(err)
	}
	bravo, err := m.Create(ctx, "Bravo", "", zoe)
	if err != nil {
		t.Fatal(err)
	}

	// Alpha: two collections of one machine, one without a name, and one whose
	// protected archive waits for its password.
	a1, a2, a3 := casestest.Collection(t, m, alpha, "srv"), casestest.Collection(t, m, alpha, "SRV"), casestest.Collection(t, m, alpha, "sans-nom")
	casestest.Exec(t, alpha.DB, `UPDATE collections SET hostname='' WHERE id=$1`, a3)
	casestest.Exec(t, alpha.DB, `UPDATE collections SET meta='{"protected_archives":["GetThis_Protected.7z"]}' WHERE id=$1`, a2)
	run := casestest.Int(t, alpha.DB, `INSERT INTO analysis_runs (collection_id, engine, status) VALUES ($1,'hayabusa','running') RETURNING id`, a1)
	casestest.Exec(t, alpha.DB, `INSERT INTO findings (collection_id, run_id, engine, severity, rule_title, rule_id, host, target, data) VALUES
		($1,$2,'yara','critical','Webshell','r1','srv','a.aspx','{}'), ($1,$2,'yara','critical','Webshell','r1','srv','b.aspx','{}'),
		($1,$2,'hayabusa','high','PsExec','r2','srv','PSEXESVC','{}'), ($1,$2,'yara','low','Bruit','r3','srv','svc','{}'),
		($1,$2,'yara','high','Classée','r4','srv','x','{}')`, a1, run)
	casestest.Exec(t, alpha.DB, `INSERT INTO finding_triage (collection_id, fingerprint, status)
		SELECT collection_id, fingerprint, CASE rule_title WHEN 'PsExec' THEN 'in_progress' ELSE 'false_positive' END
		FROM findings WHERE rule_title IN ('PsExec','Classée')`)
	builder := casestest.Item(t, m, alpha, cases.Collector, `INSERT INTO collectors (id, name, tool, os, arch) VALUES ($1,'Postes Windows','orc','windows','x64')`)
	b1 := casestest.Collection(t, m, bravo, "poste-zoe")

	job := func(kind, status string, payload map[string]any, finished string) int64 {
		t.Helper()
		raw, _ := json.Marshal(payload)
		return casestest.Int(t, m.DB, `INSERT INTO jobs (kind, payload, status, error, started_at, finished_at)
			VALUES ($1, $2, $3, CASE WHEN $3 = 'failed' THEN E'moteur absent\ntrace' ELSE '' END,
				CASE WHEN $3 <> 'queued' THEN now() - interval '5 minutes' END, CASE WHEN $4 <> '' THEN now() - $4::interval END) RETURNING id`,
			kind, raw, status, finished)
	}
	queued := job("collection.ingest", "queued", map[string]any{"collection_id": a3}, "")
	running := job("analysis.run", "running", map[string]any{"run_id": run, "collection_id": a1}, "")
	old := job("analysis.run", "failed", map[string]any{"run_id": run, "collection_id": a1}, "2 days") // too old
	built := job("collector.build", "done", map[string]any{"collector_id": builder}, "3 minutes")
	foreign := job("analysis.run", "done", map[string]any{"run_id": 1, "collection_id": b1}, "2 minutes") // the case of somebody else
	gone := job("analysis.run", "done", map[string]any{"run_id": 1, "collection_id": 999999}, "1 minute") // deleted since
	sources := job("sources.update", "failed", map[string]any{"source_id": "sigma"}, "1 minute")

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
			if res.StatusCode >= 300 {
				t.Fatalf("%s = %d %s", path, res.StatusCode, raw)
			}
			if err := json.Unmarshal(raw, out); err != nil {
				t.Fatalf("%s: %v in %s", path, err, raw)
			}
			return res.StatusCode
		}
	}
	ana, viewer, other := login("ana"), login("leo"), login("zoe")

	// ---- the list of cases
	type row struct {
		ID            int64
		Name          string
		Critical      int
		High          int
		CriticalRules int `json:"critical_rules"`
		HighRules     int `json:"high_rules"`
		ToTriage      int `json:"to_triage"`
		Machines      int
		LastActivity  *time.Time `json:"last_activity"`
		Members       []string
	}
	var list []row
	ana("/api/cases", &list)
	if len(list) != 1 || list[0].Name != "Alpha" {
		t.Fatalf("ana sees %+v", list)
	}
	got := list[0]
	// Two findings of one critical rule; PsExec stays open, Classée is closed;
	// Webshell and Bruit have findings nobody looked at.
	if got.Critical != 2 || got.High != 1 || got.CriticalRules != 1 || got.HighRules != 1 || got.ToTriage != 2 {
		t.Fatalf("counters: %+v", got)
	}
	if got.Machines != 2 {
		t.Fatalf("machines: srv twice and one collection without a name, got %d", got.Machines)
	}
	if !reflect.DeepEqual(got.Members, []string{"ana", "leo"}) {
		t.Fatalf("members: %v", got.Members)
	}
	if got.LastActivity == nil || time.Since(*got.LastActivity) > time.Minute {
		t.Fatalf("last activity: %v", got.LastActivity)
	}
	var one row
	ana("/api/cases/"+itoa(alpha.ID), &one)
	if !reflect.DeepEqual(one, got) {
		t.Fatalf("one case %+v, in the list %+v", one, got)
	}
	// An audited action is an activity: the counters are read again.
	m.Audit(ctx, alpha, "case.update", "", nil)
	casestest.Exec(t, alpha.DB, `UPDATE audit_log SET created_at = now() - interval '1 hour'`)
	casestest.Exec(t, alpha.DB, `UPDATE collections SET created_at = now() - interval '2 hours'`)
	casestest.Exec(t, alpha.DB, `UPDATE analysis_runs SET created_at = now() - interval '3 hours'`)
	m.Touch(alpha.ID)
	ana("/api/cases", &list)
	if d := time.Since(*list[0].LastActivity); d < 59*time.Minute || d > 61*time.Minute {
		t.Fatalf("last activity should be the last audit entry, one hour ago: %v", d)
	}
	m.Audit(ctx, alpha, "case.export", "", nil)
	ana("/api/cases", &list)
	if time.Since(*list[0].LastActivity) > time.Minute {
		t.Fatalf("an audited action must refresh the last activity: %v", list[0].LastActivity)
	}
	// An empty case has neither.
	var theirs []row
	other("/api/cases", &theirs)
	if len(theirs) != 1 || theirs[0].Name != "Bravo" || theirs[0].ToTriage != 0 || theirs[0].Machines != 1 || !reflect.DeepEqual(theirs[0].Members, []string{"zoe"}) {
		t.Fatalf("zoe sees %+v", theirs)
	}

	// ---- activity
	type item struct {
		Kind         string
		Status       string
		JobID        int64  `json:"job_id"`
		CaseID       int64  `json:"case_id"`
		CaseName     string `json:"case_name"`
		CollectionID int64  `json:"collection_id"`
		Collection   string
		Hostname     string
		Collector    string
		Engine       string
		Source       string
		Archives     []string
		Error        string
	}
	type activity struct{ Waiting, Running, Done []item }
	ids := func(l []item) (out []int64) {
		for _, i := range l {
			out = append(out, i.JobID)
		}
		return out
	}
	var a activity
	ana("/api/activity", &a)
	if len(a.Waiting) != 1 || a.Waiting[0].Kind != "collection.protected" || a.Waiting[0].CollectionID != a2 || a.Waiting[0].CaseName != "Alpha" ||
		!reflect.DeepEqual(a.Waiting[0].Archives, []string{"GetThis_Protected.7z"}) {
		t.Fatalf("waiting: %+v", a.Waiting)
	}
	// What runs comes before what waits its turn.
	if !reflect.DeepEqual(ids(a.Running), []int64{running, queued}) {
		t.Fatalf("running: %+v", a.Running)
	}
	if r := a.Running[0]; r.Engine != "hayabusa" || r.Collection != "srv" || r.Hostname != "srv" || r.CaseID != alpha.ID || r.CaseName != "Alpha" {
		t.Fatalf("a run names its engine, its collection and its case: %+v", r)
	}
	if q := a.Running[1]; q.Collection != "sans-nom" || q.Status != "queued" {
		t.Fatalf("queued: %+v", q)
	}
	// The newest first; neither the old one, nor the one of Bravo, nor the one of a deleted collection.
	if !reflect.DeepEqual(ids(a.Done), []int64{sources, built}) {
		t.Fatalf("done: %+v", a.Done)
	}
	if s := a.Done[0]; s.Source != "sigma" || s.Status != "failed" || s.Error != "moteur absent" || s.CaseID != 0 {
		t.Fatalf("a job of the platform, with the first line of its error: %+v", s)
	}
	if b := a.Done[1]; b.Collector != "Postes Windows" || b.CaseName != "Alpha" {
		t.Fatalf("built collector: %+v", b)
	}

	// A reader cannot give a password: nothing waits for them. The rest is the same.
	var v activity
	viewer("/api/activity", &v)
	if len(v.Waiting) != 0 || !reflect.DeepEqual(ids(v.Running), ids(a.Running)) || !reflect.DeepEqual(ids(v.Done), ids(a.Done)) {
		t.Fatalf("viewer: %+v", v)
	}
	// Somebody of another case sees nothing of this one.
	var z activity
	other("/api/activity", &z)
	if len(z.Waiting) != 0 || len(z.Running) != 0 || len(z.Done) != 2 || z.Done[0].JobID != sources || z.Done[1].Collection != "poste-zoe" || z.Done[1].CaseName != "Bravo" {
		t.Fatalf("zoe: %+v", z)
	}

	// ---- every job: those of a case are for its members
	type jobRow struct {
		ID    int64
		Error string
	}
	jobIDs := func(l []jobRow) (out []int64) {
		for _, j := range l {
			out = append(out, j.ID)
		}
		return out
	}
	var js []jobRow
	ana("/api/jobs", &js)
	if !reflect.DeepEqual(jobIDs(js), []int64{sources, built, old, running, queued}) {
		t.Fatalf("ana reads the jobs of Alpha and of the platform, newest first: %+v", js)
	}
	if js[2].Error != "moteur absent\ntrace" {
		t.Fatalf("a member reads the error: %q", js[2].Error)
	}
	other("/api/jobs", &js)
	if !reflect.DeepEqual(jobIDs(js), []int64{sources, foreign}) {
		t.Fatalf("zoe reads the jobs of Bravo and of the platform: %+v", js)
	}
	// Who may see every case knows a job exists, not what its error says.
	login("max")("/api/jobs", &js)
	if !reflect.DeepEqual(jobIDs(js), []int64{sources, gone, foreign, built, old, running, queued}) {
		t.Fatalf("an administrator sees every job: %+v", js)
	}
	if js[4].Error != "" || js[0].Error == "" {
		t.Fatalf("outside the case, no error text; the platform's stays: %+v", js)
	}

	// Once unlocked, the archive no longer waits.
	casestest.Exec(t, alpha.DB, `UPDATE collections SET meta='{"unlocked_archives":["GetThis_Protected.7z"]}' WHERE id=$1`, a2)
	m.Touch(alpha.ID)
	ana("/api/activity", &a)
	if len(a.Waiting) != 0 {
		t.Fatalf("still waiting: %+v", a.Waiting)
	}
}
