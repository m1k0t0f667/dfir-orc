package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/casestest"
)

// Triage of the findings a list shows, and taking a change back (ADR 0030):
//
//	DFIRLAB_TEST_DB=postgres://postgres:test@127.0.0.1:55432/t go test ./internal/api -run IntegrationTriageUndo -v
func TestIntegrationTriageUndo(t *testing.T) {
	m := casestest.New(t)
	hash, _ := auth.HashPassword("motdepasse-test")
	casestest.User(t, m, "ana", hash, "analyst")
	bobID := casestest.User(t, m, "bob", hash, "analyst")
	ca := casestest.Case(t, m, "Tri")
	base := time.Date(2026, 12, 3, 21, 0, 0, 0, time.UTC)
	var colls []int64
	for _, host := range []string{"h1", "h2"} {
		c := casestest.Collection(t, m, ca, host)
		colls = append(colls, c)
		run := casestest.Int(t, ca.DB, `INSERT INTO analysis_runs (collection_id, engine, status) VALUES ($1,'hayabusa','done') RETURNING id`, c)
		casestest.Exec(t, ca.DB, `INSERT INTO findings (collection_id, run_id, engine, ts, severity, rule_title, rule_id, host, target, data) VALUES
			($1,$2,'hayabusa',$3,'high','Webshell','r1',$5,'a.aspx','{}'),
			($1,$2,'hayabusa',$4,'high','Webshell','r1',$5,'b.aspx','{}'),
			($1,$2,'hayabusa',$3,'low','Noisy','r2',$5,'svc','{}')`, c, run, base, base.Add(time.Minute), host)
	}
	finding := func(coll int64, target string) int64 {
		t.Helper()
		return casestest.Int(t, ca.DB, `SELECT id FROM findings WHERE collection_id=$1 AND target=$2`, coll, target)
	}
	type triage struct{ Status, Note, Assignee string }
	state := func(id int64) (x triage) {
		t.Helper()
		if err := ca.DB.QueryRow(t.Context(), `SELECT triage_status, triage_note, assignee FROM findings_triaged WHERE id=$1`, id).Scan(&x.Status, &x.Note, &x.Assignee); err != nil {
			t.Fatal(err)
		}
		return x
	}
	rows := func() int64 { return casestest.Int(t, ca.DB, `SELECT count(*) FROM finding_triage`) }

	srv := testServer(t, m)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	login := func(user string) func(path string, body, out any) int {
		jar, _ := cookiejar.New(nil)
		cl := &http.Client{Jar: jar}
		call := func(path string, body, out any) int {
			t.Helper()
			b, _ := json.Marshal(body)
			req, _ := http.NewRequest("POST", ts.URL+path, bytes.NewReader(b))
			req.Header.Set(auth.CSRFHeader, "test")
			req.Header.Set("Content-Type", "application/json")
			res, err := cl.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			raw, _ := io.ReadAll(res.Body)
			if out != nil && res.StatusCode < 300 {
				if err := json.Unmarshal(raw, out); err != nil {
					t.Fatalf("%s = %d %s", path, res.StatusCode, raw)
				}
			}
			return res.StatusCode
		}
		if st := call("/api/auth/login", map[string]string{"username": user, "password": "motdepasse-test"}, nil); st != 200 {
			t.Fatalf("login %s: %d", user, st)
		}
		return call
	}
	ana := login("ana")
	if st := ana("/api/cases/"+itoa(ca.ID)+"/members", map[string]any{"user_id": bobID, "role": "analyst"}, nil); st >= 300 {
		t.Fatalf("add member: %d", st)
	}
	bob := login("bob")

	type changed struct {
		Updated int64 `json:"updated"`
		UndoID  int64 `json:"undo_id"`
	}
	type undone struct{ Restored, Skipped int64 }
	const tri, undo = "/api/findings/triage", "/api/findings/triage/undo"
	webshell := func(extra map[string]any) map[string]any {
		r := map[string]any{"engine": "hayabusa", "rule_title": "Webshell", "case_id": ca.ID}
		for k, v := range extra {
			r[k] = v
		}
		return r
	}
	a1, b1, a2, b2 := finding(colls[0], "a.aspx"), finding(colls[0], "b.aspx"), finding(colls[1], "a.aspx"), finding(colls[1], "b.aspx")

	// One finding first, then the rule: the filter leaves the triaged one alone.
	var one, wide changed
	if st := ana(tri, map[string]any{"finding_ids": []int64{a1}, "case_id": ca.ID, "status": "true_positive", "note": "à garder"}, &one); st != 200 || one.Updated != 1 || one.UndoID == 0 {
		t.Fatalf("triage of one finding: %d %+v", st, one)
	}
	if st := ana(tri, map[string]any{"rule": webshell(map[string]any{"severity": "high", "filter": map[string]any{"status": []string{"new"}}}), "status": "false_positive"}, &wide); st != 200 || wide.Updated != 3 || wide.UndoID == 0 {
		t.Fatalf("triage of the new findings of a rule: %d %+v", st, wide)
	}
	if got := state(a1); got != (triage{"true_positive", "à garder", ""}) {
		t.Fatalf("a finding outside the filter was changed: %+v", got)
	}
	if got := state(b2); got.Status != "false_positive" {
		t.Fatalf("b2: %+v", got)
	}
	// A severity the rule does not have selects nothing, and leaves nothing to undo.
	var none changed
	if st := ana(tri, map[string]any{"rule": webshell(map[string]any{"severity": "low"}), "status": "benign"}, &none); st != 200 || none.Updated != 0 || none.UndoID != 0 {
		t.Fatalf("triage of nothing: %d %+v", st, none)
	}

	// Someone else triages one of them meanwhile: undoing keeps that newer triage.
	if st := bob(tri, map[string]any{"finding_ids": []int64{b1}, "collection_id": colls[0], "status": "benign"}, nil); st != 200 {
		t.Fatalf("bob: %d", st)
	}
	if st := bob(undo, map[string]any{"undo_id": wide.UndoID, "case_id": ca.ID}, nil); st != 404 {
		t.Fatalf("undoing the change of someone else: %d", st)
	}
	var back undone
	if st := ana(undo, map[string]any{"undo_id": wide.UndoID, "case_id": ca.ID}, &back); st != 200 || back != (undone{2, 1}) {
		t.Fatalf("undo: %d %+v", st, back)
	}
	if state(a2).Status != "new" || state(b2).Status != "new" || state(b1).Status != "benign" || state(a1).Status != "true_positive" {
		t.Fatalf("after undo: %+v %+v %+v %+v", state(a1), state(b1), state(a2), state(b2))
	}
	if n := rows(); n != 2 { // findings that had no triage have no row again
		t.Fatalf("triage rows after undo: %d", n)
	}
	if st := ana(undo, map[string]any{"undo_id": wide.UndoID, "case_id": ca.ID}, nil); st != 404 {
		t.Fatalf("undoing twice: %d", st)
	}
	if st := ana(undo, map[string]any{"undo_id": one.UndoID, "collection_id": colls[0]}, &back); st != 200 || back != (undone{1, 0}) || state(a1).Status != "new" {
		t.Fatalf("undo of the first change: %d %+v %+v", st, back, state(a1))
	}

	// A rule with mixed triage: each finding gets back its own status, note and analyst.
	ana(tri, map[string]any{"finding_ids": []int64{a1}, "case_id": ca.ID, "status": "in_progress", "note": "vu", "assignee_id": bobID}, nil)
	ana(tri, map[string]any{"finding_ids": []int64{a2}, "case_id": ca.ID, "note": "sans statut"}, nil)
	var all changed
	if st := ana(tri, map[string]any{"rule": webshell(nil), "status": "benign", "note": "", "assignee_id": 0}, &all); st != 200 || all.Updated != 4 {
		t.Fatalf("triage of the whole rule: %d %+v", st, all)
	}
	if got := state(a1); got != (triage{"benign", "", ""}) {
		t.Fatalf("whole rule: %+v", got)
	}
	// Two steps back, in order: the second change, then the whole rule.
	var again changed
	ana(tri, map[string]any{"finding_ids": []int64{a1}, "case_id": ca.ID, "status": "true_positive"}, &again)
	if st := ana(undo, map[string]any{"undo_id": again.UndoID, "case_id": ca.ID}, &back); st != 200 || back != (undone{1, 0}) || state(a1).Status != "benign" {
		t.Fatalf("first step back: %d %+v %+v", st, back, state(a1))
	}
	if st := ana(undo, map[string]any{"undo_id": all.UndoID, "case_id": ca.ID}, &back); st != 200 || back != (undone{4, 0}) {
		t.Fatalf("second step back: %d %+v", st, back)
	}
	if got := state(a1); got != (triage{"in_progress", "vu", "bob"}) {
		t.Fatalf("a1 after undo: %+v", got)
	}
	if got := state(a2); got != (triage{"new", "sans statut", ""}) {
		t.Fatalf("a2 after undo: %+v", got)
	}
	if got := state(b1); got.Status != "benign" { // bob's triage, older than the rule-wide change
		t.Fatalf("b1 after undo: %+v", got)
	}
	if state(b2).Status != "new" || rows() != 3 {
		t.Fatalf("b2 after undo: %+v, %d rows", state(b2), rows())
	}

	// The other filters: machine, analyst, text.
	var f changed
	ana(tri, map[string]any{"rule": webshell(map[string]any{"filter": map[string]any{"collection_ids": []int64{colls[1]}, "q": "b.asp"}}), "status": "true_positive"}, &f)
	if f.Updated != 1 || state(b2).Status != "true_positive" || state(a2).Status != "new" {
		t.Fatalf("machine and text filter: %+v", f)
	}
	// The journal says a text was searched, not which one: it may quote evidence.
	if n := casestest.Int(t, ca.DB, `SELECT count(*) FROM audit_log WHERE action='finding.triage' AND details->'filter'->>'text'='true'`); n != 1 {
		t.Fatalf("audit entries of a triage with a text filter: %d", n)
	}
	if n := casestest.Int(t, ca.DB, `SELECT count(*) FROM audit_log WHERE details::text LIKE '%b.asp%'`); n != 0 {
		t.Fatalf("the text searched is in the journal: %d entries", n)
	}
	bob(tri, map[string]any{"rule": webshell(map[string]any{"filter": map[string]any{"assignee": "me", "status": []string{"all"}}}), "status": "false_positive"}, &f)
	if f.Updated != 1 || state(a1).Status != "false_positive" {
		t.Fatalf("analyst filter: %+v %+v", f, state(a1))
	}

	// Only the last changes of an analyst are kept, and a deleted collection takes its part away.
	for i := 0; i < undoKept+3; i++ {
		ana(tri, map[string]any{"finding_ids": []int64{a2}, "case_id": ca.ID, "note": itoa(int64(i))}, &f)
	}
	if n := casestest.Int(t, ca.DB, `SELECT count(*) FROM triage_undo u JOIN people p ON p.id=u.user_id WHERE p.username='ana'`); n != undoKept {
		t.Fatalf("changes kept: %d", n)
	}
	casestest.Exec(t, ca.DB, `DELETE FROM collections WHERE id=$1`, colls[1])
	if n := casestest.Int(t, ca.DB, `SELECT count(*) FROM triage_undo_rows WHERE collection_id=$1`, colls[1]); n != 0 {
		t.Fatalf("undo rows of a deleted collection: %d", n)
	}
	if st := ana(undo, map[string]any{"undo_id": f.UndoID, "case_id": ca.ID}, &back); st != 200 || back != (undone{0, 0}) {
		t.Fatalf("undo after the collection is gone: %d %+v", st, back)
	}
	if st := ana(undo, map[string]any{"undo_id": 1}, nil); st != 400 {
		t.Fatalf("undo without a case: %d", st)
	}
}
