package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/cases"
	"github.com/hbriffaux/dfir-orc/backend/internal/casestest"
)

// Two cases side by side: what belongs to one never shows in the other, the
// platform views add them up, and the control database holds no evidence.
func TestIntegrationIsolation(t *testing.T) {
	ctx := context.Background()
	m := casestest.New(t)
	hash, _ := auth.HashPassword("motdepasse-test")
	casestest.User(t, m, "chef", hash, "admin")
	casestest.User(t, m, "ana", hash, "analyst")
	lectID := casestest.User(t, m, "lect", hash, "viewer")
	srv := testServer(t, m)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	login := func(user string) func(method, path, ctype string, body any, out any) int {
		jar, _ := cookiejar.New(nil)
		cl := &http.Client{Jar: jar}
		call := func(method, path, ctype string, body any, out any) int {
			t.Helper()
			rd, ok := body.(io.Reader)
			if !ok {
				b, _ := json.Marshal(body)
				rd = bytes.NewReader(b)
			}
			req, _ := http.NewRequest(method, ts.URL+path, rd)
			req.Header.Set(auth.CSRFHeader, "test")
			req.Header.Set("Content-Type", ctype)
			res, err := cl.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			b, _ := io.ReadAll(res.Body)
			if out != nil {
				if err := json.Unmarshal(b, out); err != nil {
					t.Fatalf("%s %s = %d %s", method, path, res.StatusCode, b)
				}
			}
			return res.StatusCode
		}
		if st := call("POST", "/api/auth/login", "application/json", map[string]string{"username": user, "password": "motdepasse-test"}, nil); st != 200 {
			t.Fatalf("login: %d", st)
		}
		return call
	}
	admin, analyst, viewer := login("chef"), login("ana"), login("lect")
	const js = "application/json"

	var a, b caseRow
	for name, c := range map[string]*caseRow{"Alpha": &a, "Bravo": &b} {
		if st := analyst("POST", "/api/cases", js, map[string]string{"name": name}, c); st != 201 || c.State != "ready" {
			t.Fatalf("create case: %d %+v", st, c)
		}
	}
	upload := func(caseID int64, name string) (int, collectionRow) {
		t.Helper()
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		if caseID != 0 {
			_ = mw.WriteField("case_id", fmt.Sprint(caseID))
		}
		f, _ := mw.CreateFormFile("file", name+".zip")
		_, _ = f.Write([]byte("contenu " + name))
		_ = mw.Close()
		var x collectionRow
		st := analyst("POST", "/api/collections", mw.FormDataContentType(), &body, &x)
		return st, x
	}
	if st, _ := upload(0, "sans-dossier"); st != 400 {
		t.Fatalf("upload without a case: %d", st)
	}
	if st := analyst("POST", "/api/collectors", js, map[string]any{"name": "k", "tool": "uac", "options": map[string]any{}}, nil); st != 400 {
		t.Fatalf("collector without a case: %d", st)
	}
	st, xa := upload(a.ID, "secret-alpha")
	if st != 201 || xa.CaseID != a.ID || xa.CaseName != "Alpha" {
		t.Fatalf("upload: %d %+v", st, xa)
	}
	_, xb := upload(b.ID, "secret-bravo")

	// The same finding number exists in both cases.
	for _, x := range []struct{ c, coll int64 }{{a.ID, xa.ID}, {b.ID, xb.ID}} {
		c, err := m.Open(ctx, x.c)
		if err != nil {
			t.Fatal(err)
		}
		casestest.Exec(t, c.DB, `UPDATE collections SET status='ready' WHERE id=$1`, x.coll)
		casestest.Exec(t, c.DB, `WITH r AS (INSERT INTO analysis_runs (collection_id, engine, status) VALUES ($1,'yara','done') RETURNING id)
			INSERT INTO findings (collection_id, run_id, engine, severity, rule_title, target) SELECT $1, id, 'yara', 'high', 'règle', 'cible' FROM r`, x.coll)
		m.Touch(c.ID)
	}
	if st := analyst("POST", "/api/findings/triage", js, map[string]any{"finding_ids": []int{1}, "status": "benign"}, nil); st != 400 {
		t.Fatalf("triage without a scope: %d", st)
	}
	var out struct{ Updated, Total int }
	if st := analyst("POST", "/api/findings/triage", js, map[string]any{"finding_ids": []int{1}, "collection_id": xa.ID, "status": "benign"}, &out); st != 200 || out.Updated != 1 {
		t.Fatalf("triage: %d %+v", st, out)
	}
	for id, want := range map[int64]int{a.ID: 0, b.ID: 1} {
		out.Total = -1
		if analyst("GET", fmt.Sprintf("/api/cases/%d/findings", id), js, nil, &out); out.Total != want {
			t.Fatalf("case %d: %d open findings, want %d", id, out.Total, want)
		}
	}
	// A collection of another case named in the filters gives nothing.
	if analyst("GET", fmt.Sprintf("/api/cases/%d/findings?status=all&collection_id=%d", a.ID, xb.ID), js, nil, &out); out.Total != 0 {
		t.Fatal("findings of another case")
	}

	// Platform views.
	var all []collectionRow
	if analyst("GET", "/api/collections", js, nil, &all); len(all) != 2 || all[0].ID < all[1].ID {
		t.Fatalf("collections: %+v", all)
	}
	if analyst("GET", fmt.Sprintf("/api/collections?case_id=%d", b.ID), js, nil, &all); len(all) != 1 || all[0].ID != xb.ID {
		t.Fatalf("collections of Bravo: %+v", all)
	}
	var dash struct {
		Collections int              `json:"collections"`
		Severities  map[string]int   `json:"severities"`
		Top         []map[string]any `json:"top_findings"`
	}
	if analyst("GET", "/api/dashboard", js, nil, &dash); dash.Collections != 2 || dash.Severities["high"] != 1 || len(dash.Top) != 1 {
		t.Fatalf("dashboard: %+v", dash)
	}

	// An IOC of a case stays there; one of the platform is hunted everywhere.
	if st := analyst("POST", "/api/iocs", js, map[string]any{"case_id": a.ID, "value": "alpha.example.com"}, nil); st != 201 {
		t.Fatalf("IOC: %d", st)
	}
	if st := admin("POST", "/api/iocs", js, map[string]any{"value": "partout.example.com"}, nil); st != 201 {
		t.Fatalf("global IOC: %d", st)
	}
	// The admin does not belong to these cases: they do not exist for them
	// until they join, which the log of the case records.
	if st := admin("GET", fmt.Sprintf("/api/cases/%d", a.ID), js, nil, nil); st != 404 {
		t.Fatalf("case of others: %d", st)
	}
	var listed []caseRow
	if admin("GET", "/api/cases", js, nil, &listed); len(listed) != 2 || listed[0].Member || listed[0].Collections != 0 {
		t.Fatalf("cases.admin listing: %+v", listed)
	}
	for _, c := range []caseRow{a, b} {
		if st := admin("POST", fmt.Sprintf("/api/cases/%d/join", c.ID), js, map[string]any{}, nil); st != 200 {
			t.Fatalf("join: %d", st)
		}
	}
	if st := admin("POST", fmt.Sprintf("/api/cases/%d/join", a.ID), js, map[string]any{}, nil); st != 409 {
		t.Fatalf("join twice: %d", st)
	}
	if n := casestest.Int(t, ca0(t, m, a.ID).DB, `SELECT count(*) FROM audit_log WHERE action='case.join'`); n != 1 {
		t.Fatalf("join not in the log of the case: %d", n)
	}
	var iocs []iocRow
	for q, want := range map[string]int{"": 2, "?case_id=global": 1, "?case_id=" + fmt.Sprint(a.ID): 2, "?case_id=" + fmt.Sprint(b.ID): 1} {
		if admin("GET", "/api/iocs"+q, js, nil, &iocs); len(iocs) != want {
			t.Fatalf("IOCs %q: %+v", q, iocs)
		}
	}
	if n := casestest.Int(t, m.DB, `SELECT count(*) FROM jobs WHERE kind='analysis.run'`); n != 2 {
		t.Fatalf("%d hunts queued, want one per collection", n)
	}

	// Moving is asynchronous, and refused while an analysis is waiting.
	path := fmt.Sprintf("/api/collections/%d", xa.ID)
	if st := analyst("PATCH", path, js, map[string]any{"case_id": b.ID}, nil); st != 409 {
		t.Fatalf("move during an analysis: %d", st)
	}
	ca, _ := m.Open(ctx, a.ID)
	casestest.Exec(t, ca.DB, `UPDATE analysis_runs SET status='done'`)
	if st := analyst("PATCH", path, js, map[string]any{"case_id": 0}, nil); st != 400 {
		t.Fatalf("collection without a case: %d", st)
	}
	var x collectionRow
	if st := analyst("PATCH", path, js, map[string]any{"case_id": b.ID}, &x); st != 200 || x.Status != "moving" {
		t.Fatalf("move: %d %+v", st, x)
	}
	var p json.RawMessage
	if err := m.DB.QueryRow(ctx, `SELECT payload FROM jobs WHERE kind='collection.move'`).Scan(&p); err != nil {
		t.Fatal(err)
	}
	if err := srv.Mover.Run(ctx, p); err != nil {
		t.Fatal(err)
	}
	if analyst("GET", path, js, nil, &x); x.CaseName != "Bravo" || x.Status != "ready" {
		t.Fatalf("after the move: %+v", x)
	}

	// Details of the actions are in the case, for its lead (the analyst who
	// created it) and not for a reader.
	var log []auditRow
	if st := viewer("GET", fmt.Sprintf("/api/cases/%d", b.ID), js, nil, nil); st != 404 {
		t.Fatalf("case read by a non-member: %d", st)
	}
	if st := analyst("POST", fmt.Sprintf("/api/cases/%d/members", b.ID), js, map[string]any{"user_id": lectID, "role": "viewer"}, nil); st != 204 {
		t.Fatalf("add a reader: %d", st)
	}
	if st := viewer("GET", fmt.Sprintf("/api/cases/%d/audit", b.ID), js, nil, nil); st != 403 {
		t.Fatalf("audit of a case read by a reader: %d", st)
	}
	if st := analyst("GET", fmt.Sprintf("/api/cases/%d/audit", b.ID), js, nil, nil); st != 200 {
		t.Fatalf("audit of a case read by its lead: %d", st)
	}
	admin("GET", fmt.Sprintf("/api/cases/%d/audit", b.ID), js, nil, &log)
	if s := fmt.Sprint(log); !strings.Contains(s, "secret-bravo.zip") || !strings.Contains(s, "secret-alpha.zip") || log[0].Username == "" {
		t.Fatalf("audit of Bravo: %s", s)
	}
	admin("GET", "/api/audit", js, nil, &log)
	if s := fmt.Sprint(log); strings.Contains(s, "secret") || strings.Contains(s, "alpha.example.com") || !strings.Contains(s, "collection.upload") {
		t.Fatalf("platform audit: %s", s)
	}

	// No table of the control database quotes the evidence.
	rows, err := m.DB.Query(ctx, `SELECT format('SELECT count(*) FROM %I.%I x WHERE x::text LIKE ''%%secret-%%''', schemaname, tablename) FROM pg_tables WHERE schemaname='public'`)
	if err != nil {
		t.Fatal(err)
	}
	var queries []string
	for rows.Next() {
		var q string
		_ = rows.Scan(&q)
		queries = append(queries, q)
	}
	rows.Close()
	for _, q := range queries {
		if n := casestest.Int(t, m.DB, q); n != 0 {
			t.Fatalf("%s = %d", q, n)
		}
	}
}

func ca0(t *testing.T, m *cases.Manager, id int64) *cases.Case {
	t.Helper()
	c, err := m.Open(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
