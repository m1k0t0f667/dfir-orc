package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/casestest"
)

func TestIntegrationProcessesAPI(t *testing.T) {
	m := casestest.New(t)
	hash, _ := auth.HashPassword("motdepasse-test")
	casestest.User(t, m, "ana", hash, "analyst")
	ca := casestest.Case(t, m, "PTREE")
	pool := ca.DB
	id := casestest.Collection(t, m, ca, "web01")
	run := casestest.Int(t, pool, `INSERT INTO analysis_runs (collection_id, engine, status, stats) VALUES ($1,'processes','done','{"processes":4}') RETURNING id`, id)
	base := time.Date(2026, 11, 13, 14, 0, 0, 0, time.UTC)
	// services(0) → w3wp(1) → cmd(2) → whoami(3)
	type p struct {
		node   int
		parent any
		pid    int
		name   string
		flags  []string
		kids   int
		start  time.Time
	}
	for _, r := range []p{
		{0, nil, 700, "services.exe", nil, 1, base.Add(-5 * time.Hour)},
		{1, 0, 2100, "w3wp.exe", nil, 1, base.Add(-time.Hour)},
		{2, 1, 3300, "cmd.exe", []string{"server-child"}, 1, base.Add(16 * time.Second)},
		{3, 2, 3310, "whoami.exe", nil, 0, base.Add(17 * time.Second)},
	} {
		if r.flags == nil {
			r.flags = []string{}
		}
		casestest.Exec(t, pool, `INSERT INTO processes (collection_id, run_id, node, parent_node, host, pid, ppid, image, name, command_line,
			user_name, started_at, sources, flags, refs, children)
			VALUES ($1,$2,$3,$4,'web01',$5,0,$6,$6,$6,'',$7,'{memory}',$8,'{}',$9)`, id, run, r.node, r.parent, r.pid, r.name, r.start, r.flags, r.kids)
	}
	casestest.Exec(t, pool, `INSERT INTO events (collection_id, run_id, ts, artifact, message, data) VALUES
		($1,$2,$3,'WebLogs.Access/u_ex261113.log','POST /upload/x.aspx → 200','{}'),
		($1,$2,$4,'WebLogs.Access/u_ex261113.log','GET /old → 404','{}')`, id, run, base.Add(15*time.Second), base.Add(-time.Hour))

	ts := httptest.NewServer(testServer(t, m).Handler())
	defer ts.Close()
	jar, _ := cookiejar.New(nil)
	cl := &http.Client{Jar: jar}
	call := func(method, path string, body, out any) int {
		t.Helper()
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest(method, ts.URL+path, bytes.NewReader(b))
		req.Header.Set("X-Requested-With", "test")
		req.Header.Set("Content-Type", "application/json")
		res, err := cl.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if out != nil {
			_ = json.NewDecoder(res.Body).Decode(out)
		}
		return res.StatusCode
	}
	if code := call("POST", "/api/auth/login", map[string]string{"username": "ana", "password": "motdepasse-test"}, nil); code != 200 {
		t.Fatalf("login: %d", code)
	}
	cp := "/api/collections/" + itoa(id)

	var list struct {
		RunID int64        `json:"run_id"`
		Total int64        `json:"total"`
		Items []processRow `json:"items"`
	}
	if code := call("GET", cp+"/processes?flagged=1", nil, &list); code != 200 || list.RunID != run || list.Total != 1 || list.Items[0].Name != "cmd.exe" {
		t.Fatalf("flagged: %d %+v", code, list)
	}
	cmdID := list.Items[0].ID
	if code := call("GET", cp+"/processes?q=WHOAMI", nil, &list); code != 200 || list.Total != 1 {
		t.Fatalf("search: %d %+v", code, list)
	}

	var tree struct {
		Ancestors []processRow `json:"ancestors"`
		Node      struct {
			processRow
			Kids []struct {
				processRow
			} `json:"kids"`
		} `json:"node"`
		Web []webRequest `json:"web_requests"`
	}
	if code := call("GET", cp+"/processes/"+itoa(cmdID)+"/tree", nil, &tree); code != 200 {
		t.Fatalf("tree: %d", code)
	}
	if len(tree.Ancestors) != 2 || tree.Ancestors[0].Name != "services.exe" || tree.Ancestors[1].Name != "w3wp.exe" {
		t.Fatalf("ancestors %+v", tree.Ancestors)
	}
	if len(tree.Node.Kids) != 1 || tree.Node.Kids[0].Name != "whoami.exe" {
		t.Fatalf("kids %+v", tree.Node.Kids)
	}
	if len(tree.Web) != 1 || tree.Web[0].Message != "POST /upload/x.aspx → 200" {
		t.Fatalf("web requests %+v", tree.Web)
	}
	// A process of another collection is not reachable through this one.
	other := casestest.Collection(t, m, ca, "web02")
	if code := call("GET", "/api/collections/"+itoa(other)+"/processes/"+itoa(cmdID)+"/tree", nil, nil); code != 404 {
		t.Fatalf("other collection: %d", code)
	}
}
