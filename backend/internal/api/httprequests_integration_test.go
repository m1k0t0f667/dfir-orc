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

func TestIntegrationHTTPRequestsAPI(t *testing.T) {
	m := casestest.New(t)
	hash, _ := auth.HashPassword("motdepasse-test")
	casestest.User(t, m, "ana", hash, "analyst")
	ca := casestest.Case(t, m, "HTTP")
	pool := ca.DB
	id := casestest.Collection(t, m, ca, "web01")
	run := casestest.Int(t, pool, `INSERT INTO analysis_runs (collection_id, engine, status, stats) VALUES ($1,'weblogs','done','{"requests":7}') RETURNING id`, id)
	// An older run's rows must not show (they are deleted once the new run
	// ends, but a run in progress writes beside them).
	old := casestest.Int(t, pool, `INSERT INTO analysis_runs (collection_id, engine, status) VALUES ($1,'weblogs','running') RETURNING id`, id)
	base := time.Date(2026, 11, 13, 14, 0, 0, 0, time.UTC)
	add := func(r int64, sec int, ip, method, uri string, status int, flagged bool) {
		casestest.Exec(t, pool, `INSERT INTO http_requests (collection_id, run_id, ts, server, client_ip, method, uri_stem, status, user_agent, flagged, file, line)
			VALUES ($1,$2,$3,'iis',$4,$5,$6,$7,'curl/8',$8,'u_ex261113.log',$9)`, id, r, base.Add(time.Duration(sec)*time.Second), ip, method, uri, status, flagged, sec)
	}
	for i := 0; i < 4; i++ {
		add(run, i, "192.0.2.10", "GET", "/index.aspx", 200, false)
	}
	add(run, 3600, "203.0.113.66", "POST", "/upload/x.aspx", 200, true)
	add(run, 3601, "203.0.113.66", "GET", "/upload/x.aspx", 404, false)
	add(run, 3602, "203.0.113.66", "GET", "/web.config", 500, false)
	add(old, 10, "198.51.100.1", "GET", "/old", 200, false)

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
	cp := "/api/collections/" + itoa(id) + "/http"

	var list struct {
		RunID int64            `json:"run_id"`
		Total int64            `json:"total"`
		Items []httpRequestRow `json:"items"`
	}
	if code := call("GET", cp+"/requests", nil, &list); code != 200 || list.RunID != run || list.Total != 7 {
		t.Fatalf("list: %d %+v", code, list)
	}
	if code := call("GET", cp+"/requests?status=4xx", nil, &list); code != 200 || list.Total != 1 || list.Items[0].URIStem != "/upload/x.aspx" {
		t.Fatalf("4xx: %d %+v", code, list)
	}
	if code := call("GET", cp+"/requests?ip=203.0.113.66&order=desc", nil, &list); code != 200 || list.Total != 3 || list.Items[0].URIStem != "/web.config" {
		t.Fatalf("ip: %d %+v", code, list)
	}
	if code := call("GET", cp+"/requests?q=UPLOAD&method=post", nil, &list); code != 200 || list.Total != 1 || !list.Items[0].Flagged {
		t.Fatalf("q+method: %d %+v", code, list)
	}
	if code := call("GET", cp+"/requests?status=abc", nil, nil); code != 400 {
		t.Fatalf("bad status: %d", code)
	}

	var st struct {
		Total   int64        `json:"total"`
		IPCount int64        `json:"ip_count"`
		IPs     []httpIPStat `json:"ips"`
		URIs    []httpURIStat `json:"uris"`
		Status  []httpCount  `json:"statuses"`
		Unit    string       `json:"unit"`
		Hist    []httpBucket `json:"histogram"`
	}
	if code := call("GET", cp+"/stats?ip_sort=errors", nil, &st); code != 200 {
		t.Fatalf("stats: %d", code)
	}
	if st.Total != 7 || st.IPCount != 2 || st.IPs[0].IP != "203.0.113.66" || st.IPs[0].Errors != 2 || st.IPs[0].Writes != 1 ||
		st.IPs[0].Flagged != 1 || st.IPs[0].URIs != 2 {
		t.Fatalf("ips: %+v", st)
	}
	if st.URIs[0].URI != "/index.aspx" || st.URIs[0].Count != 4 || st.Status[0].Key != "200" || st.Status[0].Count != 5 {
		t.Fatalf("uris/statuses: %+v %+v", st.URIs, st.Status)
	}
	if st.Unit != "hour" || len(st.Hist) != 2 || st.Hist[0].Count != 4 || st.Hist[1].Errors != 2 || !st.Hist[0].T.Equal(base) {
		t.Fatalf("histogram: %s %+v", st.Unit, st.Hist)
	}
	// A collection without the view yet.
	other := casestest.Collection(t, m, ca, "web02")
	if code := call("GET", "/api/collections/"+itoa(other)+"/http/requests", nil, &list); code != 200 || list.RunID != 0 || list.Total != 0 {
		t.Fatalf("other: %d %+v", code, list)
	}
}
