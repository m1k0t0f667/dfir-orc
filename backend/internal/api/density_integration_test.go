package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/casestest"
)

// Density of the timeline (ADR 0031):
//
//	DFIRLAB_TEST_DB=postgres://postgres:test@127.0.0.1:55432/t go test ./internal/api -run IntegrationDensity -v
func TestIntegrationDensity(t *testing.T) {
	m := casestest.New(t)
	hash, _ := auth.HashPassword("motdepasse-test")
	casestest.User(t, m, "ana", hash, "analyst")
	casestest.User(t, m, "zoe", hash, "analyst")
	ca := casestest.Case(t, m, "Densité")
	day := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)

	// h1: 1 000 events, one a minute from midnight, and two with absurd dates.
	// h2: 10 events at 06:00, one without a date. h3: nothing.
	h1, h2, h3 := casestest.Collection(t, m, ca, "h1"), casestest.Collection(t, m, ca, "h2"), casestest.Collection(t, m, ca, "h3")
	run := func(c int64) int64 {
		return casestest.Int(t, ca.DB, `INSERT INTO analysis_runs (collection_id, engine, status) VALUES ($1,'timeline','done') RETURNING id`, c)
	}
	r1, r2 := run(h1), run(h2)
	casestest.Exec(t, ca.DB, `INSERT INTO events (collection_id, run_id, ts, artifact, message, data)
		SELECT $1, $2, $3::timestamptz + g * interval '1 minute', 'NTFSInfo', 'événement ' || g, '{}' FROM generate_series(0, 999) g`, h1, r1, day)
	casestest.Exec(t, ca.DB, `INSERT INTO events (collection_id, run_id, ts, artifact, message, data) VALUES
		($1,$2,'1601-01-01T00:00:00Z','NTFSInfo','date nulle','{}'), ($1,$2,'2099-06-01T00:00:00Z','NTFSInfo','horloge fausse','{}')`, h1, r1)
	casestest.Exec(t, ca.DB, `INSERT INTO events (collection_id, run_id, ts, artifact, message, data)
		SELECT $1, $2, $3::timestamptz + interval '6 hours' + g * interval '1 second', 'EVTX', 'connexion ' || g, '{}' FROM generate_series(0, 9) g`, h2, r2, day)
	casestest.Exec(t, ca.DB, `INSERT INTO events (collection_id, run_id, ts, artifact, message, data) VALUES ($1,$2,NULL,'Autoruns','sans date','{}')`, h2, r2)
	// Findings: critical at 01:30 on h1 (twice in the same slice), high at 06:00 on h2,
	// one closed and one of low severity that must not be marked.
	casestest.Exec(t, ca.DB, `INSERT INTO findings (collection_id, run_id, engine, ts, severity, rule_title, rule_id, host, target, data) VALUES
		($1,$2,'yara',$5::timestamptz + interval '90 minutes','critical','Webshell','r1','h1','a.aspx','{}'),
		($1,$2,'yara',$5::timestamptz + interval '91 minutes','critical','Webshell','r1','h1','b.aspx','{}'),
		($1,$2,'yara',$5::timestamptz + interval '3 hours','low','Bruit','r3','h1','svc','{}'),
		($1,$2,'yara',$5::timestamptz + interval '4 hours','high','Classée','r4','h1','x','{}'),
		($3,$4,'hayabusa',$5::timestamptz + interval '6 hours','high','PsExec','r2','h2','PSEXESVC','{}')`, h1, r1, h2, r2, day)
	casestest.Exec(t, ca.DB, `INSERT INTO finding_triage (collection_id, fingerprint, status)
		SELECT collection_id, fingerprint, 'false_positive' FROM findings WHERE rule_title='Classée'`)

	srv := testServer(t, m)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	login := func(user string) func(path string, q url.Values, out any) int {
		jar, _ := cookiejar.New(nil)
		cl := &http.Client{Jar: jar}
		b, _ := json.Marshal(map[string]string{"username": user, "password": "motdepasse-test"})
		req, _ := http.NewRequest("POST", ts.URL+"/api/auth/login", bytes.NewReader(b))
		req.Header.Set(auth.CSRFHeader, "test")
		req.Header.Set("Content-Type", "application/json")
		if res, err := cl.Do(req); err != nil || res.StatusCode != 200 {
			t.Fatalf("login %s: %v", user, err)
		}
		return func(path string, q url.Values, out any) int {
			t.Helper()
			res, err := cl.Get(ts.URL + path + "?" + q.Encode())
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
	}
	// The creator of a case is its first member.
	ana := login("ana")

	type host struct {
		CollectionID int64 `json:"collection_id"`
		Hostname     string
		Total        int64
		Counts       []int64
		Critical     []int
		High         []int
	}
	type answer struct {
		From, To    *time.Time
		Buckets     int
		StepSeconds float64 `json:"step_seconds"`
		Hosts       []host
	}
	ofCase := "/api/cases/" + itoa(ca.ID) + "/timeline/density"
	sum := func(v []int64) (n int64) {
		for _, x := range v {
			n += x
		}
		return n
	}

	get := func(path string, q url.Values) (got answer, st int) {
		t.Helper()
		st = ana(path, q, &got)
		return got, st
	}

	// A period: 00:00 to 10:00 in 10 slices of an hour.
	q := url.Values{"from": {"2026-12-03T00:00"}, "to": {"2026-12-03T10:00"}, "buckets": {"10"}}
	got, st := get(ofCase, q)
	if st != 200 {
		t.Fatalf("density = %d", st)
	}
	if got.Buckets != 10 || got.StepSeconds != 3600 || len(got.Hosts) != 3 || !got.From.Equal(day) || !got.To.Equal(day.Add(10*time.Hour)) {
		t.Fatalf("frame = %+v", got)
	}
	a, b, c := got.Hosts[0], got.Hosts[1], got.Hosts[2]
	if a.CollectionID != h1 || b.CollectionID != h2 || c.CollectionID != h3 || a.Hostname != "h1" {
		t.Fatalf("hosts = %+v", got.Hosts)
	}
	// One event a minute: 60 per hour, and the one at 10:00 sharp joins the last slice.
	if a.Total != 601 || a.Counts[0] != 60 || a.Counts[8] != 60 || a.Counts[9] != 61 || sum(a.Counts) != 601 {
		t.Fatalf("h1 = %+v", a)
	}
	if b.Total != 10 || b.Counts[6] != 10 || sum(b.Counts) != 10 {
		t.Fatalf("h2 = %+v", b)
	}
	if c.Total != 0 || len(c.Counts) != 10 || sum(c.Counts) != 0 {
		t.Fatalf("h3 = %+v", c)
	}
	// Two critical findings in one slice are one mark; closed and low ones are none.
	if len(a.Critical) != 1 || a.Critical[0] != 1 || len(a.High) != 0 || len(b.High) != 1 || b.High[0] != 6 || len(b.Critical) != 0 {
		t.Fatalf("marks: h1 = %v %v, h2 = %v %v", a.Critical, a.High, b.Critical, b.High)
	}

	// No period: the span of the events, the two absurd dates left out (1 002 events on h1, 1/200 at each end).
	if got, st = get(ofCase, nil); st != 200 {
		t.Fatalf("density, no period = %d", st)
	}
	if got.Buckets != 120 || got.From.Year() != 2026 || got.To.Year() != 2026 || got.From.After(day.Add(10*time.Minute)) || got.To.Before(day.Add(16*time.Hour)) {
		t.Fatalf("span = %v to %v, %d slices", got.From, got.To, got.Buckets)
	}
	if n := got.Hosts[0].Total; n < 990 || n > 1000 {
		t.Fatalf("h1 in its span = %d", n)
	}
	if got.Hosts[1].Total != 10 {
		t.Fatalf("h2 in the span = %d", got.Hosts[1].Total)
	}

	// One bound only: the other one comes from the events.
	if got, st = get(ofCase, url.Values{"from": {"2026-12-03T12:00"}}); st != 200 || !got.From.Equal(day.Add(12*time.Hour)) || got.To.Year() != 2026 || got.Hosts[0].Total == 0 || got.Hosts[1].Total != 0 {
		t.Fatalf("from only = %d %+v", st, got)
	}
	// A bound beyond every event still answers, with an empty hour.
	if got, st = get(ofCase, url.Values{"from": {"2027-01-01T00:00"}}); st != 200 || !got.To.Equal(got.From.Add(time.Hour)) || got.Hosts[0].Total != 0 {
		t.Fatalf("from after the events = %d %+v", st, got)
	}
	// The absurd dates are there when asked for, and five centuries do not overflow.
	if got, st = get(ofCase, url.Values{"from": {"1600-01-01"}, "to": {"2100-01-01"}, "buckets": {"5"}}); st != 200 || got.Hosts[0].Total != 1002 || got.Hosts[0].Counts[0] != 1 || got.Hosts[0].Counts[4] != 1001 {
		t.Fatalf("five centuries = %d %+v", st, got.Hosts)
	}
	// The number of slices is capped.
	if got, st = get(ofCase, url.Values{"from": {"2026-12-03"}, "to": {"2026-12-04"}, "buckets": {"100000"}}); st != 200 || got.Buckets != maxDensityBuckets || sum(got.Hosts[0].Counts) != 1000 {
		t.Fatalf("cap = %d, %d slices", st, got.Buckets)
	}
	for _, bad := range []url.Values{{"from": {"hier"}}, {"from": {"2026-12-04"}, "to": {"2026-12-03"}}} {
		if st := ana(ofCase, bad, nil); st != 400 {
			t.Fatalf("%v = %d, want 400", bad, st)
		}
	}

	// One collection: the same slices, that machine only.
	if got, st = get("/api/collections/"+itoa(h2)+"/timeline/density", q); st != 200 || len(got.Hosts) != 1 || got.Hosts[0].CollectionID != h2 || got.Hosts[0].Counts[6] != 10 || len(got.Hosts[0].High) != 1 {
		t.Fatalf("collection = %d %+v", st, got)
	}
	// A collection with no dated event has no period to show.
	if got, st = get("/api/collections/"+itoa(h3)+"/timeline/density", nil); st != 200 || got.From != nil || got.Buckets != 0 || len(got.Hosts) != 1 || len(got.Hosts[0].Counts) != 0 {
		t.Fatalf("empty collection = %d %+v", st, got)
	}
	// A collection being deleted is no longer counted.
	casestest.Exec(t, ca.DB, `UPDATE collections SET deleting_at = now() WHERE id=$1`, h2)
	if got, st = get(ofCase, q); st != 200 || len(got.Hosts) != 2 {
		t.Fatalf("after deletion = %d, %d hosts", st, len(got.Hosts))
	}

	// Someone who is not a member of the case sees none of it.
	zoe := login("zoe")
	if st := zoe(ofCase, q, nil); st != 403 && st != 404 {
		t.Fatalf("non-member = %d", st)
	}
	if st := zoe("/api/collections/"+itoa(h1)+"/timeline/density", q, nil); st != 403 && st != 404 {
		t.Fatalf("non-member, collection = %d", st)
	}
}
