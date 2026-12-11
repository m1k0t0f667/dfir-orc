package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hbriffaux/dfir-orc/backend/internal/analysis"
	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/config"
	"github.com/hbriffaux/dfir-orc/backend/internal/db"
	"github.com/hbriffaux/dfir-orc/backend/internal/jobs"
)

// End-to-end test of the case investigation API on a disposable database:
//
//	DFIRLAB_TEST_DB=postgres://postgres:test@127.0.0.1:55432/t go test ./internal/api -run Integration -v
func TestIntegrationCaseInvestigation(t *testing.T) {
	url := os.Getenv("DFIRLAB_TEST_DB")
	if url == "" {
		t.Skip("set DFIRLAB_TEST_DB to run database tests")
	}
	ctx := context.Background()
	pool, err := db.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	exec := func(sql string, args ...any) int64 {
		t.Helper()
		var id int64
		if err := pool.QueryRow(ctx, sql, args...).Scan(&id); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
		return id
	}
	if _, err := pool.Exec(ctx, `TRUNCATE users, cases, collections, iocs, finding_suppressions, jobs, audit_log RESTART IDENTITY CASCADE`); err != nil {
		t.Fatal(err)
	}
	hash, _ := auth.HashPassword("motdepasse-test")
	exec(`INSERT INTO users (username, password_hash, role) VALUES ('ana',$1,'analyst') RETURNING id`, hash)
	caseID := exec(`INSERT INTO cases (name) VALUES ('CMNSMS') RETURNING id`)
	base := time.Date(2026, 11, 13, 14, 0, 0, 0, time.UTC)
	var colls []int64
	for i, host := range []string{"s92", "s75"} {
		c := exec(`INSERT INTO collections (case_id, name, original_filename, hostname, status) VALUES ($1,$2,'a.zip',$2,'ready') RETURNING id`, caseID, host)
		colls = append(colls, c)
		run := exec(`INSERT INTO analysis_runs (collection_id, engine, status) VALUES ($1,'weblogs','done') RETURNING id`, c)
		// Interleaved timestamps: s92 at even seconds, s75 at odd seconds.
		for k := 0; k < 50; k++ {
			ts := base.Add(time.Duration(2*k+i) * time.Second)
			msg := "GET /index.php → 200 | client: 192.0.2.10"
			if k == 7 {
				msg = "POST /93/model/x.php → 500 | client: 203.0.113.66"
			}
			exec(`INSERT INTO events (collection_id, run_id, ts, artifact, message, data) VALUES ($1,$2,$3,'WebLogs.Access',$4,'{}') RETURNING id`, c, run, ts, msg)
		}
		hr := exec(`INSERT INTO analysis_runs (collection_id, engine, status) VALUES ($1,'hayabusa','done') RETURNING id`, c)
		exec(`INSERT INTO findings (collection_id, run_id, engine, ts, severity, rule_title, rule_id, host, target, data)
			VALUES ($1,$2,'hayabusa',$3,'high','Webshell','r1',$4,'x.php','{}'), ($1,$2,'hayabusa',$3,'low','Noisy','r2',$4,'svc','{}') RETURNING 1`,
			c, hr, base.Add(15*time.Second), host)
	}

	svc := &analysis.Service{DB: pool, Q: jobs.New(pool), Root: t.TempDir()}
	srv := &Server{Cfg: &config.Config{}, DB: pool, Auth: &auth.Service{DB: pool, TTL: time.Hour}, Analysis: svc, Q: svc.Q}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	jar, _ := cookiejar.New(nil)
	cl := &http.Client{Jar: jar}
	call := func(method, path string, body any, out any) int {
		t.Helper()
		var rd *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		} else {
			rd = bytes.NewReader(nil)
		}
		req, _ := http.NewRequest(method, ts.URL+path, rd)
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
	cp := "/api/cases/" + itoa(caseID)

	// Merged timeline: strictly ordered across machines, pages consistent.
	var tl struct {
		Total int64          `json:"total"`
		Items []caseEventRow `json:"items"`
	}
	if code := call("GET", cp+"/timeline?limit=10&offset=5", nil, &tl); code != 200 {
		t.Fatalf("timeline: %d", code)
	}
	if tl.Total != 100 || len(tl.Items) != 10 {
		t.Fatalf("timeline total=%d items=%d", tl.Total, len(tl.Items))
	}
	for i, e := range tl.Items {
		want := base.Add(time.Duration(5+i) * time.Second)
		if !e.TS.Equal(want) {
			t.Fatalf("item %d at %v, want %v (%s)", i, e.TS, want, e.Hostname)
		}
	}
	if tl.Items[0].Hostname != "s75" || tl.Items[1].Hostname != "s92" {
		t.Fatalf("hosts not interleaved: %s %s", tl.Items[0].Hostname, tl.Items[1].Hostname)
	}
	if code := call("GET", cp+"/timeline?q=203.0.113.66&order=desc", nil, &tl); code != 200 || tl.Total != 2 || tl.Items[0].Hostname != "s75" {
		t.Fatalf("filtered timeline: %d %+v", code, tl)
	}
	// The last reachable page is cut short; beyond the cap, the request is refused.
	if code := call("GET", cp+"/timeline?offset=9950&limit=100", nil, nil); code != 200 {
		t.Fatalf("last page before the depth cap: %d", code)
	}
	if code := call("GET", cp+"/timeline?offset=10000&limit=100", nil, nil); code != 400 {
		t.Fatalf("depth cap not enforced: %d", code)
	}

	// Pivot: per machine, with IP boundaries (type=auto → ip).
	var pv struct {
		Type  string `json:"type"`
		Hosts []struct {
			Hostname string `json:"hostname"`
			Events   int64  `json:"events"`
		} `json:"hosts"`
	}
	if code := call("GET", cp+"/search?q=203.0.113.66&type=auto", nil, &pv); code != 200 || pv.Type != "ip" || len(pv.Hosts) != 2 ||
		pv.Hosts[0].Events != 1 || pv.Hosts[0].Hostname != "s92" {
		t.Fatalf("pivot: %d %+v", code, pv)
	}
	if code := call("GET", cp+"/search?q=203.0.113.6&type=ip", nil, &pv); code != 200 || pv.Hosts[0].Events != 0 {
		t.Fatalf("pivot boundary: %d %+v", code, pv)
	}

	// Findings across the case, triage by rule, suppression.
	var fl struct {
		Total int64        `json:"total"`
		Items []findingRow `json:"items"`
	}
	if call("GET", cp+"/findings", nil, &fl); fl.Total != 4 {
		t.Fatalf("case findings: %d", fl.Total)
	}
	if code := call("POST", "/api/findings/triage", map[string]any{"rule": map[string]any{"engine": "hayabusa", "rule_title": "Webshell", "case_id": caseID},
		"status": "true_positive", "note": "PHP2Shell"}, nil); code != 200 {
		t.Fatalf("triage: %d", code)
	}
	if code := call("POST", "/api/suppressions", map[string]any{"case_id": caseID, "engine": "hayabusa", "rule_title": "Noisy", "reason": "bruit"}, nil); code != 201 {
		t.Fatalf("suppression: %d", code)
	}
	if code := call("POST", "/api/suppressions", map[string]any{"engine": "hayabusa", "rule_title": "Noisy", "reason": "global"}, nil); code != 403 {
		t.Fatalf("global suppression by analyst should be forbidden: %d", code)
	}
	call("GET", cp+"/findings", nil, &fl)
	if fl.Total != 2 || fl.Items[0].TriageStatus != "true_positive" || fl.Items[0].TriageNote != "PHP2Shell" {
		t.Fatalf("open findings after triage: %+v", fl)
	}
	call("GET", cp+"/findings?status=all", nil, &fl)
	if fl.Total != 4 {
		t.Fatalf("all findings: %d", fl.Total)
	}
	var sum []struct {
		Rule  string `json:"rule"`
		Hosts int    `json:"hosts"`
		Open  int    `json:"open"`
	}
	call("GET", cp+"/findings/summary", nil, &sum)
	if len(sum) != 1 || sum[0].Rule != "Webshell" || sum[0].Hosts != 2 {
		t.Fatalf("summary: %+v", sum)
	}
	var c caseRow
	call("GET", cp, nil, &c)
	if c.High != 2 {
		t.Fatalf("case high count should only count open findings: %d", c.High)
	}

	// IOC: create, import, scope rules; creation queues the IOC engine.
	var created map[string]any
	if code := call("POST", "/api/iocs", map[string]any{"case_id": caseID, "value": "203[.]0[.]113[.]66"}, &created); code != 201 || created["type"] != "ip" {
		t.Fatalf("create ioc: %d %v", code, created)
	}
	if code := call("POST", "/api/iocs", map[string]any{"value": "evil.example.com"}, nil); code != 403 {
		t.Fatalf("global IOC by analyst should be forbidden: %d", code)
	}
	var imp struct {
		Added, Existing int
		Errors          []map[string]any
	}
	call("POST", "/api/iocs/import", map[string]any{"case_id": caseID,
		"text": "# liste\ntype,value,description\nip,203.0.113.66,dup\ndomain,evil.example.com,C2\nd41d8cd98f00b204e9800998ecf8427e\nhash,zz\n"}, &imp)
	if imp.Added != 2 || imp.Existing != 1 || len(imp.Errors) != 1 {
		t.Fatalf("import: %+v", imp)
	}
	queued := exec(`SELECT count(*) FROM analysis_runs WHERE engine='ioc' AND status='queued'`)
	if queued != 2 {
		t.Fatalf("IOC engine should be queued on both collections: %d", queued)
	}
	var list []iocRow
	call("GET", "/api/iocs?case_id="+itoa(caseID), nil, &list)
	if len(list) != 3 {
		t.Fatalf("ioc list: %d", len(list))
	}

	// Incident report: confirmed findings, triage counters, case IOCs and
	// the platform-wide IOCs that matched in the case (ADR 0013).
	gid := exec(`INSERT INTO iocs (type, value, severity) VALUES ('domain','c2.example.net','critical') RETURNING id`)
	exec(`INSERT INTO iocs (type, value) VALUES ('domain','unused.example.org') RETURNING id`)
	ir := exec(`INSERT INTO analysis_runs (collection_id, engine, status, source_versions) VALUES ($1,'ioc','done','{"iocs":"v3"}') RETURNING id`, colls[0])
	exec(`INSERT INTO findings (collection_id, run_id, engine, ts, severity, rule_title, rule_id, host, target, data)
		VALUES ($1,$2,'ioc',$3,'critical','IOC domain : c2.example.net','ioc:'||$4::bigint,'s92','dns','{}') RETURNING 1`,
		colls[0], ir, base, gid)
	get := func(path string) (int, string, http.Header) {
		t.Helper()
		res, err := cl.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var b bytes.Buffer
		_, _ = b.ReadFrom(res.Body)
		return res.StatusCode, b.String(), res.Header
	}
	code, md, hdr := get(cp + "/report?format=md")
	if code != 200 || !strings.HasPrefix(hdr.Get("Content-Disposition"), `attachment; filename="rapport-cmnsms-`) {
		t.Fatalf("report md: %d %v", code, hdr)
	}
	for _, want := range []string{
		"# Rapport d'incident : CMNSMS",
		"Détections confirmées : 2 (Élevée : 2)",
		"2 supprimées par règle",
		"**Rapport provisoire** : 1 détections restent à qualifier (Critique : 1)",
		"| Élevée | Webshell | Hayabusa | s75, s92 | 2 |",
		"PHP2Shell",
		"`c2[.]example[.]net`",
		"(bibliothèque globale) | 1 |",
		"`evil[.]example[.]com`",
		"- IOC : done",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("report without %q:\n%s", want, md)
		}
	}
	if strings.Contains(md, "unused") {
		t.Error("unmatched global IOC in report")
	}
	if code, page, hdr := get(cp + "/report"); code != 200 || !strings.HasPrefix(hdr.Get("Content-Type"), "text/html") ||
		!strings.Contains(page, "Rapport d'incident : CMNSMS") {
		t.Fatalf("report html: %d %v", code, hdr)
	}
	if code, _, _ := get(cp + "/report?format=pdf"); code != 400 {
		t.Fatalf("bad format: %d", code)
	}
	if code, _, _ := get("/api/cases/999/report"); code != 404 {
		t.Fatalf("missing case: %d", code)
	}
	if n := exec(`SELECT count(*) FROM audit_log WHERE action='case.report'`); n != 2 {
		t.Fatalf("report audit entries: %d", n)
	}

	// UAC collector (ADR 0017): options validated, stored, build queued.
	var kc collectorRow
	if code := call("POST", "/api/collectors", map[string]any{"name": "srv web", "case_id": caseID, "tool": "uac",
		"options": map[string]any{"uac": map[string]any{"profile": "ir_triage", "start_date": "2026-11-01", "password": "pw"}}}, &kc); code != 201 ||
		kc.OS != "unix" || kc.Arch != "any" || kc.Options.UAC == nil || kc.Options.UAC.StartDate != "2026-11-01" {
		t.Fatalf("collecteur UAC : %d %+v", code, kc)
	}
	if code := call("POST", "/api/collectors", map[string]any{"name": "x", "tool": "uac",
		"options": map[string]any{"uac": map[string]any{"profile": "../x"}}}, nil); code != 400 {
		t.Fatalf("profil UAC invalide : %d", code)
	}
	if n := exec(`SELECT count(*) FROM jobs WHERE kind='collector.build'`); n != 1 {
		t.Fatalf("génération UAC non mise en file : %d", n)
	}

	// MISP / STIX export and import (ADR 0016). The case holds three IOCs,
	// plus the global one that matched; accounts are left out by default.
	exec(`INSERT INTO iocs (case_id, type, value) VALUES ($1,'user','support_388945a0') RETURNING id`, caseID)
	code, body, hdr := get(cp + "/export?format=misp")
	if code != 200 || !strings.HasPrefix(hdr.Get("Content-Disposition"), `attachment; filename="ioc-cmnsms-misp-`) {
		t.Fatalf("export misp: %d %v %s", code, hdr, body)
	}
	var misp struct {
		Event struct {
			Info          string
			ThreatLevelID string `json:"threat_level_id"`
			Tag           []struct{ Name string }
			Attribute     []struct{ Type, Value string }
		}
	}
	if err := json.Unmarshal([]byte(body), &misp); err != nil {
		t.Fatal(err)
	}
	if len(misp.Event.Attribute) != 4 || misp.Event.ThreatLevelID != "1" || misp.Event.Tag[0].Name != "tlp:amber" || strings.Contains(body, "unused") ||
		strings.Contains(body, "support_388945a0") || strings.Contains(body, "s92") {
		t.Fatalf("export misp: %s", body)
	}
	if _, body, _ = get(cp + "/export?format=misp&scope=seen&users=1"); !strings.Contains(body, "c2.example.net") || strings.Contains(body, "evil.example.com") {
		t.Fatalf("export misp scope=seen: %s", body)
	}
	if _, body, _ = get(cp + "/export?format=misp&users=1"); !strings.Contains(body, `"target-user"`) {
		t.Fatalf("export misp users=1: %s", body)
	}
	code, stix, hdr := get(cp + "/export?format=stix&tlp=green")
	if code != 200 || hdr.Get("X-Exported-Indicators") != "4" || !strings.Contains(stix, "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da") {
		t.Fatalf("export stix: %d %v %s", code, hdr, stix)
	}
	for _, bad := range []string{"?format=csv", "?format=stix&tlp=pink", "?format=misp&scope=x"} {
		if code, _, _ := get(cp + "/export" + bad); code != 400 {
			t.Fatalf("export %s: %d", bad, code)
		}
	}
	other := exec(`INSERT INTO cases (name) VALUES ('Autre') RETURNING id`)
	var cimp struct {
		Format          string
		Added, Existing int
		Errors          []map[string]any
	}
	if code := call("POST", "/api/iocs/import", map[string]any{"case_id": other, "text": stix, "severity": "medium"}, &cimp); code != 200 ||
		cimp.Format != "stix" || cimp.Added != 4 || len(cimp.Errors) != 0 {
		t.Fatalf("import stix: %d %+v", code, cimp)
	}
	if src := exec(`SELECT count(*) FROM iocs WHERE case_id=$1 AND source='STIX : CMNSMS' AND severity='medium'`, other); src != 4 {
		t.Fatalf("imported IOCs: %d", src)
	}
	if code := call("POST", "/api/iocs/import", map[string]any{"case_id": other, "text": `{"foo":1}`}, nil); code != 400 {
		t.Fatalf("import unknown JSON: %d", code)
	}
	if n := exec(`SELECT count(*) FROM audit_log WHERE action='case.export'`); n != 4 {
		t.Fatalf("export audit entries: %d", n)
	}

	// Unlocking a protected archive (ADR 0014): the password only transits
	// through a 0600 file, never through the job queue or the audit log.
	up := "/api/collections/" + itoa(colls[1]) + "/unlock"
	// Generated at run time: a literal would be reported by secret scanners.
	pw := map[string]string{"password": "pw-" + strconv.FormatInt(time.Now().UnixNano(), 36)}
	if code := call("POST", up, pw, nil); code != 409 {
		t.Fatalf("unlock without protected archive: %d", code)
	}
	if _, err := pool.Exec(ctx, `UPDATE collections SET meta='{"protected_archives":["ORC/GetThis_Protected.7z"]}' WHERE id=$1`, colls[1]); err != nil {
		t.Fatal(err)
	}
	if code := call("POST", up, map[string]string{"password": ""}, nil); code != 400 {
		t.Fatalf("unlock with empty password: %d", code)
	}
	if code := call("POST", up, pw, nil); code != 202 {
		t.Fatalf("unlock: %d", code)
	}
	pwFile := filepath.Join(svc.UploadDir(colls[1]), analysis.UnlockPasswordFile)
	if st, err := os.Stat(pwFile); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("password file: %v %v", st, err)
	}
	if n := exec(`SELECT count(*) FROM collections WHERE id=$1 AND status='extracting'`, colls[1]); n != 1 {
		t.Fatal("collection not marked extracting")
	}
	if n := exec(`SELECT count(*) FROM jobs WHERE kind='collection.unlock'`); n != 1 {
		t.Fatalf("unlock jobs: %d", n)
	}
	if n := exec(`SELECT (SELECT count(*) FROM jobs WHERE strpos(payload::text, $1) > 0) + (SELECT count(*) FROM audit_log WHERE strpos(details::text, $1) > 0)`, pw["password"]); n != 0 {
		t.Fatal("password leaked into jobs or audit log")
	}
	if code := call("POST", up, pw, nil); code != 409 {
		t.Fatalf("second unlock while extracting: %d", code)
	}

	// Stacking (ADR 0015): rare values of a field across the machines.
	svcRows := map[int][]string{
		0: {`C:\Windows\system32\svchost.exe -k netsvcs`, `C:\Users\alice\AppData\upd.exe`},
		1: {`C:\Windows\system32\svchost.exe -k netsvcs`, `C:\Users\bob\AppData\upd.exe`, `C:\ProgramData\x\evil.exe`, `C:\ProgramData\x\evil.exe`},
	}
	for i, paths := range svcRows {
		sr := exec(`INSERT INTO analysis_runs (collection_id, engine, status) VALUES ($1,'timeline','done') RETURNING id`, colls[i])
		for _, pth := range paths {
			d, _ := json.Marshal(map[string]any{"Name": "svc", "PathName": pth, "Created": "2026-11-13T14:00:00Z"})
			exec(`INSERT INTO events (collection_id, run_id, ts, artifact, message, data) VALUES ($1,$2,$3,'Windows.System.Services','svc',$4) RETURNING id`, colls[i], sr, base, d)
		}
		d, _ := json.Marshal(map[string]any{"fields": map[string]any{"cmdline": fmt.Sprintf("curl http://203.0.113.%d/x", i)}})
		exec(`INSERT INTO events (collection_id, run_id, ts, artifact, message, data) VALUES ($1,$2,$3,'LinuxLogs.Audit','x',$4) RETURNING id`, colls[i], sr, base, d)
	}
	var sf struct {
		Fields []struct {
			Field     string   `json:"field"`
			Path      []string `json:"path"`
			Suggested bool     `json:"suggested"`
		} `json:"fields"`
	}
	if code := call("GET", cp+"/stack/fields?artifact=Windows.System.Services", nil, &sf); code != 200 || len(sf.Fields) == 0 ||
		sf.Fields[0].Field != "PathName" || !sf.Fields[0].Suggested {
		t.Fatalf("stack fields: %d %+v", code, sf)
	}
	call("GET", cp+"/stack/fields?artifact=LinuxLogs.Audit", nil, &sf)
	if len(sf.Fields) != 1 || sf.Fields[0].Field != "fields.cmdline" || len(sf.Fields[0].Path) != 2 {
		t.Fatalf("nested stack fields: %+v", sf)
	}
	type stackOut struct {
		Machines   int   `json:"machines"`
		RareValues int64 `json:"rare_values"`
		Items      []struct {
			Value    string   `json:"value"`
			Example  string   `json:"example"`
			Count    int64    `json:"count"`
			Machines []string `json:"machines"`
		} `json:"items"`
	}
	var so stackOut
	if code := call("GET", cp+"/stack?artifact=Windows.System.Services&field=PathName", nil, &so); code != 200 || so.Machines != 2 ||
		so.RareValues != 3 || len(so.Items) != 3 || so.Items[0].Count != 1 {
		t.Fatalf("stack: %d %+v", code, so)
	}
	if last := so.Items[2]; !strings.Contains(last.Example, "evil.exe") || last.Count != 2 || len(last.Machines) != 1 || last.Machines[0] != "s75" {
		t.Fatalf("stack order (rarest, then fewest rows): %+v", so.Items)
	}
	so = stackOut{}
	call("GET", cp+"/stack?artifact=Windows.System.Services&field=PathName&normalize=1", nil, &so)
	if len(so.Items) != 1 || !strings.Contains(so.Items[0].Value, "evil.exe") {
		t.Fatalf("normalized stack (profile dirs collapsed): %+v", so.Items)
	}
	so = stackOut{}
	call("GET", cp+"/stack?artifact=Windows.System.Services&field=PathName&max_hosts=2&q=svchost", nil, &so)
	if len(so.Items) != 1 || len(so.Items[0].Machines) != 2 || so.Items[0].Count != 2 {
		t.Fatalf("stack max_hosts/q: %+v", so.Items)
	}
	so = stackOut{}
	call("GET", cp+"/stack?artifact=LinuxLogs.Audit&field=fields&field=cmdline", nil, &so)
	if len(so.Items) != 2 {
		t.Fatalf("nested stack: %+v", so.Items)
	}
	if code := call("GET", cp+"/stack?artifact=x", nil, nil); code != 400 {
		t.Fatalf("stack without field: %d", code)
	}
}

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }
