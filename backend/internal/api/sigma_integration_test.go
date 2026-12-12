package api

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/hbriffaux/dfir-orc/backend/internal/analysis"
	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/config"
	"github.com/hbriffaux/dfir-orc/backend/internal/db"
	"github.com/hbriffaux/dfir-orc/backend/internal/jobs"
	"github.com/hbriffaux/dfir-orc/backend/internal/sources"
)

const sigmaWeb = `title: ToolShell maison
logsource:
  category: webserver
detection:
  sel:
    cs-uri-stem|endswith: /spinstall0.aspx
  condition: sel
level: high
`

const sigmaWin = `title: IIS module ajouté (maison)
logsource:
  product: windows
  service: iis-configuration
detection:
  sel:
    EventID: 29
  condition: sel
level: medium
`

// Analyst Sigma rules: import (files and zip), validation report, toggle,
// replace, export, and analyses of the concerned engines marked outdated.
//
//	DFIRLAB_TEST_DB=postgres://postgres:test@127.0.0.1:55432/t go test ./internal/api -run IntegrationSigma -v
func TestIntegrationSigmaRules(t *testing.T) {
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
	if _, err := pool.Exec(ctx, `TRUNCATE users, cases, collections, sigma_rules, jobs, audit_log RESTART IDENTITY CASCADE`); err != nil {
		t.Fatal(err)
	}
	hash, _ := auth.HashPassword("motdepasse-test")
	if _, err := pool.Exec(ctx, `INSERT INTO users (username, password_hash, role) VALUES ('ana',$1,'analyst')`, hash); err != nil {
		t.Fatal(err)
	}
	var collID int64
	if err := pool.QueryRow(ctx, `INSERT INTO collections (name, original_filename, hostname, status) VALUES ('sp01','a.7z','SP01','ready') RETURNING id`).Scan(&collID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO analysis_runs (collection_id, engine, status, source_versions) VALUES
		($1,'weblogs','done','{}'), ($1,'chainsaw','done','{}'), ($1,'timeline','done','{}')`, collID); err != nil {
		t.Fatal(err)
	}

	svc := &analysis.Service{DB: pool, Q: jobs.New(pool), Root: t.TempDir(), Reg: sources.NewRegistry(pool, nil, t.TempDir(), "")}
	srv := &Server{Cfg: &config.Config{}, DB: pool, Auth: &auth.Service{DB: pool, TTL: time.Hour}, Analysis: svc, Q: svc.Q}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	jar, _ := cookiejar.New(nil)
	cl := &http.Client{Jar: jar}
	send := func(method, path, ctype string, body []byte, out any) int {
		t.Helper()
		req, _ := http.NewRequest(method, ts.URL+path, bytes.NewReader(body))
		req.Header.Set("X-Requested-With", "test")
		req.Header.Set("Content-Type", ctype)
		res, err := cl.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		if out != nil {
			if bp, ok := out.(*[]byte); ok {
				*bp = b
			} else if err := json.Unmarshal(b, out); err != nil {
				t.Fatalf("%s %s: %v (%s)", method, path, err, b)
			}
		}
		return res.StatusCode
	}
	call := func(method, path string, body any, out any) int {
		t.Helper()
		b, _ := json.Marshal(body)
		return send(method, path, "application/json", b, out)
	}
	if code := call("POST", "/api/auth/login", map[string]string{"username": "ana", "password": "motdepasse-test"}, nil); code != 200 {
		t.Fatalf("login: %d", code)
	}

	upload := func(path string, files map[string][]byte, out any) int {
		t.Helper()
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		for name, data := range files {
			fw, _ := mw.CreateFormFile("files", name)
			fw.Write(data)
		}
		mw.Close()
		return send("POST", path, mw.FormDataContentType(), buf.Bytes(), out)
	}
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	for name, content := range map[string]string{
		"rules/windows/iis_module.yml": sigmaWin,
		"rules/broken.yml":             "title: Cassée\nlogsource:\n  category: webserver\n",
		"__MACOSX/rules/._x.yml":       "junk",
		"README.md":                    "ignored",
	} {
		fw, _ := zw.Create(name)
		fw.Write([]byte(content))
	}
	zw.Close()

	var rep struct {
		Created, Updated int
		Items            []sigmaImportItem
	}
	if code := upload("/api/sigma-rules/import", map[string][]byte{"toolshell.yml": []byte(sigmaWeb), "pack.zip": zbuf.Bytes()}, &rep); code != 200 {
		t.Fatalf("import: %d", code)
	}
	if rep.Created != 2 || len(rep.Items) != 3 {
		t.Fatalf("import report: %+v", rep)
	}
	for _, it := range rep.Items {
		if strings.HasSuffix(it.File, "broken.yml") != (it.Status == "error") {
			t.Errorf("item %+v", it)
		}
	}
	if code := upload("/api/sigma-rules/import", map[string][]byte{"x.txt": []byte("x")}, nil); code != 400 {
		t.Errorf("non-yml upload: %d", code)
	}

	var list []sigmaRule
	call("GET", "/api/sigma-rules", nil, &list)
	if len(list) != 2 {
		t.Fatalf("list: %+v", list)
	}
	engines := map[string]string{}
	for _, r := range list {
		engines[r.Name] = r.Rules[0].Engine
	}
	if engines["ToolShell maison"] != "weblogs" || engines["IIS module ajouté (maison)"] != "chainsaw" {
		t.Fatalf("engines: %v", engines)
	}

	// The weblogs and chainsaw results are now outdated, not the timeline.
	out, err := svc.Outdated(ctx, collID)
	if err != nil {
		t.Fatal(err)
	}
	if !out["weblogs"] || !out["chainsaw"] || out["timeline"] {
		t.Fatalf("outdated: %v", out)
	}

	// Same name again: refused unless replace=1; identical content: unchanged.
	changed := []byte(strings.Replace(sigmaWeb, "level: high", "level: critical", 1))
	upload("/api/sigma-rules/import", map[string][]byte{"a.yml": changed}, &rep)
	if rep.Items[0].Status != "error" {
		t.Fatalf("duplicate name accepted: %+v", rep.Items)
	}
	upload("/api/sigma-rules/import?replace=1", map[string][]byte{"a.yml": changed}, &rep)
	if rep.Updated != 1 {
		t.Fatalf("replace: %+v", rep)
	}
	upload("/api/sigma-rules/import?replace=1", map[string][]byte{"a.yml": changed}, &rep)
	if rep.Items[0].Status != "unchanged" {
		t.Fatalf("unchanged: %+v", rep.Items)
	}

	var bad struct {
		Valid bool
		Error string
	}
	call("POST", "/api/sigma-rules/validate", map[string]string{"content": "title: x\ndetection: ["}, &bad)
	if bad.Valid || bad.Error == "" {
		t.Fatalf("validate: %+v", bad)
	}
	if code := call("POST", "/api/sigma-rules", map[string]string{"content": "title: x\n"}, nil); code != 400 {
		t.Errorf("invalid create: %d", code)
	}
	if code := call("PATCH", "/api/sigma-rules/"+itoa(list[0].ID), map[string]bool{"enabled": false}, nil); code != 204 {
		t.Errorf("toggle: %d", code)
	}

	var zipBytes []byte
	send("GET", "/api/sigma-rules/export", "", nil, &zipBytes)
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil || len(zr.File) != 2 {
		t.Fatalf("export: %v %d", err, len(zipBytes))
	}
}
