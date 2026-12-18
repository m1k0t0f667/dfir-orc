package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// fakeAPI mimics the parts of the DFIR Lab API used by the tools.
type fakeAPI struct {
	mu        sync.Mutex
	logins    int
	expireNow bool // next authenticated call returns 401 once
	uploads   []string
	polls     int
}

func (f *fakeAPI) handler(t *testing.T) http.Handler {
	mux := http.NewServeMux()
	auth := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			f.mu.Lock()
			expired := f.expireNow
			f.expireNow = false
			f.mu.Unlock()
			if c, err := r.Cookie("dfirlab_session"); err != nil || c.Value != "ok" || expired {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"authentification requise"}`))
				return
			}
			if r.Method != http.MethodGet && r.Header.Get("X-Requested-With") == "" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			h(w, r)
		}
	}
	mux.HandleFunc("POST /api/auth/login", func(w http.ResponseWriter, r *http.Request) {
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in["username"] != "analyste" || in["password"] != "secret" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"identifiants invalides"}`))
			return
		}
		f.mu.Lock()
		f.logins++
		f.mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "dfirlab_session", Value: "ok", Path: "/"})
		_, _ = w.Write([]byte(`{"id":1}`))
	})
	mux.HandleFunc("GET /api/cases/4/report", auth(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("format") != "md" {
			http.Error(w, "format", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		_, _ = w.Write([]byte("# Rapport d'incident : X\n"))
	}))
	mux.HandleFunc("POST /api/collectors", auth(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		body["id"], body["status"] = 9, "queued"
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(body)
	}))
	mux.HandleFunc("GET /api/cases/4/export", auth(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"type":"bundle","format":%q,"tlp":%q,"scope":%q}`, q.Get("format"), q.Get("tlp"), q.Get("scope"))
	}))
	mux.HandleFunc("GET /api/cases/4/stack/fields", auth(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"fields": []map[string]any{
			{"field": "fields.cmdline", "path": []string{"fields", "cmdline"}},
			{"field": "file", "path": []string{"file"}},
		}})
	}))
	mux.HandleFunc("GET /api/cases/4/stack", auth(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"field": r.URL.Query()["field"], "normalize": r.URL.Query().Get("normalize"),
			"max_hosts": r.URL.Query().Get("max_hosts")})
	}))
	mux.HandleFunc("GET /api/cases", auth(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[{"id":3,"name":"CMNSMS","collections":4}]`))
	}))
	mux.HandleFunc("POST /api/collections", auth(func(w http.ResponseWriter, r *http.Request) {
		mr, err := r.MultipartReader()
		if err != nil {
			t.Error(err)
			return
		}
		var order []string
		for {
			p, err := mr.NextPart()
			if err == io.EOF {
				break
			}
			b, _ := io.ReadAll(p)
			order = append(order, p.FormName()+"="+string(b))
		}
		f.mu.Lock()
		f.uploads = order
		f.mu.Unlock()
		_, _ = w.Write([]byte(`{"id":9,"status":"uploaded","meta":{"big":"x"}}`))
	}))
	mux.HandleFunc("GET /api/collections/9", auth(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.polls++
		n := f.polls
		f.mu.Unlock()
		status, active := "extracting", 0
		if n >= 2 {
			status, active = "ready", 2
		}
		if n >= 3 {
			active = 0
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": 9, "status": status, "active_runs": active,
			"runs": []map[string]any{{"engine": "weblogs", "status": "done", "stats": map[string]any{"detections": 2}, "log": "long"}},
			"meta": map[string]any{"sealed_with": "APHP", "client_info": map[string]any{"huge": true}}})
	}))
	mux.HandleFunc("GET /api/collections/9/findings", auth(func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query()["severity"]; strings.Join(got, ",") != "high,critical" || r.URL.Query().Get("engine") != "weblogs" {
			t.Errorf("query %v", r.URL.Query())
		}
		_, _ = w.Write([]byte(`{"total":1,"items":[{"id":1,"rule_title":"Exploitation probable PHP2Shell","severity":"high","data":{"raw":"..."}}]}`))
	}))
	mux.HandleFunc("GET /api/collections/9/files/download", auth(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("log content"))
	}))
	return mux
}

func session(t *testing.T, api *fakeAPI, dl string) *mcp.ClientSession {
	t.Helper()
	ts := httptest.NewServer(api.handler(t))
	t.Cleanup(ts.Close)
	c, err := NewClient(ts.URL, "", "analyste", "secret")
	if err != nil {
		t.Fatal(err)
	}
	srv := New(c, Options{DownloadDir: dl})
	st, ct := mcp.NewInMemoryTransports()
	ctx := context.Background()
	if _, err := srv.Connect(ctx, st, nil); err != nil {
		t.Fatal(err)
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close() })
	return cs
}

func call(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) map[string]any {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		b, _ := json.Marshal(res.Content)
		t.Fatalf("%s: tool error %s", name, b)
	}
	b, _ := json.Marshal(res.StructuredContent)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	return out
}

func TestToolsListed(t *testing.T) {
	cs := session(t, &fakeAPI{}, t.TempDir())
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, tool := range res.Tools {
		names[tool.Name] = true
		if tool.Description == "" || tool.InputSchema == nil {
			t.Errorf("%s: missing description or schema", tool.Name)
		}
		if strings.Contains(tool.Name, "delete") {
			t.Errorf("destructive tool exposed: %s", tool.Name)
		}
	}
	for _, n := range []string{"list_cases", "create_case", "upload_collection", "wait_for_collection", "analyze_collection",
		"collection_report", "findings_summary", "list_findings", "search_timeline", "list_files", "download_file", "build_collector",
		"download_collector", "list_sources", "dashboard", "case_report", "stack_values", "export_iocs"} {
		if !names[n] {
			t.Errorf("missing tool %s", n)
		}
	}
}

func TestLoginAndReloginOn401(t *testing.T) {
	api := &fakeAPI{}
	cs := session(t, api, t.TempDir())
	out := call(t, cs, "list_cases", nil)
	if cases, _ := out["cases"].([]any); len(cases) != 1 {
		t.Fatalf("cases: %v", out)
	}
	api.mu.Lock()
	api.expireNow = true
	api.mu.Unlock()
	call(t, cs, "list_cases", nil)
	if api.logins != 2 {
		t.Fatalf("expected a transparent re-login, logins=%d", api.logins)
	}
}

func TestUploadFieldsBeforeFile(t *testing.T) {
	api := &fakeAPI{}
	cs := session(t, api, t.TempDir())
	f := filepath.Join(t.TempDir(), "Collection-APHP-triage-s75.zip")
	if err := os.WriteFile(f, []byte("ZIPDATA"), 0o644); err != nil {
		t.Fatal(err)
	}
	out := call(t, cs, "upload_collection", map[string]any{"path": f, "case_id": 3, "name": "s75"})
	if out["id"] != float64(9) || out["meta"] != nil {
		t.Fatalf("upload result %v", out)
	}
	got := strings.Join(api.uploads, "|")
	if got != "case_id=3|name=s75|file=ZIPDATA" {
		t.Fatalf("multipart order: %s", got)
	}
}

func TestWaitFindingsAndDownload(t *testing.T) {
	pollInterval = 10 * time.Millisecond
	api := &fakeAPI{}
	dl := t.TempDir()
	cs := session(t, api, dl)

	w := call(t, cs, "wait_for_collection", map[string]any{"id": 9, "timeout_seconds": 5})
	if w["finished"] != true || w["status"] != "ready" || w["sealed_with"] != "APHP" || w["meta"] != nil {
		t.Fatalf("wait: %v", w)
	}
	if api.polls != 3 {
		t.Fatalf("polls=%d", api.polls)
	}

	fd := call(t, cs, "list_findings", map[string]any{"id": 9, "severity": []string{"high", "critical"}, "engine": "weblogs"})
	items, _ := fd["findings"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["data"] != nil {
		t.Fatalf("findings must be returned without data by default: %v", fd)
	}

	d := call(t, cs, "download_file", map[string]any{"id": 9, "path": "uploads/file/var/log/httpd/../../../../ssl_error_log"})
	saved, _ := d["saved_to"].(string)
	if !strings.HasPrefix(saved, dl+string(filepath.Separator)) || filepath.Base(saved) != "ssl_error_log" {
		t.Fatalf("download escaped the download dir: %s", saved)
	}
	if b, _ := os.ReadFile(saved); string(b) != "log content" {
		t.Fatalf("content %q", b)
	}
}

func TestBadCredentialsReported(t *testing.T) {
	api := &fakeAPI{}
	ts := httptest.NewServer(api.handler(t))
	defer ts.Close()
	c, _ := NewClient(ts.URL, "", "analyste", "wrong")
	var out any
	err := c.JSON(context.Background(), "GET", "/cases", nil, nil, &out)
	if err == nil || !strings.Contains(err.Error(), "identifiants invalides") {
		t.Fatalf("err=%v", err)
	}
}

func TestCaseReport(t *testing.T) {
	cs := session(t, &fakeAPI{}, t.TempDir())
	r := call(t, cs, "case_report", map[string]any{"id": 4})
	if r["markdown"] != "# Rapport d'incident : X\n" {
		t.Fatalf("report: %v", r)
	}
}

func TestStackValues(t *testing.T) {
	cs := session(t, &fakeAPI{}, t.TempDir())
	r := call(t, cs, "stack_values", map[string]any{"case_id": 4, "artifact": "LinuxLogs.Audit"})
	if f, _ := r["field"].([]any); len(f) != 2 || f[0] != "fields" || f[1] != "cmdline" || r["normalize"] != "1" || r["max_hosts"] != "1" {
		t.Fatalf("champ suggéré : %v", r)
	}
	r = call(t, cs, "stack_values", map[string]any{"case_id": 4, "artifact": "LinuxLogs.Audit", "field": "file", "exact": true, "max_hosts": 2})
	if f, _ := r["field"].([]any); len(f) != 1 || f[0] != "file" || r["normalize"] != "" || r["max_hosts"] != "2" {
		t.Fatalf("champ explicite : %v", r)
	}
}

func TestExportIOCs(t *testing.T) {
	cs := session(t, &fakeAPI{}, t.TempDir())
	r := call(t, cs, "export_iocs", map[string]any{"case_id": 4, "format": "stix", "tlp": "green", "seen": true})
	doc, _ := r["document"].(map[string]any)
	if doc["type"] != "bundle" || doc["format"] != "stix" || doc["tlp"] != "green" || doc["scope"] != "seen" {
		t.Fatalf("export : %v", r)
	}
}

func TestBuildUACCollector(t *testing.T) {
	cs := session(t, &fakeAPI{}, t.TempDir())
	r := call(t, cs, "build_collector", map[string]any{"uac_profile": "full", "case_id": 4})
	if r["tool"] != "uac" || r["name"] != "uac-full" || r["case_id"] != float64(4) || r["options"] != nil {
		t.Fatalf("collecteur UAC : %v", r)
	}
}

// With an API token, no sign-in: the token goes with every request, and a
// refused token is reported as such.
func TestAPIToken(t *testing.T) {
	var logins int
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/auth/login" {
			logins++
		}
		if r.Header.Get("Authorization") != "Bearer dfl_bon" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`[{"id":1}]`))
	}))
	defer ts.Close()
	if _, err := NewClient(ts.URL, "pas-un-jeton", "", ""); err == nil {
		t.Error("token without its prefix accepted")
	}
	if _, err := NewClient(ts.URL, "", "", ""); err == nil {
		t.Error("no credentials accepted")
	}
	c, err := NewClient(ts.URL, "dfl_bon", "", "")
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	if err := c.JSON(context.Background(), "GET", "/cases", nil, nil, &out); err != nil || len(out) != 1 {
		t.Fatalf("%v %v", out, err)
	}
	c, _ = NewClient(ts.URL, "dfl_revoque", "", "")
	if err := c.JSON(context.Background(), "GET", "/cases", nil, nil, &out); err == nil || !strings.Contains(err.Error(), "jeton d'API refusé") {
		t.Errorf("err=%v", err)
	}
	if logins != 0 {
		t.Errorf("%d sign-ins with a token", logins)
	}
}
