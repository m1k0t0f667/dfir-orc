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
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hbriffaux/dfir-orc/backend/internal/active"
	"github.com/hbriffaux/dfir-orc/backend/internal/analysis"
	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/cases"
	"github.com/hbriffaux/dfir-orc/backend/internal/casestest"
	"github.com/hbriffaux/dfir-orc/backend/internal/config"
	"github.com/hbriffaux/dfir-orc/backend/internal/jobs"
	"github.com/hbriffaux/dfir-orc/backend/internal/purge"
	"github.com/hbriffaux/dfir-orc/backend/internal/settings"
	"github.com/hbriffaux/dfir-orc/backend/internal/sources"
	"github.com/hbriffaux/dfir-orc/backend/internal/transfer"
)

// testServer serves the API on the cases of a test.
func testServer(t *testing.T, m *cases.Manager) *Server {
	t.Helper()
	cfg := &config.Config{DataDir: filepath.Dir(m.Root), MaxUploadBytes: 1 << 30, APITokenMaxDays: 90}
	q := jobs.New(m.DB)
	an := &analysis.Service{DB: m.DB, Cases: m, Q: q, Active: active.New(), Reg: sources.NewRegistry(m.DB, nil, t.TempDir(), "")}
	an.Yara = analysis.NewYara(m.DB, an.Reg, t.TempDir())
	authSvc := &auth.Service{DB: m.DB, TTL: time.Hour}
	if err := authSvc.EnsureRoles(context.Background()); err != nil {
		t.Fatal(err)
	}
	return &Server{Cfg: cfg, DB: m.DB, Auth: authSvc, Analysis: an, Q: q, Reg: an.Reg,
		Settings: &settings.Store{DB: m.DB}, Cases: m, Purge: purge.New(m, an.Active, 0),
		Mover: &transfer.Mover{Cases: m, Analysis: an, Q: q, Active: an.Active}}
}

// Deletion of a case through the API, while a collection is being uploaded.
func TestIntegrationDeletionAPI(t *testing.T) {
	ctx := context.Background()
	m := casestest.New(t)
	casestest.NoRecycle(t, m.DB)
	hash, _ := auth.HashPassword("motdepasse-test")
	casestest.User(t, m, "chef", hash, "admin")
	ana := casestest.User(t, m, "ana", hash, "analyst")
	inc := casestest.Case(t, m, "INC-1")
	if err := m.AddMember(context.Background(), inc.ID, ana, auth.RoleAnalyst, nil); err != nil {
		t.Fatal(err)
	}
	srv := testServer(t, m)
	svc, del := srv.Analysis, srv.Purge
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	login := func(user string) func(method, path, ctype string, body io.Reader) (int, string) {
		jar, _ := cookiejar.New(nil)
		cl := &http.Client{Jar: jar}
		call := func(method, path, ctype string, body io.Reader) (int, string) {
			req, _ := http.NewRequest(method, ts.URL+path, body)
			req.Header.Set(auth.CSRFHeader, "test")
			req.Header.Set("Content-Type", ctype)
			res, err := cl.Do(req)
			if err != nil {
				return 0, err.Error()
			}
			defer res.Body.Close()
			b, _ := io.ReadAll(res.Body)
			return res.StatusCode, string(b)
		}
		if st, b := call("POST", "/api/auth/login", "application/json", strings.NewReader(`{"username":"`+user+`","password":"motdepasse-test"}`)); st != 200 {
			t.Fatalf("login: %d %s", st, b)
		}
		return call
	}
	admin, analyst := login("chef"), login("ana")
	js := "application/json"

	for _, x := range []struct {
		call func(string, string, string, io.Reader) (int, string)
		body string
		want int
	}{{analyst, `{"name":"INC-1"}`, 403}, {admin, ``, 400}, {admin, `{"name":"INC-2"}`, 400}} {
		if st, b := x.call("DELETE", "/api/cases/1", js, strings.NewReader(x.body)); st != x.want {
			t.Fatalf("DELETE %q = %d %s, want %d", x.body, st, b, x.want)
		}
	}

	// An upload that never ends by itself.
	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	upload := make(chan string, 1)
	go func() {
		st, b := analyst("POST", "/api/collections", mw.FormDataContentType(), pr)
		upload <- fmt.Sprint(st, " ", b)
		_ = pr.Close()
	}()
	go func() {
		_ = mw.WriteField("case_id", "1")
		f, _ := mw.CreateFormFile("file", "preuve.zip")
		for {
			if _, err := f.Write(bytes.Repeat([]byte("x"), 1<<16)); err != nil {
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if st, err := os.Stat(inc.UploadDir(1) + "/preuve.zip"); err == nil && st.Size() > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("upload did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}

	st, b := admin("DELETE", "/api/cases/1", js, strings.NewReader(`{"name":"INC-1"}`))
	if st != 202 {
		t.Fatalf("DELETE = %d %s", st, b)
	}
	if st, _ := admin("GET", "/api/cases/1", js, nil); st != 404 {
		t.Fatalf("case being deleted still served: %d", st)
	}
	if err := del.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-upload:
		t.Log("upload ended:", r)
	case <-time.After(10 * time.Second):
		t.Fatal("upload not stopped")
	}
	if _, err := os.Lstat(inc.CollectionDir(1)); !os.IsNotExist(err) {
		t.Fatalf("files left by the upload: %v", err)
	}
	_, b = admin("GET", "/api/deletions", js, nil)
	var list struct {
		Items   []purge.Deletion `json:"items"`
		Orphans []string         `json:"orphans"`
	}
	if err := json.Unmarshal([]byte(b), &list); err != nil || len(list.Items) != 1 || list.Items[0].Status != "done" || len(list.Orphans) != 0 {
		t.Fatalf("deletions %s", b)
	}
	if st, b := admin("GET", "/api/deletions/1/report", js, nil); st != 200 || !strings.Contains(b, "Procès-verbal") || strings.Contains(b, "INC-1") {
		t.Fatalf("report %d %s", st, b)
	}
	// Leftover work on a deleted collection ends quietly and writes nothing.
	if err := svc.Ingest(ctx, []byte(`{"collection_id":1}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(inc.CollectionDir(1)); !os.IsNotExist(err) {
		t.Fatal("ingestion recreated the files")
	}
}
