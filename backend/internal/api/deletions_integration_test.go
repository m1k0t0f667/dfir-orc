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
	"strings"
	"testing"
	"time"

	"github.com/hbriffaux/dfir-orc/backend/internal/active"
	"github.com/hbriffaux/dfir-orc/backend/internal/analysis"
	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/config"
	"github.com/hbriffaux/dfir-orc/backend/internal/db"
	"github.com/hbriffaux/dfir-orc/backend/internal/jobs"
	"github.com/hbriffaux/dfir-orc/backend/internal/purge"
)

// Deletion of a case through the API, while a collection is being uploaded.
func TestIntegrationDeletionAPI(t *testing.T) {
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
	hash, _ := auth.HashPassword("motdepasse-test")
	for _, q := range []string{
		`TRUNCATE users, cases, collections, collectors, jobs, audit_log, deletions RESTART IDENTITY CASCADE`,
		`ALTER SYSTEM SET wal_recycle=off`, `SELECT pg_reload_conf()`,
		`INSERT INTO users (username, password_hash, role) VALUES ('chef','` + hash + `','admin'), ('ana','` + hash + `','analyst')`,
		`INSERT INTO cases (name) VALUES ('INC-1')`,
	} {
		if _, err := pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(300 * time.Millisecond)
	cfg := &config.Config{DataDir: t.TempDir(), MaxUploadBytes: 1 << 30}
	svc := &analysis.Service{DB: pool, Q: jobs.New(pool), Root: cfg.Path("collections"), Active: active.New()}
	del := purge.New(pool, svc.Active, svc.Root, cfg.Path("collectors"), 0)
	srv := &Server{Cfg: cfg, DB: pool, Auth: &auth.Service{DB: pool, TTL: time.Hour}, Analysis: svc, Q: svc.Q, Purge: del}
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
		if st, err := os.Stat(svc.UploadDir(1) + "/preuve.zip"); err == nil && st.Size() > 0 {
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
	if _, err := os.Lstat(svc.CollectionDir(1)); !os.IsNotExist(err) {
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
	if _, err := os.Lstat(svc.CollectionDir(1)); !os.IsNotExist(err) {
		t.Fatal("ingestion recreated the files")
	}
}
