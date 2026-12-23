package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/alexmullins/zip"

	"github.com/hbriffaux/dfir-orc/backend/internal/analysis"
	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/casestest"
)

func TestIntegrationMemExtractAPI(t *testing.T) {
	ctx := context.Background()
	m := casestest.New(t)
	hash, _ := auth.HashPassword("motdepasse-test")
	casestest.User(t, m, "ana", hash, "analyst")
	lec := casestest.User(t, m, "lec", hash, "viewer")
	ca := casestest.Case(t, m, "MEM")
	if err := m.AddMember(ctx, ca.ID, lec, auth.RoleViewer, nil); err != nil {
		t.Fatal(err)
	}
	id := casestest.Collection(t, m, ca, "srv-web01")
	bare := casestest.Collection(t, m, ca, "sans-memoire")
	casestest.Exec(t, ca.DB, `INSERT INTO analysis_runs (collection_id, engine, status, stats) VALUES ($1,'memory','done',$2)`, id,
		`{"images":[{"file":"mem/srv-web01.lime","os":"linux","plugins":{}},{"file":"mem/poste.raw","os":"windows","plugins":{}},{"file":"mem/inconnu.bin","os":"","plugins":{}}]}`)

	ts := httptest.NewServer(testServer(t, m).Handler())
	defer ts.Close()
	login := func(name string) func(method, path string, body, out any) (int, []byte) {
		jar, _ := cookiejar.New(nil)
		cl := &http.Client{Jar: jar}
		call := func(method, path string, body, out any) (int, []byte) {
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
			raw, _ := io.ReadAll(res.Body)
			if out != nil {
				_ = json.Unmarshal(raw, out)
			}
			return res.StatusCode, raw
		}
		if code, _ := call("POST", "/api/auth/login", map[string]string{"username": name, "password": "motdepasse-test"}, nil); code != 200 {
			t.Fatalf("login %s: %d", name, code)
		}
		return call
	}
	ana, viewer := login("ana"), login("lec")
	base := "/api/collections/" + itoa(id) + "/memory/extracts"

	var list struct {
		Images   []memImage   `json:"images"`
		Extracts []memExtract `json:"extracts"`
	}
	if code, _ := viewer("GET", base, nil, &list); code != 200 || len(list.Images) != 3 || len(list.Extracts) != 0 {
		t.Fatalf("list: %d %+v", code, list)
	}
	if len(list.Images[0].Kinds) != 3 || len(list.Images[2].Kinds) != 0 {
		t.Fatalf("kinds: %+v", list.Images)
	}
	if code, _ := ana("GET", "/api/collections/"+itoa(bare)+"/memory/extracts", nil, &list); code != 200 || len(list.Images) != 0 {
		t.Fatalf("collection without memory: %d %+v", code, list)
	}

	// Refusals: reader, missing or unknown image, unknown kind, no process.
	req := map[string]any{"pid": 412, "kind": "exe", "image": "mem/srv-web01.lime", "process": "sshd"}
	if code, _ := viewer("POST", base, req, nil); code != 403 {
		t.Fatalf("reader asked for an extraction: %d", code)
	}
	for name, bad := range map[string]map[string]any{
		"image missing":    {"pid": 412, "kind": "exe"},
		"image unknown":    {"pid": 412, "kind": "exe", "image": "../../etc/passwd"},
		"kind unknown":     {"pid": 412, "kind": "tout", "image": "mem/srv-web01.lime"},
		"os unknown":       {"pid": 412, "kind": "exe", "image": "mem/inconnu.bin"},
		"process missing":  {"kind": "exe", "image": "mem/srv-web01.lime"},
		"process negative": {"pid": -1, "kind": "exe", "image": "mem/srv-web01.lime"},
	} {
		if code, _ := ana("POST", base, bad, nil); code != 400 {
			t.Errorf("%s: %d", name, code)
		}
	}
	if code, _ := ana("POST", "/api/collections/"+itoa(bare)+"/memory/extracts", req, nil); code != 409 {
		t.Errorf("collection without memory: %d", code)
	}

	// Not while the collection is being extracted again.
	casestest.Exec(t, ca.DB, `UPDATE collections SET status='extracting' WHERE id=$1`, id)
	if code, _ := ana("POST", base, req, nil); code != 409 {
		t.Errorf("collection not ready: %d", code)
	}
	casestest.Exec(t, ca.DB, `UPDATE collections SET status='ready' WHERE id=$1`, id)

	var e memExtract
	if code, raw := ana("POST", base, req, &e); code != 202 || e.Status != "queued" || e.PID != 412 || e.OS != "linux" || e.RequestedBy != "ana" || e.Process != "sshd" {
		t.Fatalf("create: %d %s", code, raw)
	} else if bytes.Contains(raw, []byte("token")) {
		t.Fatalf("token sent to the browser: %s", raw)
	}
	if n := casestest.Int(t, m.DB, `SELECT count(*) FROM jobs WHERE kind='memory.extract' AND (payload->>'collection_id')::bigint=$1 AND (payload->>'extract_id')::bigint=$2`, id, e.ID); n != 1 {
		t.Fatalf("%d jobs", n)
	}
	if code, _ := ana("POST", base, req, nil); code != 409 {
		t.Fatalf("same extraction asked twice: %d", code)
	}
	// Another kind for the same process is another extraction.
	var inj memExtract
	req["kind"] = "injected"
	if code, _ := ana("POST", base, req, &inj); code != 202 {
		t.Fatalf("second kind: %d", code)
	}
	// No more than a few at a time for one collection, nor too many kept.
	maxMemExtractsWaiting, maxMemExtractsKept = 2, 3
	t.Cleanup(func() { maxMemExtractsWaiting, maxMemExtractsKept = 8, 200 })
	other := map[string]any{"pid": 500, "kind": "exe", "image": "mem/srv-web01.lime"}
	if code, raw := ana("POST", base, other, nil); code != 409 || !bytes.Contains(raw, []byte("en attente")) {
		t.Fatalf("third extraction waiting: %d %s", code, raw)
	}
	dl := base + "/" + itoa(e.ID) + "/download"
	if code, _ := ana("GET", dl, nil, nil); code != 409 {
		t.Fatalf("download before the end: %d", code)
	}
	if code, _ := ana("DELETE", base+"/"+itoa(e.ID), nil, nil); code != 409 {
		t.Fatalf("deleted while queued: %d", code)
	}

	// What the job leaves when it is done.
	var token string
	if err := ca.DB.QueryRow(ctx, `SELECT token FROM memory_extracts WHERE id=$1`, e.ID).Scan(&token); err != nil || len(token) != 32 {
		t.Fatalf("token %q %v", token, err)
	}
	dir := analysis.MemExtractDir(ca, id, token)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	content := []byte("\x7fELF contenu fictif")
	if err := os.WriteFile(filepath.Join(dir, "pid.412.sshd.0x55d0.dmp"), content, 0o600); err != nil {
		t.Fatal(err)
	}
	casestest.Exec(t, ca.DB, `UPDATE memory_extracts SET status='done', finished_at=now(), files=$2 WHERE id=$1`, e.ID,
		`[{"name":"pid.412.sshd.0x55d0.dmp","size":19,"sha256":"00"}]`)
	casestest.Exec(t, ca.DB, `UPDATE memory_extracts SET status='failed', error='symboles absents' WHERE id=$1`, inj.ID)

	// Nothing waits any more, but three are kept at most.
	var third memExtract
	if code, _ := ana("POST", base, other, &third); code != 202 {
		t.Fatalf("extraction once the others are over: %d", code)
	}
	casestest.Exec(t, ca.DB, `UPDATE memory_extracts SET status='done' WHERE id=$1`, third.ID)
	other["pid"] = 501
	if code, raw := ana("POST", base, other, nil); code != 409 || !bytes.Contains(raw, []byte("supprimez")) {
		t.Fatalf("fourth extraction kept: %d %s", code, raw)
	}
	if code, _ := ana("DELETE", base+"/"+itoa(third.ID), nil, nil); code != 204 {
		t.Fatalf("delete of an extraction without files: %d", code)
	}
	if code, _ := viewer("GET", base, nil, &list); code != 200 || len(list.Extracts) != 2 || list.Extracts[1].Size != 19 || list.Extracts[0].Error != "symboles absents" {
		t.Fatalf("list after: %d %+v", code, list.Extracts)
	}
	if code, _ := viewer("GET", dl, nil, nil); code != 403 {
		t.Fatalf("reader downloaded: %d", code)
	}
	if code, _ := ana("GET", "/api/collections/"+itoa(bare)+"/memory/extracts/"+itoa(e.ID)+"/download", nil, nil); code != 404 {
		t.Fatalf("extraction read through another collection: %d", code)
	}
	code, raw := ana("GET", dl, nil, nil)
	if code != 200 {
		t.Fatalf("download: %d %s", code, raw)
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil || len(zr.File) != 1 || zr.File[0].Name != "pid.412.sshd.0x55d0.dmp" || !zr.File[0].IsEncrypted() {
		t.Fatalf("archive: %v %+v", err, zr)
	}
	if bytes.Contains(raw, content) {
		t.Fatal("content readable in the archive")
	}
	zr.File[0].SetPassword(MemExtractPassword)
	rc, err := zr.File[0].Open()
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(rc)
	if err != nil || !bytes.Equal(got, content) {
		t.Fatalf("content %q %v", got, err)
	}
	if code, _ := ana("GET", base+"/"+itoa(inj.ID)+"/download", nil, nil); code != 409 {
		t.Fatalf("download of a failed extraction: %d", code)
	}

	if code, _ := viewer("DELETE", base+"/"+itoa(e.ID), nil, nil); code != 403 {
		t.Fatalf("reader deleted: %d", code)
	}
	if code, _ := ana("DELETE", base+"/"+itoa(e.ID), nil, nil); code != 204 {
		t.Fatalf("delete: %d", code)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("files left: %v", err)
	}
	if code, _ := ana("GET", dl, nil, nil); code != 404 {
		t.Fatalf("download after deletion: %d", code)
	}
	// Request, download and deletion are in the journal of the case, bound
	// to the collection (they follow it and are redacted with it).
	if n := casestest.Int(t, ca.DB, `SELECT count(*) FROM audit_log WHERE action LIKE 'collection.memory_extract%' AND (details->>'id')::bigint=$1`, id); n != 6 {
		t.Fatalf("%d audit entries", n)
	}
}
