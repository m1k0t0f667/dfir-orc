package analysis

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/hbriffaux/dfir-orc/backend/internal/casestest"
	"github.com/hbriffaux/dfir-orc/backend/internal/jobs"
)

// fakeArchive is a stand-in 7z: its content is "pw:<password>[;nested]".
// Extraction checks the password like 7-Zip and writes a marker file, plus
// a nested archive when asked.
func fakeExtract(_ context.Context, archive, dest, password string, _ *extractStats) error {
	b, err := os.ReadFile(archive)
	if err != nil {
		return err
	}
	parts := strings.Split(string(b), ";")
	if strings.TrimPrefix(parts[0], "pw:") != password {
		_ = os.MkdirAll(dest, 0o755)
		_ = os.WriteFile(filepath.Join(dest, "partial"), nil, 0o600)
		return errors.New("Data Error in encrypted file. Wrong password?")
	}
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dest, "extracted.txt"), []byte(filepath.Base(archive)), 0o600); err != nil {
		return err
	}
	if len(parts) > 1 && parts[1] == "nested" {
		return os.WriteFile(filepath.Join(dest, "inner.7z"), []byte(parts[0]), 0o600)
	}
	return nil
}

func writeFile(t *testing.T, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestResolveArchive(t *testing.T) {
	files := t.TempDir()
	writeFile(t, filepath.Join(files, "ORC_W_host_Detail/GetThis_Protected.7z"), "x")
	if p, err := resolveArchive(files, "ORC_W_host_Detail/GetThis_Protected.7z"); err != nil || !strings.HasSuffix(p, "ORC_W_host_Detail/GetThis_Protected.7z") {
		t.Errorf("chemin relatif : %s %v", p, err)
	}
	// Older collections recorded only the file name.
	if p, err := resolveArchive(files, "GetThis_Protected.7z"); err != nil || !strings.HasSuffix(p, "ORC_W_host_Detail/GetThis_Protected.7z") {
		t.Errorf("nom seul : %s %v", p, err)
	}
	for _, bad := range []string{"../etc/passwd", "/etc/passwd", "a/../../x.7z", "absent/GetThis_Protected.7z"} {
		if _, err := resolveArchive(files, bad); err == nil {
			t.Errorf("%s accepté", bad)
		}
	}
	writeFile(t, filepath.Join(files, "other/GetThis_Protected.7z"), "x")
	if _, err := resolveArchive(files, "GetThis_Protected.7z"); err == nil {
		t.Error("nom ambigu accepté")
	}
}

func TestUnlockArchives(t *testing.T) {
	files := t.TempDir()
	rel := "ORC_W_host_Detail/GetThis_Protected.7z"
	writeFile(t, filepath.Join(files, rel), "pw:s3cret;nested")

	done, err := unlockArchives(context.Background(), files, []string{rel}, "mauvais", fakeExtract, &extractStats{})
	if !errors.Is(err, ErrWrongPassword) || len(done) != 0 {
		t.Fatalf("mauvais mot de passe : %v %v", done, err)
	}
	if !fileExists(filepath.Join(files, rel)) || dirExists(filepath.Join(files, "ORC_W_host_Detail/GetThis_Protected")) {
		t.Fatal("l'archive doit rester et la sortie partielle disparaître")
	}

	done, err = unlockArchives(context.Background(), files, []string{rel}, "s3cret", fakeExtract, &extractStats{})
	if err != nil || !reflect.DeepEqual(done, []string{rel}) {
		t.Fatalf("déverrouillage : %v %v", done, err)
	}
	out := filepath.Join(files, "ORC_W_host_Detail/GetThis_Protected")
	if !fileExists(filepath.Join(out, "extracted.txt")) || !fileExists(filepath.Join(out, "inner", "extracted.txt")) {
		t.Fatal("contenu (et archive imbriquée) non extrait")
	}
	if fileExists(filepath.Join(files, rel)) || fileExists(filepath.Join(out, "inner.7z")) {
		t.Fatal("les archives extraites doivent être supprimées")
	}
}

func TestApplyUnlock(t *testing.T) {
	meta := map[string]any{"protected_archives": []any{"a/GetThis_Protected.7z", "b/GetThis_Protected.7z"}, "unlock_error": "ancien"}
	applyUnlock(meta, ProtectedArchives(meta), []string{"a/GetThis_Protected.7z"}, ErrWrongPassword)
	if !reflect.DeepEqual(meta["protected_archives"], []string{"b/GetThis_Protected.7z"}) ||
		!reflect.DeepEqual(meta["unlocked_archives"], []any{"a/GetThis_Protected.7z"}) || meta["unlock_error"] != ErrWrongPassword.Error() {
		t.Fatalf("meta = %v", meta)
	}
	// Round-trip through JSON as stored in the database.
	b, _ := json.Marshal(meta)
	meta = map[string]any{}
	_ = json.Unmarshal(b, &meta)
	applyUnlock(meta, ProtectedArchives(meta), []string{"b/GetThis_Protected.7z"}, nil)
	if _, ok := meta["protected_archives"]; ok {
		t.Errorf("protected_archives restant : %v", meta)
	}
	if _, ok := meta["unlock_error"]; ok {
		t.Errorf("erreur non effacée : %v", meta)
	}
	if !reflect.DeepEqual(meta["unlocked_archives"], []any{"a/GetThis_Protected.7z", "b/GetThis_Protected.7z"}) {
		t.Errorf("unlocked_archives = %v", meta["unlocked_archives"])
	}
}

func TestIntegrationUnlock(t *testing.T) {
	mgr := casestest.New(t)
	ctx := context.Background()
	c := casestest.Case(t, mgr, "h")
	pool := c.DB
	rel := "ORC_W_host_Detail/GetThis_Protected.7z"
	meta, _ := json.Marshal(map[string]any{"protected_archives": []string{rel}})
	id := casestest.Collection(t, mgr, c, "h")
	mustExec(t, pool, `UPDATE collections SET status='extracting', format='orc', meta=$2 WHERE id=$1`, id, meta)
	svc := &Service{DB: mgr.DB, Cases: mgr, Q: jobs.New(mgr.DB)}
	writeFile(t, filepath.Join(c.FilesDir(id), rel), "pw:s3cret")
	pwFile := filepath.Join(c.UploadDir(id), UnlockPasswordFile)
	payload, _ := json.Marshal(UnlockPayload{CollectionID: id})

	state := func() (string, map[string]any) {
		var st string
		var raw []byte
		if err := pool.QueryRow(ctx, `SELECT status, meta FROM collections WHERE id=$1`, id).Scan(&st, &raw); err != nil {
			t.Fatal(err)
		}
		m := map[string]any{}
		_ = json.Unmarshal(raw, &m)
		return st, m
	}

	// Wrong password: back to ready, error recorded, nothing queued.
	writeFile(t, pwFile, "mauvais")
	if err := svc.unlock(ctx, payload, fakeExtract); err != nil {
		t.Fatal(err)
	}
	st, m := state()
	if st != "ready" || m["unlock_error"] != ErrWrongPassword.Error() || len(ProtectedArchives(m)) != 1 || fileExists(pwFile) {
		t.Fatalf("mauvais mot de passe : %s %v", st, m)
	}
	if n := mustInt(t, pool, `SELECT count(*) FROM analysis_runs WHERE collection_id=$1`, id); n != 0 {
		t.Fatalf("analyses lancées malgré l'échec : %d", n)
	}

	// Right password: extracted, meta updated, every primary engine queued.
	writeFile(t, pwFile, "s3cret")
	if err := svc.unlock(ctx, payload, fakeExtract); err != nil {
		t.Fatal(err)
	}
	st, m = state()
	if st != "ready" || m["unlock_error"] != nil || m["protected_archives"] != nil || fileExists(pwFile) {
		t.Fatalf("déverrouillage : %s %v", st, m)
	}
	if n := mustInt(t, pool, `SELECT count(*) FROM analysis_runs WHERE collection_id=$1 AND status='queued'`, id); n != int64(len(PrimaryEngines)) {
		t.Fatalf("analyses relancées : %d", n)
	}
	if n := mustInt(t, mgr.DB, `SELECT count(*) FROM jobs WHERE payload::text LIKE '%s3cret%'`); n != 0 {
		t.Fatal("mot de passe présent dans une tâche")
	}

	// No password file (job replayed): error recorded, status restored.
	mustExec(t, pool, `UPDATE collections SET status='extracting', meta='{"protected_archives":["x/GetThis_Protected.7z"]}' WHERE id=$1`, id)
	if err := svc.unlock(ctx, payload, fakeExtract); err != nil {
		t.Fatal(err)
	}
	if st, m = state(); st != "ready" || !strings.Contains(m["unlock_error"].(string), "mot de passe absent") {
		t.Fatalf("sans mot de passe : %s %v", st, m)
	}
}
