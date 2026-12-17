package analysis

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/hbriffaux/dfir-orc/backend/internal/orc"
)

// TestUnpackEncryptedGetSamples imports an ORC collection whose nested
// GetSamples.7z is encrypted with its own password (default DFIR-ORC
// configuration): the import succeeds, the archive is set aside, then the
// unlock extracts it.
func TestUnpackEncryptedGetSamples(t *testing.T) {
	bin, err := orc.SevenZip()
	if err != nil {
		t.Skip("7-Zip absent")
	}
	ctx := context.Background()
	work := t.TempDir()
	run := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command(bin, args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("7z %v: %v\n%s", args, err, out)
		}
	}
	samples := filepath.Join(work, "samples")
	general := filepath.Join(work, "general")
	for _, d := range []string{samples, general} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(samples, "evil.exe_{00000000-0000-0000-0000-000000000000}.data"), []byte("MZ"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(general, "Statistics.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	run(samples, "a", "-mhe=on", "-psamples-secret", filepath.Join(general, "GetSamples.7z"), ".")
	upload := filepath.Join(work, "ORC_WorkStation_HOST01_General.7z")
	run(general, "a", upload, ".")

	dir := filepath.Join(work, "files")
	det, err := unpack(ctx, upload, dir, "", nil)
	if err != nil {
		t.Fatalf("unpack: %v", err)
	}
	want := []string{"GetSamples.7z"}
	if got := det.Meta["protected_archives"]; !reflect.DeepEqual(got, want) {
		t.Fatalf("protected_archives = %#v, want %#v", got, want)
	}
	if !fileExists(filepath.Join(dir, "Statistics.json")) {
		t.Fatal("le reste de la collecte n'a pas été extrait")
	}

	if _, err := unlockArchives(ctx, dir, want, "wrong", extract, &extractStats{}); err != ErrWrongPassword {
		t.Fatalf("mauvais mot de passe : err = %v, want ErrWrongPassword", err)
	}
	done, err := unlockArchives(ctx, dir, want, "samples-secret", extract, &extractStats{})
	if err != nil || len(done) != 1 {
		t.Fatalf("unlock: done=%v err=%v", done, err)
	}
	if !fileExists(filepath.Join(dir, "GetSamples", "evil.exe_{00000000-0000-0000-0000-000000000000}.data")) {
		t.Fatal("GetSamples non extrait après déverrouillage")
	}
}
