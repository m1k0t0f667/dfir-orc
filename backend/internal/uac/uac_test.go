package uac

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func fakeRelease(t *testing.T) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "uac-3.4.0")
	files := map[string]string{
		"uac":                       "#!/bin/sh\necho \"$@\" > \"$(dirname \"$0\")/args\"\n",
		"profiles/ir_triage.yaml":   "name: ir_triage\ndescription: Incident response triage collection.\nartifacts:\n  - a/*\n  - b/*\n  - !b/c.yaml\n",
		"profiles/full.yaml":        "name: full\ndescription: Full artifacts collection.\nartifacts:\n  - '*'\n",
		"profiles/offline.yaml":     "name: offline\ndescription: Offline.\nartifacts:\n  - c\n",
		"profiles/Bad Name.yaml":    "name: x\n",
		"bin/linux/x86_64/statx":    "ELF",
		"lib/x.sh":                  "f() { :; }\n",
		".github/workflows/ci.yaml": "on: push\n",
		"artifacts/files/logs.yaml": "version: 1\n",
	}
	for name, body := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestReadProfiles(t *testing.T) {
	ps, err := ReadProfiles(fakeRelease(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) != 3 || ps[0].Name != "ir_triage" || ps[0].Artifacts != 3 || ps[1].Name != "full" || ps[2].Name != "offline" {
		t.Fatalf("profils : %+v", ps)
	}
	if _, err := ReadProfiles(t.TempDir()); err == nil {
		t.Fatal("aucun profil : erreur attendue")
	}
}

func TestNormalize(t *testing.T) {
	o := Options{}
	if err := o.Normalize(); err != nil || o.Profile != "ir_triage" {
		t.Fatalf("défaut : %v %+v", err, o)
	}
	for _, bad := range []Options{
		{Profile: "../etc"}, {Profile: "full", StartDate: "2026-13-01"}, {Profile: "full", StartDate: "01/02/2026"},
		{Profile: "full", StartDate: "2026-12-01", EndDate: "2026-11-01"}, {Profile: "full", Password: "a\nb"},
	} {
		if err := bad.Normalize(); err == nil {
			t.Errorf("accepté : %+v", bad)
		}
	}
}

func TestLauncherQuoting(t *testing.T) {
	s := Launcher(Options{Profile: "full", StartDate: "2026-11-01", HashCollected: true, Password: "it's $HOME"}, "3.4.0")
	if !strings.Contains(s, `exec ./uac -p 'full' --start-date 2026-11-01 -H -f zip -P 'it'\''s $HOME' "$out"`) {
		t.Fatal(s)
	}
	if strings.Contains(Launcher(Options{Profile: "ir_triage"}, "3.4.0"), "-P") {
		t.Fatal("pas de mot de passe : pas de -P")
	}
}

func TestLauncherMemory(t *testing.T) {
	s := Launcher(Options{Profile: "ir_triage", MemoryDump: true}, "3.4.0")
	if !strings.Contains(s, `exec ./uac -p 'ir_triage' -a memory_dump/avml.yaml "$out"`) {
		t.Fatal(s)
	}
	if strings.Contains(Launcher(Options{Profile: "ir_triage"}, "3.4.0"), "avml") {
		t.Fatal("pas de capture mémoire demandée")
	}
}

func TestBundle(t *testing.T) {
	root := fakeRelease(t)
	out := filepath.Join(t.TempDir(), "c.tar.gz")
	n, err := writeBundle(context.Background(), out, root, "srv_uac", Launcher(Options{Profile: "ir_triage"}, "3.4.0"))
	if err != nil {
		t.Fatal(err)
	}
	f, _ := os.Open(out)
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	modes := map[string]int64{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		modes[h.Name] = h.Mode
	}
	for name, mode := range map[string]int64{
		"srv_uac/collect.sh": 0o755, "srv_uac/LISEZMOI.txt": 0o644, "srv_uac/uac/uac": 0o755,
		"srv_uac/uac/bin/linux/x86_64/statx": 0o755, "srv_uac/uac/lib/x.sh": 0o755, "srv_uac/uac/profiles/full.yaml": 0o644,
	} {
		if m, ok := modes[name]; !ok || m != mode {
			t.Errorf("%s : %o (présent : %v)", name, m, ok)
		}
	}
	if _, ok := modes["srv_uac/uac/.github/workflows/ci.yaml"]; ok {
		t.Error(".github ne doit pas être embarqué")
	}
	if n != 8 {
		t.Errorf("%d fichiers copiés", n)
	}
}

// The launcher runs with a POSIX shell and passes the options to uac.
func TestLauncherRuns(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("pas de shell")
	}
	if os.Geteuid() != 0 {
		// Non-root: the launcher must refuse, without running uac.
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, "uac"), 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(dir, "uac", "uac"), []byte("#!/bin/sh\ntouch ran\n"), 0o755)
		_ = os.WriteFile(filepath.Join(dir, "collect.sh"), []byte(Launcher(Options{Profile: "ir_triage"}, "3.4.0")), 0o755)
		cmd := exec.Command("sh", filepath.Join(dir, "collect.sh"), filepath.Join(dir, "out"))
		b, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(b), "root") {
			t.Fatalf("attendu : refus hors root, obtenu %v %s", err, b)
		}
		if _, err := os.Stat(filepath.Join(dir, "uac", "ran")); err == nil {
			t.Fatal("uac lancé hors root")
		}
		return
	}
	t.Skip("exécuté en root : vérification du refus impossible")
}
