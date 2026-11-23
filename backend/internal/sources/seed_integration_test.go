package sources

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Downloads every built-in source. Run with:
//
//	DFIRLAB_NET_TEST=1 go test ./internal/sources -run TestSeedBuiltins -v
func TestSeedBuiltins(t *testing.T) {
	if os.Getenv("DFIRLAB_NET_TEST") == "" {
		t.Skip("set DFIRLAB_NET_TEST=1 to run network tests")
	}
	arch := os.Getenv("DFIRLAB_ARCH")
	if arch == "" {
		arch = "amd64"
	}
	dir := t.TempDir()
	if d := os.Getenv("DFIRLAB_SEED_OUT"); d != "" {
		dir = d
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	in := NewInstaller(os.Getenv("GITHUB_TOKEN"), arch)
	if err := Seed(ctx, in, dir); err != nil {
		t.Fatal(err)
	}
	for _, b := range Builtins() {
		v, err := os.ReadFile(filepath.Join(dir, b.ID, "VERSION"))
		if err != nil {
			t.Fatalf("%s: %v", b.ID, err)
		}
		vd := filepath.Join(dir, b.ID, safeName(string(v)))
		if b.Spec.Entry != "" {
			e, err := os.ReadFile(filepath.Join(vd, ".entry"))
			if err != nil {
				t.Fatalf("%s: no entry: %v", b.ID, err)
			}
			t.Logf("%s %s entry=%s", b.ID, ShortVersion(string(v)), e)
		} else {
			t.Logf("%s %s size=%d", b.ID, ShortVersion(string(v)), DirSize(vd))
		}
	}
}

func TestExpand(t *testing.T) {
	got := expand("hayabusa-{version}-lin-{x64arch}-gnu.zip", "v4.4.0", "arm64")
	if got != "hayabusa-4.4.0-lin-aarch64-gnu.zip" {
		t.Fatal(got)
	}
	got = expand("chainsaw_{rustarch}-unknown-linux-gnu.tar.gz", "v2.18.0", "amd64")
	if got != "chainsaw_x86_64-unknown-linux-gnu.tar.gz" {
		t.Fatal(got)
	}
}
