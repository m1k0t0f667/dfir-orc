package analysis

import (
	"context"
	"errors"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/alexmullins/zip"
)

type entry struct {
	name string
	data string
}

func writeZip(t *testing.T, path, password string, entries []entry) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for _, e := range entries {
		var w interface{ Write([]byte) (int, error) }
		if password != "" {
			w, err = zw.Encrypt(e.name, password)
		} else {
			w, err = zw.Create(e.name)
		}
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(e.data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	f.Close()
}

// Layout produced by Velociraptor on RHEL: the symlink /etc/httpd/modules is
// stored as an empty entry, then files reached through it under that path.
var rhelEntries = []entry{
	{"uploads/file/etc/httpd/modules", ""},
	{"uploads/file/etc/httpd/modules/mod_rewrite.so", "ELF-rewrite"},
	{"uploads/file/etc/httpd/conf/httpd.conf", "ServerRoot /etc/httpd"},
	{"uploads/file/etc/rc0.d", ""},
	{"uploads/file/etc/rc0.d/K01foo", "#!/bin/sh"},
	{"uploads/file/etc/empty.cfg", ""}, // a genuinely empty file: kept
	{"results/Linux.Sys.Users.json", `{"Name":"root"}` + "\n"},
}

func checkRHEL(t *testing.T, dir string, rep *ZipReport) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "uploads/file/etc/httpd/modules/mod_rewrite.so"))
	if err != nil || string(b) != "ELF-rewrite" {
		t.Fatalf("child of symlinked dir lost: %q %v", b, err)
	}
	if st, err := os.Stat(filepath.Join(dir, "uploads/file/etc/empty.cfg")); err != nil || st.Size() != 0 {
		t.Fatalf("empty regular file not kept: %v", err)
	}
	if got := strings.Join(rep.SkippedDirLinks, ","); got != "uploads/file/etc/httpd/modules,uploads/file/etc/rc0.d" {
		t.Fatalf("skipped: %s", got)
	}
	if rep.Files != 5 {
		t.Fatalf("files=%d", rep.Files)
	}
}

func TestExtractZipDirLinkConflict(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "c.zip")
	writeZip(t, src, "", rhelEntries)
	out := filepath.Join(dir, "out")
	rep, err := extractZip(context.Background(), src, out, "")
	if err != nil {
		t.Fatal(err)
	}
	checkRHEL(t, out, rep)
}

func TestExtractZipAESConflictAndWrongPassword(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "data.zip")
	writeZip(t, src, "session-pass", rhelEntries)

	rep, err := extractZip(context.Background(), src, filepath.Join(dir, "ok"), "session-pass")
	if err != nil {
		t.Fatal(err)
	}
	checkRHEL(t, filepath.Join(dir, "ok"), rep)

	if _, err := extractZip(context.Background(), src, filepath.Join(dir, "bad"), "wrong"); err == nil {
		t.Fatal("wrong password must be fatal")
	}
	if _, err := extractZip(context.Background(), src, filepath.Join(dir, "none"), ""); err == nil {
		t.Fatal("missing password must be fatal")
	}
}

func TestExtractRecordsStats(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "c.zip")
	writeZip(t, src, "", rhelEntries)
	st := &extractStats{}
	if err := extract(context.Background(), src, filepath.Join(dir, "out"), "", st); err != nil {
		t.Fatal(err)
	}
	meta := map[string]any{}
	st.record(meta)
	if meta["skipped_dir_links"] != 2 {
		t.Fatalf("meta: %v", meta)
	}
}

func TestExtractZipRejectsTraversal(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "evil.zip")
	writeZip(t, src, "", []entry{{"../../escape.txt", "x"}})
	out := filepath.Join(dir, "out")
	if _, err := extractZip(context.Background(), src, out, ""); err != nil {
		// Cleaned paths are confined to dest: either rejected or written inside.
		return
	}
	if _, err := os.Stat(filepath.Join(dir, "escape.txt")); err == nil {
		t.Fatal("path traversal escaped destination")
	}
}

// writeRandomAESZip stores size bytes of incompressible data in one
// AES-encrypted entry and returns the path of the archive.
func writeRandomAESZip(t *testing.T, dir string, size int) string {
	t.Helper()
	src := filepath.Join(dir, "mem.zip")
	f, err := os.Create(src)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w, err := zw.Encrypt("uploads/memory/physmem.raw", "session-pass")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.CopyN(w, rand.New(rand.NewSource(1)), int64(size)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	f.Close()
	return src
}

// A multi-GB memory image in a Velociraptor container must not be loaded in
// memory: the buffered AES authentication of the zip library did, and the
// container was OOM-killed during extraction.
func TestExtractZipAESStreamsLargeEntry(t *testing.T) {
	if testing.Short() {
		t.Skip("writes 128 MiB")
	}
	const size = 128 << 20
	dir := t.TempDir()
	src := writeRandomAESZip(t, dir, size)

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if _, err := extractZip(context.Background(), src, filepath.Join(dir, "out"), "session-pass"); err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&after)
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 32<<20 {
		t.Fatalf("extraction allocated %d MiB for a %d MiB entry: not streamed", alloc>>20, size>>20)
	}
	st, err := os.Stat(filepath.Join(dir, "out/uploads/memory/physmem.raw"))
	if err != nil || st.Size() != size {
		t.Fatalf("extracted file: %v %v", st, err)
	}
}

// Streaming authentication still rejects altered data, and leaves no
// partially written file behind.
func TestExtractZipAESTamperedEntry(t *testing.T) {
	dir := t.TempDir()
	src := writeRandomAESZip(t, dir, 1<<20)
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	b[len(b)/2] ^= 0xff
	if err := os.WriteFile(src, b, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := extractZip(context.Background(), src, filepath.Join(dir, "out"), "session-pass"); err == nil {
		t.Fatal("tampered entry must be fatal")
	}
	if _, err := os.Stat(filepath.Join(dir, "out/uploads/memory/physmem.raw")); !os.IsNotExist(err) {
		t.Fatalf("partial file left behind: %v", err)
	}
}

// UAC's encrypted output (zip -P) uses traditional ZipCrypto, which the Go
// reader cannot decrypt: extractZip must hand it over to 7-Zip.
func TestExtractZipCryptoFallsBackTo7z(t *testing.T) {
	_, err := extractZip(context.Background(), "testdata/zipcrypto.zip", t.TempDir(), "secret")
	if !errors.Is(err, zip.ErrAlgorithm) {
		t.Fatalf("want zip.ErrAlgorithm, got %v", err)
	}
}
