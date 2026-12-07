package analysis

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alexmullins/zip"
)

type uacEntry struct {
	name, body string
	typ        byte
}

func writeUACTar(t *testing.T, path string, gz bool, entries []uacEntry) {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Mode: 0o644, Size: int64(len(e.body)), ModTime: time.Unix(1764000000, 0), Typeflag: e.typ}
		if e.typ == 0 {
			h.Typeflag = tar.TypeReg
		}
		if h.Typeflag == tar.TypeSymlink {
			h.Linkname, h.Size = "/etc/shadow", 0
		}
		if h.Typeflag == tar.TypeDir {
			h.Size = 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Size > 0 {
			_, _ = tw.Write([]byte(e.body))
		}
	}
	_ = tw.Close()
	data := buf.Bytes()
	if gz {
		var z bytes.Buffer
		w := gzip.NewWriter(&z)
		_, _ = w.Write(data)
		_ = w.Close()
		data = z.Bytes()
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func uacSample() []uacEntry {
	return []uacEntry{
		{name: "[root]/", typ: tar.TypeDir},
		{name: "[root]/var/log/auth.log", body: "Nov 30 10:00:01 web01 sshd[1]: Accepted password for root from 203.0.113.66 port 4242 ssh2\n"},
		{name: "[root]/home/bob/backup.7z", body: "7z\xbc\xaf\x27\x1c not really"},
		{name: "[root]/etc/passwd/../../../../escape.txt", body: "x"},
		{name: "[root]/etc/link", typ: tar.TypeSymlink},
		{name: "live_response/process/ps.txt", body: "PID CMD\n1 init\n"},
		{name: "live_response/system/users.csv", body: "user,uid\nroot,0\n"},
		{name: "[root]/srv/data.csv", body: "a,b\n1,2\n"},
		{name: "bodyfile/bodyfile.txt", body: "0|/tmp/.x/kworker|1234|-rwxr-xr-x|0|0|8192|1764000000|1764001000|1764001000|0\n" +
			"0|/var/www/a|b.php|99|-rw-r--r--|33|33|10|0|1764002000|0|0\nbroken line\n"},
		{name: "hash_executables/hash_executables.md5", body: "d41d8cd98f00b204e9800998ecf8427e  /tmp/.x/kworker\n"},
		{name: "hash_executables/hash_executables.sha1", body: "SHA1 (/bin/ls) = DA39A3EE5E6B4B0D3255BFEF95601890AFD80709\n"},
		{name: "uac.log", body: "2026-11-30 10:00:00 +0100 INF UAC version: 3.4.0\n2026-11-30 10:00:00 +0100 INF Operating system: linux\n" +
			"2026-11-30 10:00:00 +0100 INF Hostname: web01.example.lan\n"},
	}
}

func TestUnpackUAC(t *testing.T) {
	tmp := t.TempDir()
	up := filepath.Join(tmp, "uac-web01-linux-20261130100000.tar.gz")
	writeUACTar(t, up, true, uacSample())
	dir := filepath.Join(tmp, "files")
	det, err := unpack(context.Background(), up, dir, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if det.Format != FormatUAC || det.Hostname != "web01.example.lan" || det.OS != "linux" {
		t.Fatalf("détection : %+v", det)
	}
	if !fileExists(filepath.Join(dir, "[root]", "var", "log", "auth.log")) {
		t.Fatal("auth.log manquant")
	}
	// Collected 7z files stay as they are (no ORC recursive unpacking).
	if !fileExists(filepath.Join(dir, "[root]", "home", "bob", "backup.7z")) {
		t.Fatal("le .7z collecté ne doit pas être extrait")
	}
	if fileExists(filepath.Join(tmp, "escape.txt")) || !fileExists(filepath.Join(dir, "escape.txt")) {
		t.Fatal("chemin « .. » non contenu dans la collecte")
	}
	if _, err := os.Lstat(filepath.Join(dir, "[root]", "etc", "link")); err == nil {
		t.Fatal("lien symbolique extrait")
	}
	if det.Meta["skipped_dir_links"] != 1 {
		t.Fatalf("méta : %v", det.Meta)
	}
}

func TestUnpackUACFallbackOnName(t *testing.T) {
	tmp := t.TempDir()
	up := filepath.Join(tmp, "uac-db02-macos-20261130100000.tar")
	writeUACTar(t, up, false, []uacEntry{{name: "uac.log", body: "nothing useful\n"}, {name: "live_response/a.txt", body: "x"}})
	det, err := unpack(context.Background(), up, filepath.Join(tmp, "files"), "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if det.Format != FormatUAC || det.Hostname != "db02" || det.OS != "darwin" {
		t.Fatalf("détection : %+v", det)
	}
}

func TestUnpackUACWrappedInZip(t *testing.T) {
	tmp := t.TempDir()
	inner := filepath.Join(tmp, "uac-web01-linux-20261130100000.tar.gz")
	writeUACTar(t, inner, true, uacSample())
	tgz, _ := os.ReadFile(inner)
	up := filepath.Join(tmp, "transfert.zip")
	f, _ := os.Create(up)
	zw := zip.NewWriter(f)
	w, _ := zw.Create("uac-web01-linux-20261130100000.tar.gz")
	_, _ = w.Write(tgz)
	w, _ = zw.Create("uac-web01-linux-20261130100000.log")
	_, _ = w.Write([]byte("Created by UAC 3.4.0\n\n[Case Information]\nCase Number: 42\n\n[System Information]\nHostname: web01\nsha256 checksum: abc\n"))
	_ = zw.Close()
	_ = f.Close()
	dir := filepath.Join(tmp, "files")
	det, err := unpack(context.Background(), up, dir, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	acq, _ := det.Meta["uac_acquisition"].(map[string]string)
	if det.Format != FormatUAC || acq["Case Number"] != "42" || acq["sha256 checksum"] != "abc" || det.Meta["uac_archive"] == nil {
		t.Fatalf("détection : %+v", det)
	}
	if fileExists(filepath.Join(dir, "uac-web01-linux-20261130100000.tar.gz")) {
		t.Fatal("l'archive interne doit être remplacée par son contenu")
	}
}

type uacRec struct {
	byArtifact map[string]int
	msgs       []string
	data       []map[string]any
	ts         []*time.Time
}

func (m *uacRec) add(ts *time.Time, artifact, msg string, data []byte) error {
	if m.byArtifact == nil {
		m.byArtifact = map[string]int{}
	}
	m.byArtifact[artifact]++
	m.msgs = append(m.msgs, msg)
	var d map[string]any
	_ = json.Unmarshal(data, &d)
	m.data = append(m.data, d)
	m.ts = append(m.ts, ts)
	return nil
}
func (m *uacRec) full() bool { return false }

func TestTimelineUAC(t *testing.T) {
	tmp := t.TempDir()
	up := filepath.Join(tmp, "uac-web01-linux-20261130100000.tar.gz")
	writeUACTar(t, up, true, uacSample())
	dir := filepath.Join(tmp, "files")
	if _, err := unpack(context.Background(), up, dir, "", nil); err != nil {
		t.Fatal(err)
	}
	rec := &uacRec{}
	var log bytes.Buffer
	stats, err := timelineUAC(context.Background(), dir, rec, &log)
	if err != nil {
		t.Fatal(err)
	}
	if stats["UAC.Bodyfile"] != 2 || stats["UAC.HashExecutables"] != 2 || stats["live_response/system/users.csv"] != 1 {
		t.Fatalf("stats : %v", stats)
	}
	if _, ok := stats["[root]/srv/data.csv"]; ok {
		t.Fatal("les CSV de [root] ne sont pas des sorties de collecte")
	}
	if !strings.Contains(log.String(), "1 lignes illisibles") {
		t.Fatalf("journal : %s", log.String())
	}
	found := 0
	for i, m := range rec.msgs {
		switch {
		case strings.HasPrefix(m, "md5 d41d8cd98f00b204e9800998ecf8427e /tmp/.x/kworker"):
			found++
		case strings.HasPrefix(m, "sha1 da39a3ee5e6b4b0d3255bfef95601890afd80709 /bin/ls"):
			found++
		case strings.Contains(m, "/tmp/.x/kworker (8192 octets"):
			if rec.ts[i] == nil || rec.ts[i].Unix() != 1764001000 || rec.data[i]["md5"] != "" || rec.data[i]["btime"] != nil {
				t.Fatalf("bodyfile : %v %v", rec.ts[i], rec.data[i])
			}
			found++
		case strings.Contains(m, "/var/www/a|b.php"):
			found++
		}
	}
	if found != 4 {
		t.Fatalf("événements : %v", rec.msgs)
	}
}

func TestParseHashLine(t *testing.T) {
	for _, c := range []struct{ in, h, f string }{
		{"d41d8cd98f00b204e9800998ecf8427e  /bin/a b", "d41d8cd98f00b204e9800998ecf8427e", "/bin/a b"},
		{"D41D8CD98F00B204E9800998ECF8427E */bin/x", "d41d8cd98f00b204e9800998ecf8427e", "/bin/x"},
		{"MD5 (/usr/bin/(x)) = d41d8cd98f00b204e9800998ecf8427e", "d41d8cd98f00b204e9800998ecf8427e", "/usr/bin/(x)"},
	} {
		h, f, ok := parseHashLine(c.in)
		if !ok || h != c.h || f != c.f {
			t.Errorf("%q : %q %q %v", c.in, h, f, ok)
		}
	}
	if _, _, ok := parseHashLine("md5sum: /x: Permission denied"); ok {
		t.Error("message d'erreur pris pour un hash")
	}
}
