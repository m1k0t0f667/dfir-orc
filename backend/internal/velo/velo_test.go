package velo

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestCopyAppendedZip(t *testing.T) {
	dir := t.TempDir()
	var z bytes.Buffer
	zw := zip.NewWriter(&z)
	w, _ := zw.Create("avml")
	w.Write([]byte("tool-bytes"))
	zw.Close()

	src := filepath.Join(dir, "collector")
	os.WriteFile(src, append(bytes.Repeat([]byte{0x7f, 'E', 'L', 'F'}, 5000), z.Bytes()...), 0o755)
	dst := filepath.Join(dir, "repacked")
	os.WriteFile(dst, bytes.Repeat([]byte{1}, 1234), 0o755)

	n, err := copyAppendedZip(src, dst)
	if err != nil || n != int64(z.Len()) {
		t.Fatalf("n=%d err=%v want %d", n, err, z.Len())
	}
	out, _ := os.ReadFile(dst)
	if !bytes.Equal(out[1234:], z.Bytes()) {
		t.Fatal("zip not appended verbatim")
	}
	// Plain binary: nothing appended.
	plain := filepath.Join(dir, "plain")
	os.WriteFile(plain, bytes.Repeat([]byte{2}, 4096), 0o755)
	if n, err := copyAppendedZip(plain, dst); err != nil || n != 0 {
		t.Fatalf("plain: %d %v", n, err)
	}
}

func TestCheckArtifactTools(t *testing.T) {
	ctx := t.Context()
	for _, bad := range []string{
		"tools:\n  - name: X\n    url: http://example.com/x\n",
		"tools:\n  - name: X\n    url: https://127.0.0.1/x\n",
		"tools:\n  - name: X\n    url: https://169.254.169.254/latest\n",
		"tools:\n  - name: X\n    url: https://10.1.2.3/x\n",
		"tools:\n  - name: X\n    url: https://100.73.8.9/x\n",
	} {
		if _, err := CheckArtifactTools(ctx, "name: A\n"+bad); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
	has, err := CheckArtifactTools(ctx, "name: A\nsources: []\n")
	if err != nil || has {
		t.Fatalf("no tools: %v %v", has, err)
	}
}

func TestAllowedCustomArtifact(t *testing.T) {
	ok := [][2]string{{"Custom.APHP.Linux.Memory.AVML", "CLIENT"}, {"Custom.X", ""}, {"Custom.Y", "client"}}
	bad := [][2]string{
		{"Server.Utils.CreateCollector", "SERVER"},
		{"Server.Utils.CreateCollector", "CLIENT"},
		{"Generic.Utils.FetchBinary", "CLIENT"},
		{"Custom.Z", "SERVER"},
		{"Custom.Z", "SERVER_EVENT"},
		{"Custom.", "CLIENT"},
	}
	for _, c := range ok {
		if err := AllowedCustomArtifact(c[0], c[1]); err != nil {
			t.Errorf("%v rejected: %v", c, err)
		}
	}
	for _, c := range bad {
		if AllowedCustomArtifact(c[0], c[1]) == nil {
			t.Errorf("%v accepted", c)
		}
	}
}
