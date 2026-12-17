package analysis

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestProtectedORCArchive(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"GetThis_Protected.7z", errors.New("Data Error in encrypted file. Wrong password?"), true},
		{"getthis_protected.7Z", errors.New("Can not open encrypted archive. Wrong password?"), true},
		{"GetThis_Protected.7z", errors.New("Unexpected end of archive"), false},
		{"GetSamples.7z", errors.New("Data Error in encrypted file. Wrong password?"), true},
		{"GetThis_Default.7z", errors.New("Unexpected end of archive"), false},
		{"ORC_Server_HOST01_General.7z", errors.New("Wrong password?"), false},
		{"GetThis_Protected.7z", nil, false},
	}
	for _, tt := range tests {
		if got := protectedORCArchive(tt.name, tt.err); got != tt.want {
			t.Errorf("protectedORCArchive(%q, %v) = %v, want %v", tt.name, tt.err, got, tt.want)
		}
	}
}

func TestExtractStatsRecordsProtectedArchives(t *testing.T) {
	st := &extractStats{Protected: []string{"GetThis_Protected.7z"}}
	meta := map[string]any{}
	st.record(meta)
	if got := meta["protected_archives"]; !reflect.DeepEqual(got, st.Protected) {
		t.Fatalf("protected_archives = %#v, want %#v", got, st.Protected)
	}
}

func TestDetectORCCapsule(t *testing.T) {
	dir := t.TempDir()
	name := "Capsule#WorkStation#WIN-O4RO43NJ7K1#20261202_131339#{A1466A90-4FC2-4F3A-9F33-1EE8D6BE858D}.txt"
	if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	systemType, hostname, ok := detectORCCapsule(dir)
	if !ok || systemType != "WorkStation" || hostname != "WIN-O4RO43NJ7K1" {
		t.Fatalf("detectORCCapsule = %q, %q, %v", systemType, hostname, ok)
	}
}

func TestPrepareEVTXViewIncludesORCData(t *testing.T) {
	src := t.TempDir()
	dest := filepath.Join(t.TempDir(), "evtx")
	raw := "FCD440D1D4408FB6_1000000001771_200000001CEEC_4_System.evtx_{00000000-0000-0000-0000-000000000000}.data"
	if err := os.WriteFile(filepath.Join(src, raw), []byte("evtx"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "not-an-event.data"), []byte("other"), 0o600); err != nil {
		t.Fatal(err)
	}
	count, err := prepareEVTXView(src, dest)
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 || !hasEVTX(src) {
		t.Fatalf("count = %d, hasEVTX = %v", count, hasEVTX(src))
	}
	entries, err := os.ReadDir(dest)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || !strings.HasSuffix(entries[0].Name(), "System.evtx") {
		t.Fatalf("view entries = %#v", entries)
	}
}
