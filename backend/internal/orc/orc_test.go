package orc

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func readTestConfig(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/config/ORC_config.xml")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseProfile(t *testing.T) {
	p, err := ParseProfile(readTestConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Archives) < 5 {
		t.Fatalf("expected archives, got %d", len(p.Archives))
	}
	var general *Archive
	for i := range p.Archives {
		if p.Archives[i].Keyword == "ORC_General" {
			general = &p.Archives[i]
		}
	}
	if general == nil {
		t.Fatal("ORC_General missing")
	}
	found := false
	for _, c := range general.Commands {
		if c.Keyword == "Autoruns" {
			found = true
			if len(c.Tools) != 1 || c.Tools[0] != "autorunsc.exe" {
				t.Fatalf("autoruns tools: %v", c.Tools)
			}
		}
		if c.Keyword == "GetThis_Default" && (len(c.Configs) != 1 || c.Configs[0] != "GetThis_Default.xml") {
			t.Fatalf("configs: %v", c.Configs)
		}
	}
	if !found {
		t.Fatal("Autoruns command missing")
	}
}

func TestPrune(t *testing.T) {
	cfg := readTestConfig(t)
	out, notes, err := Prune(cfg, Selection{
		Archives:        []string{"ORC_General", "ORC_Memory"},
		ExcludeCommands: []string{"ORC_General/Netstat"},
	}, func(name string) bool { return name != "handle.exe" })
	if err != nil {
		t.Fatal(err)
	}
	p, err := ParseProfile(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Archives) != 2 {
		t.Fatalf("archives: %+v", p.Archives)
	}
	s := string(out)
	for _, gone := range []string{`keyword="Netstat"`, `keyword="Handle"`, `keyword="ORC_Offline"`, `keyword="GetMFT"`} {
		if strings.Contains(s, gone) {
			t.Errorf("%s should have been removed", gone)
		}
	}
	for _, kept := range []string{`keyword="Autoruns"`, `keyword="GetPagefile"`, `<wolf`, `</wolf>`} {
		if !strings.Contains(s, kept) {
			t.Errorf("%s should be kept", kept)
		}
	}
	if len(notes) != 1 {
		t.Errorf("notes: %v", notes)
	}
}

// Embeds resources into the real capsule. Run with
// DFIRLAB_ORC_CAPSULE=/path/to/DFIR-ORC.exe go test ./internal/orc
func TestEmbedCapsule(t *testing.T) {
	capsule := os.Getenv("DFIRLAB_ORC_CAPSULE")
	if capsule == "" {
		t.Skip("DFIRLAB_ORC_CAPSULE not set")
	}
	out := filepath.Join(t.TempDir(), "orc.exe")
	cfg := readTestConfig(t)
	err := Embed(capsule, out, []Resource{
		binaryRes("WOLFLAUNCHER_CONFIG", cfg),
		binaryRes("GetThis_Default.xml", []byte("<getthis/>")),
		valueRes("AUTORUNS", "7z:#Tools|autorunsc.exe"),
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := ReadResources(out)
	if err != nil {
		t.Fatal(err)
	}
	if string(res["BINARY/WOLFLAUNCHER_CONFIG"]) != string(cfg) {
		t.Fatalf("config not embedded; keys=%v", keys(res))
	}
	if _, ok := res["BINARY/GETTHIS_DEFAULT.XML"]; !ok {
		t.Fatalf("keys=%v", keys(res))
	}
	if v := res["VALUES/AUTORUNS"]; len(v) != 2*len("7z:#Tools|autorunsc.exe") || v[0] != '7' || v[1] != 0 {
		t.Fatalf("value encoding: %q", v)
	}
	st, _ := os.Stat(out)
	t.Logf("built %s (%d bytes), resources: %v", out, st.Size(), keys(res))
}

func keys(m map[string][]byte) []string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	return k
}
