package orc

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAddWebConfArchive(t *testing.T) {
	cfg, err := os.ReadFile("testdata/config/ORC_config.xml")
	if err != nil {
		t.Fatal(err)
	}
	o := IISLogOptions{Unlimited: true, From: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	out, err := AddWebConfArchive(cfg, o)
	if err != nil {
		t.Fatal(err)
	}
	before, err := ParseProfile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p, err := ParseProfile(out)
	if err != nil {
		t.Fatalf("configuration invalide : %v", err)
	}
	if len(p.Archives) != len(before.Archives)+1 {
		t.Fatalf("archives : %d au lieu de %d", len(p.Archives), len(before.Archives)+1)
	}
	last := p.Archives[len(p.Archives)-1]
	if last.Keyword != WebConfArchiveKeyword || !last.Optional {
		t.Fatalf("dernière archive : %+v", last)
	}
	var kws []string
	for _, c := range last.Commands {
		kws = append(kws, c.Keyword)
	}
	if strings.Join(kws, ",") != "capsule,WebConf,GetThis_WebConf,WebConf_cleanup" {
		t.Errorf("commandes : %v", kws)
	}
	s := string(out)
	for _, want := range []string{
		`run="7z:#DFIRLab|dfirlab-webconf.exe"`,
		`/getthis=%windir%\Temp\DFIRLab_WebConf\GetThis.xml /unlimited /from=2026-12-01</argument>`,
		`/config=%windir%\Temp\DFIRLab_WebConf\GetThis.xml `,
		`rmdir /s /q "%windir%\Temp\DFIRLab_WebConf"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("absent : %s", want)
		}
	}
	if !strings.HasSuffix(strings.TrimSpace(s), "</wolf>") {
		t.Error("archive ajoutée hors de <wolf>")
	}
	// Pruning keeps working on the result (the archive can be deselected).
	pruned, _, err := Prune(out, Selection{ExcludeCommands: []string{WebConfArchiveKeyword + "/WebConf"}}, nil)
	if err != nil || strings.Contains(string(pruned), "dfirlab-webconf.exe\" run") {
		t.Errorf("élagage : %v", err)
	}
}

func TestWebConfToolPath(t *testing.T) {
	if _, err := webConfToolPath(""); err == nil {
		t.Error("répertoire vide accepté")
	}
	dir := t.TempDir()
	if _, err := webConfToolPath(dir); err == nil {
		t.Error("outil absent accepté")
	}
	if err := os.WriteFile(filepath.Join(dir, WebConfTool), []byte("MZ"), 0o644); err != nil {
		t.Fatal(err)
	}
	if p, err := webConfToolPath(dir); err != nil || filepath.Base(p) != WebConfTool {
		t.Errorf("%q %v", p, err)
	}
}
