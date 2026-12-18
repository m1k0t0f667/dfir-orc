package collreport

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"
)

func write(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func utf16le(s string) string {
	u := utf16.Encode([]rune(s))
	b := []byte{0xFF, 0xFE}
	for _, r := range u {
		b = append(b, byte(r), byte(r>>8))
	}
	return string(b)
}

const orcOutcomeJSON = `{"version":"1.0","dfir-orc":{"outcome":{
 "timestamp":"20261201T100000","start":"2026-12-01T10:00:00.000Z","end":"2026-12-01T10:30:00.000Z",
 "computer_name":"HOST","wolf_launcher":{"version":"10.2.6"},
 "command_set":[
  {"name":"ORC_General","start":"2026-12-01T10:00:00.000Z","end":"2026-12-01T10:20:00.000Z",
   "archive":{"name":"ORC_WorkStation_HOST_General.7z"},
   "commands":[
    {"name":"GetThis_Default","tool":"GetThis","exit_code":0,"start":"2026-12-01T10:00:00.000Z","end":"2026-12-01T10:05:00.000Z",
     "output":[{"name":"GetThis_Default.7z","source":"file"},{"name":"GetThis_Default.log","source":"stdout_stderr"},{"name":"GetThis_Default.dev.log","source":"file"}]},
    {"name":"USNInfo","tool":"USNInfo","exit_code":2147500036},
    {"name":"NTFSInfo","tool":"NTFSInfo","start":"2026-12-01T10:06:00.000Z"},
    {"name":"GetThis_Protected","tool":"GetThis","exit_code":"0x0",
     "output":[{"name":"GetThis_Protected.7z","source":"file"}]}
   ]},
  {"name":"ORC_Memory","archive":{"name":"ORC_WorkStation_HOST_Memory.7z"},
   "commands":[{"name":"Dump","exit_code":0}]}
 ]}}}`

const orcStats = `{"version":"1.0","dfir-orc":{"getthis":{"statistics":{"ntfs_find":[
 {"description":"<ntfs_find name=\"$MFT\" />","match":1,"miss":10},
 {"description":"<ntfs_find path_match=\"*\\Prefetch\\*.pf\" />","match":0,"miss":11},
 {"description":"<ntfs_exclude name=\"pagefile.sys\" />","match":0,"miss":11}
]}}}}`

func TestORC(t *testing.T) {
	root := t.TempDir()
	write(t, root, "ORC_WorkStation_HOST_20261201T100000_Outcome.json", orcOutcomeJSON)
	gen := "ORC_WorkStation_HOST_General/"
	write(t, root, gen+"GetThis_Default/Statistics.json", orcStats)
	write(t, root, gen+"GetThis_Default/GetThis.csv", "FullName\n")
	write(t, root, gen+"GetThis_Default.log", utf16le("\\Windows\\big.evtx: Exceeds per sample size limit (1000)\r\nC:\\x matched (10 bytes)\r\n"))
	write(t, root, gen+"GetThis_Default.dev.log", "[error] [FAILED] 'C:\\locked.dat', 10 bytes [Access denied]\n")

	r, err := Build(root, "orc", []string{gen + "GetThis_Protected.7z"})
	if err != nil || r == nil {
		t.Fatalf("Build: %v %v", r, err)
	}
	if r.Tool != "DFIR-ORC 10.2.6" || r.Start == "" || len(r.Groups) != 2 {
		t.Fatalf("report: %+v", r)
	}
	g := r.Groups[0]
	if g.Status != Failed || len(g.Items) != 4 {
		t.Fatalf("group: %+v", g)
	}
	get := g.Items[0]
	if get.Status != Partial || len(get.Children) != 2 || get.Seconds == nil || *get.Seconds != 300 {
		t.Fatalf("GetThis_Default: %+v", get)
	}
	if get.Children[0].Status != NotFound || get.Children[1].Status != Collected || *get.Children[1].Files != 1 {
		t.Fatalf("rules: %+v", get.Children)
	}
	if !strings.Contains(get.Detail, "1 fichier trouvé mais non collecté") || !strings.Contains(get.Detail, "1 fichier en échec de copie") || len(get.Messages) != 2 {
		t.Fatalf("limits: %q %q", get.Detail, get.Messages)
	}
	if u := g.Items[1]; u.Status != Failed || u.ExitCode != "0x80004004" {
		t.Fatalf("USNInfo: %+v", u)
	}
	if n := g.Items[2]; n.Status != Interrupted {
		t.Fatalf("NTFSInfo: %+v", n)
	}
	if p := g.Items[3]; p.Status != Collected || !strings.Contains(p.Detail, "protégée") {
		t.Fatalf("GetThis_Protected: %+v", p)
	}
	if m := r.Groups[1]; !strings.Contains(m.Items[0].Detail, "absente") {
		t.Fatalf("memory archive: %+v", m)
	}
	if c := r.Totals[0].Counts; c[Failed] != 1 || c[Interrupted] != 1 || c[Partial] != 1 || c[Collected] != 2 {
		t.Fatalf("totals: %+v", r.Totals)
	}
	if c := r.Totals[1].Counts; c[Collected] != 1 || c[NotFound] != 1 {
		t.Fatalf("rule totals: %+v", r.Totals)
	}
}

func TestORCWithoutOutcome(t *testing.T) {
	root := t.TempDir()
	write(t, root, "up/ORC_WorkStation_HOST_General/GetThis_Default/Statistics.json", orcStats)
	r, err := Build(root, "orc", []string{"up/ORC_WorkStation_HOST_General/GetThis_Protected.7z"})
	if err != nil || r == nil {
		t.Fatal(err)
	}
	if len(r.Notes) == 0 || !strings.Contains(r.Notes[0], "Outcome") {
		t.Fatalf("notes: %q", r.Notes)
	}
	if len(r.Groups) != 2 || r.Groups[0].Name != "ORC_WorkStation_HOST_General" || r.Groups[0].Items[0].Status != Unknown ||
		len(r.Groups[0].Items[0].Children) != 2 || r.Groups[1].Items[0].Name != "GetThis_Protected.7z" {
		t.Fatalf("groups: %+v", r.Groups)
	}
}

func TestExitCode(t *testing.T) {
	for raw, want := range map[string]string{`0`: "0x00000000", `"0xc0000139"`: "0xC0000139", `-1`: "0xFFFFFFFF", `"4294967295"`: "0xFFFFFFFF"} {
		c, ok := exitCode([]byte(raw))
		if !ok || hex(c) != want {
			t.Errorf("%s: %v %s", raw, ok, hex(c))
		}
	}
	if _, ok := exitCode(nil); ok {
		t.Error("nil exit code")
	}
}

func TestUAC(t *testing.T) {
	root := t.TempDir()
	write(t, root, "uac.log", strings.Join([]string{
		"2026-12-01 10:00:00 +0100 INF Building artifact list",
		"2026-12-01 10:00:01 +0100 INF Parsing live_response/process/ps.yaml",
		"2026-12-01 10:00:01 +0100 CMD ps -ef",
		"2026-12-01 10:00:02 +0100 INF Parsing files/logs/apache.yaml",
		"2026-12-01 10:00:02 +0100 CMD find /var/log/apache2 -type f 2> find: '/var/log/apache2': No such file or directory",
		"2026-12-01 10:00:03 +0100 INF Parsing live_response/system/lsmod.yaml",
		"2026-12-01 10:00:03 +0100 INF Condition 'ls /proc/modules' not satisfied. Skipping...",
		"2026-12-01 10:00:04 +0100 INF Parsing live_response/network/ss.yaml",
		"2026-12-01 10:00:04 +0100 CMD ss -tanp 2> ss: permission denied/nCannot open netlink socket",
		"2026-12-01 10:00:05 +0100 CMD ip a",
		"2026-12-01 10:00:06 +0100 INF Parsing bodyfile/bodyfile.yaml",
		"2026-12-01 10:00:06 +0100 ERR _find_based_collector: Cannot run stat collector. Target system has neither 'stat', 'statx' nor 'perl' tool available",
		"2026-12-01 10:10:00 +0100 INF Artifacts collection completed in 600 seconds",
	}, "\n"))
	r, err := Build(root, "uac", nil)
	if err != nil || r == nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"live_response/process/ps.yaml":   Collected,
		"files/logs/apache.yaml":          NotFound,
		"live_response/system/lsmod.yaml": Skipped,
		"live_response/network/ss.yaml":   Partial,
		"bodyfile/bodyfile.yaml":          Failed,
	}
	got := map[string]string{}
	for _, g := range r.Groups {
		for _, it := range g.Items {
			got[it.Name] = it.Status
		}
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %s, want %s", k, got[k], v)
		}
	}
	if len(r.Groups) != 3 || r.Groups[0].Name != "live_response" || r.Groups[0].Status != Partial {
		t.Fatalf("groups: %+v", r.Groups)
	}
	if r.Start != "2026-12-01T10:00:00+01:00" || r.End != "2026-12-01T10:10:00+01:00" {
		t.Fatalf("times: %s %s", r.Start, r.End)
	}
}

func TestUACInterrupted(t *testing.T) {
	root := t.TempDir()
	write(t, root, "uac.log", "2026-12-01 10:00:01 +0100 INF Parsing live_response/process/ps.yaml\n2026-12-01 10:00:01 +0100 CMD ps -ef\n")
	r, _ := Build(root, "uac", nil)
	if r.Groups[0].Items[0].Status != Interrupted || len(r.Notes) == 0 {
		t.Fatalf("%+v", r)
	}
}

func TestVelociraptor(t *testing.T) {
	root := t.TempDir()
	// Shape of Velociraptor's own test fixture (TestCollectionWithUpload.golden), plus an error.
	write(t, root, "collection_context.json", `{
 "session_id": "F.1234",
 "request": {"artifacts": ["Custom.TestArtifactUpload", "Windows.System.Pslist", "Windows.KapeFiles.Targets"]},
 "create_time": 1602103388000000000,
 "state": 2,
 "artifacts_with_results": ["Custom.TestArtifactUpload"],
 "query_stats": [
  {"names_with_response": ["Custom.TestArtifactUpload"], "log_rows": 3, "result_rows": 1, "uploaded_files": 3},
  {"Artifact": "Windows.System.Pslist", "status": 10, "error_message": "access denied"},
  {"Artifact": "Windows.KapeFiles.Targets"}
 ]}`)
	r, err := Build(root, "velociraptor", nil)
	if err != nil || r == nil {
		t.Fatal(err)
	}
	items := r.Groups[0].Items
	if items[0].Status != Collected || *items[0].Rows != 1 || *items[0].Files != 3 {
		t.Fatalf("collected: %+v", items[0])
	}
	if items[1].Status != Failed || items[1].Messages[0] != "access denied" {
		t.Fatalf("failed: %+v", items[1])
	}
	if items[2].Status != NotFound {
		t.Fatalf("not found: %+v", items[2])
	}
	if r.Start != "2020-10-07T20:43:08Z" {
		t.Fatalf("start: %s", r.Start)
	}
}

func TestOtherFormats(t *testing.T) {
	if r, err := Build(t.TempDir(), "generic", nil); r != nil || err != nil {
		t.Fatal(r, err)
	}
	if r, err := Build(t.TempDir(), "uac", nil); r != nil || err != nil {
		t.Fatal(r, err)
	}
}

// Names in the outcome come from the collected machine: they must not let
// the report read files outside the collection.
func TestORCOutcomeCannotLeaveCollection(t *testing.T) {
	outside := t.TempDir()
	write(t, outside, "secret.log", "x: Exceeds per sample size limit (1)\n[FAILED] secret\n")
	root := t.TempDir()
	rel, _ := filepath.Rel(filepath.Join(root, "ORC_W_H_General"), outside)
	rel = filepath.ToSlash(rel)
	write(t, root, "ORC_W_H_General/GetThis_Default/Statistics.json", orcStats)
	write(t, root, "ORC_W_H_1_Outcome.json", `{"dfir-orc":{"outcome":{"command_set":[{"name":"S","archive":{"name":"ORC_W_H_General.7z"},
	 "commands":[{"name":"`+rel+`/secret","tool":"GetThis","exit_code":0,"output":[{"name":"GetThis_Default.7z"},{"name":"`+rel+`/secret.log"}]}]}]}}}`)
	if err := os.Symlink(filepath.Join(outside, "secret.log"), filepath.Join(root, "ORC_W_H_General", "GetThis_Default.dev.log")); err != nil {
		t.Fatal(err)
	}
	r, err := Build(root, "orc", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range r.Groups {
		for _, it := range g.Items {
			for _, m := range it.Messages {
				if strings.Contains(m, "secret") || strings.Contains(m, "Exceeds") {
					t.Fatalf("read outside the collection: %q", m)
				}
			}
		}
	}
	if _, err := readTextIn(root, "ORC_W_H_General/GetThis_Default.dev.log", 1<<20); err == nil {
		t.Fatal("symbolic link followed outside the root")
	}
}
