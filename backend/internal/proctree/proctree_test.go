package proctree

import (
	"context"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Velocidex/ordereddict"
)

var t0 = time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)

func at(sec int) time.Time { return t0.Add(time.Duration(sec) * time.Second) }

func byImage(t *testing.T, tr *Tree, name string) []*Node {
	t.Helper()
	var out []*Node
	for _, n := range tr.Nodes {
		if n.Name() == name {
			out = append(out, n)
		}
	}
	return out
}

func parentName(tr *Tree, n *Node) string {
	if n.Parent < 0 {
		return ""
	}
	return tr.Nodes[n.Parent].Name()
}

// A web shell under IIS seen by Security auditing only: the tree goes
// services.exe → w3wp.exe → cmd.exe → whoami.exe, PIDs are hexadecimal in
// the records, and w3wp.exe started before the logs begin (inferred).
func TestBuildSecurityChain(t *testing.T) {
	h := "WEB1"
	recs := []Record{
		{Source: SourceSecurity, Host: h, PID: 0x1a4, PPID: 0x2f0, Image: `C:\Windows\System32\cmd.exe`, ParentImage: `C:\Windows\System32\inetsrv\w3wp.exe`,
			CommandLine: `cmd.exe /c whoami`, Start: at(10), Key: "a"},
		{Source: SourceSecurity, Host: h, PID: 0x1b0, PPID: 0x1a4, Image: `C:\Windows\System32\whoami.exe`, ParentImage: `C:\Windows\System32\cmd.exe`,
			Start: at(11), Key: "b"},
		// Same record from a shadow copy.
		{Source: SourceSecurity, Host: h, PID: 0x1b0, PPID: 0x1a4, Image: `C:\Windows\System32\whoami.exe`, Start: at(11), Key: "b"},
		// PID 0x1a4 reused later by another process: whoami must not move.
		{Source: SourceSecurity, Host: h, Exit: true, PID: 0x1a4, Image: `C:\Windows\System32\cmd.exe`, End: at(12), Key: "c"},
		{Source: SourceSecurity, Host: h, PID: 0x1a4, PPID: 0x300, Image: `C:\Windows\System32\notepad.exe`, Start: at(60), Key: "d"},
		{Source: SourceSecurity, Host: h, PID: 0x1c0, PPID: 0x1a4, Image: `C:\Windows\System32\calc.exe`, Start: at(61), Key: "e"},
	}
	tr := Build(recs)
	if tr.Stats.Duplicates != 1 || tr.Stats.Exits != 1 {
		t.Errorf("stats : %+v", tr.Stats)
	}
	whoami := byImage(t, tr, "whoami.exe")
	if len(whoami) != 1 || parentName(tr, whoami[0]) != "cmd.exe" {
		t.Fatalf("whoami : %+v", whoami)
	}
	cmd := tr.Nodes[whoami[0].Parent]
	if !cmd.End.Equal(at(12)) || parentName(tr, cmd) != "w3wp.exe" {
		t.Errorf("cmd : fin %v, parent %q", cmd.End, parentName(tr, cmd))
	}
	w3wp := tr.Nodes[cmd.Parent]
	if !slices.Equal(w3wp.Sources, []string{SourceInferred}) || w3wp.PID != 0x2f0 {
		t.Errorf("parent déduit : %+v", w3wp)
	}
	if !slices.Contains(cmd.Flags, FlagServerChild) {
		t.Errorf("cmd lancé par w3wp non signalé : %v", cmd.Flags)
	}
	if calc := byImage(t, tr, "calc.exe"); len(calc) != 1 || parentName(tr, calc[0]) != "notepad.exe" {
		t.Errorf("réutilisation de PID : calc sous %q", parentName(tr, calc[0]))
	}
}

// The same process seen by Sysmon, Security and memory makes one node,
// linked by GUID; memory's truncated name gives way to the full path.
func TestBuildMergesSources(t *testing.T) {
	h := "WS1"
	recs := []Record{
		{Source: SourceMemory, Host: h, PID: 5000, PPID: 4000, Image: "powershell.exe", Start: at(5), Key: "m1"},
		{Source: SourceSecurity, Host: h, PID: 5000, PPID: 4000, Image: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, Start: at(5), Key: "s1"},
		{Source: SourceSysmon, Host: h, PID: 5000, PPID: 4000, GUID: "G-PS", ParentGUID: "G-WORD",
			Image:       `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
			CommandLine: `powershell -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA`,
			ParentImage: `C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE`, Start: at(5).Add(300 * time.Millisecond), Key: "y1"},
		{Source: SourceSysmon, Host: h, PID: 4000, PPID: 3000, GUID: "G-WORD", Image: `C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE`, Start: at(1), Key: "y0"},
		{Source: SourceMemory, Host: h, PID: 6000, PPID: 5000, Image: "verylongprocessn", Start: at(7), Key: "m2"},
		{Source: SourceSysmon, Host: h, Exit: true, GUID: "G-PS", PID: 5000, End: at(9), Key: "y2"},
	}
	tr := Build(recs)
	ps := byImage(t, tr, "powershell.exe")
	if len(ps) != 1 {
		t.Fatalf("%d nœuds powershell", len(ps))
	}
	p := ps[0]
	if len(p.Sources) != 3 || !strings.Contains(p.Image, `v1.0\powershell.exe`) || p.GUID != "G-PS" || !p.End.Equal(at(9)) {
		t.Errorf("fusion : %+v", p)
	}
	if parentName(tr, p) != "winword.exe" {
		t.Errorf("parent par GUID : %q", parentName(tr, p))
	}
	for _, f := range []string{FlagOfficeChild, FlagEncodedPS} {
		if !slices.Contains(p.Flags, f) {
			t.Errorf("drapeau %s absent : %v", f, p.Flags)
		}
	}
	if child := byImage(t, tr, "verylongprocessn"); len(child) != 1 || parentName(tr, child[0]) != "powershell.exe" {
		t.Errorf("processus mémoire non rattaché")
	}
}

func TestFlagsPaths(t *testing.T) {
	cases := map[string][]string{
		`C:\Users\Public\svchost.exe`:                  {FlagUserWritable, FlagMasquerade},
		`C:\Windows\System32\svchost.exe`:              nil,
		`C:\Users\bob\AppData\Local\Temp\x\update.exe`: {FlagUserWritable},
		`/tmp/.x/kworker`:                              {FlagUserWritable},
		"svchost.exe":                                  nil, // memory: no path
	}
	for img, want := range cases {
		got := flags(&Node{Image: img}, nil)
		if !slices.Equal(got, want) {
			t.Errorf("%s : %v, attendu %v", img, got, want)
		}
	}
}

func TestToRecordSysmon(t *testing.T) {
	ev := ordereddict.NewDict().
		Set("System", ordereddict.NewDict().
			Set("EventID", ordereddict.NewDict().Set("Value", uint64(1))).
			Set("Computer", "WS1").Set("EventRecordID", uint64(42)).
			Set("TimeCreated", ordereddict.NewDict().Set("SystemTime", float64(t0.Unix())+1.5))).
		Set("EventData", ordereddict.NewDict().
			Set("UtcTime", "2026-12-01 08:00:01.250").
			Set("ProcessGuid", "{AAAA-1}").Set("ProcessId", uint64(1234)).
			Set("Image", `C:\Windows\System32\cmd.exe`).Set("CommandLine", "cmd /c dir").
			Set("ParentProcessGuid", "{BBBB-2}").Set("ParentProcessId", uint64(99)).
			Set("ParentImage", `C:\Windows\System32\inetsrv\w3wp.exe`).Set("User", `IIS APPPOOL\Intranet`).
			Set("LogonId", "0x3e7").Set("IntegrityLevel", "High"))
	r, ok := toRecord(ev, chanSysmon, "Sysmon.evtx")
	if !ok || r.Source != SourceSysmon || r.PID != 1234 || r.PPID != 99 || r.GUID != "AAAA-1" || r.ParentGUID != "BBBB-2" {
		t.Fatalf("%+v", r)
	}
	if !r.Start.Equal(t0.Add(1250*time.Millisecond)) || r.User != `IIS APPPOOL\Intranet` || r.Ref != "Sysmon.evtx#42" {
		t.Errorf("%+v", r)
	}
}

// Real Security log shipped with the EVTX parser (4688 and 4689 events).
func TestReadEVTXSecurity(t *testing.T) {
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "www.velocidex.com/golang/evtx").Output()
	if err != nil {
		t.Skip("module de l'analyseur EVTX introuvable")
	}
	p := filepath.Join(strings.TrimSpace(string(out)), "testdata", "Security.evtx")
	var recs []Record
	n, err := ReadEVTX(context.Background(), p, "Security.evtx", func(r Record) error { recs = append(recs, r); return nil })
	if err != nil {
		t.Fatal(err)
	}
	starts := 0
	for _, r := range recs {
		if !r.Exit {
			starts++
			if r.Source != SourceSecurity || r.PID == 0 || r.Image == "" || r.Start.IsZero() || r.Host == "" {
				t.Errorf("enregistrement incomplet : %+v", r)
			}
		}
	}
	if starts != 11 || n != len(recs) {
		t.Fatalf("%d créations (11 attendues), %d enregistrements", starts, n)
	}
	tr := Build(recs)
	if tr.Stats.Nodes < 11 || tr.Stats.Linked == 0 {
		t.Errorf("arbre : %+v", tr.Stats)
	}
}

// Sysmon GUIDs pointing at each other (forged or damaged logs) must not
// make a cycle, and a very deep chain is linked in linear time.
func TestBuildCycleAndDepth(t *testing.T) {
	recs := []Record{
		{Source: SourceSysmon, Host: "h", PID: 1, PPID: 2, GUID: "{a}", ParentGUID: "{b}", Image: `C:\a.exe`, Start: at(1), Key: "a"},
		{Source: SourceSysmon, Host: "h", PID: 2, PPID: 1, GUID: "{b}", ParentGUID: "{a}", Image: `C:\b.exe`, Start: at(2), Key: "b"},
	}
	tr := Build(recs)
	if tr.Stats.Linked != 1 {
		t.Fatalf("cycle linked: %+v", tr.Stats)
	}
	const depth = 200_000
	recs = recs[:0]
	for i := 1; i <= depth; i++ {
		recs = append(recs, Record{Source: SourceSysmon, Host: "h", PID: int64(i), PPID: int64(i - 1), GUID: "{" + strconv.Itoa(i) + "}",
			ParentGUID: "{" + strconv.Itoa(i-1) + "}", Image: `C:\x.exe`, Start: at(i), Key: strconv.Itoa(i)})
	}
	start := time.Now()
	tr = Build(recs)
	if tr.Stats.Linked != depth-1 {
		t.Fatalf("deep chain: %+v", tr.Stats)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("deep chain took %s", d)
	}
}
