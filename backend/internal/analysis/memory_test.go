package analysis

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeImage creates a sparse file of the given size starting with header.
func writeImage(t *testing.T, p string, header []byte, size int64) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Write(header); err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(size); err != nil {
		t.Fatal(err)
	}
}

func TestMemoryKind(t *testing.T) {
	dir := t.TempDir()
	big := int64(minMemoryImage)
	elfCore := append([]byte("\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00"), 4, 0)
	elfExec := append([]byte("\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00"), 2, 0)
	cases := []struct {
		name   string
		header []byte
		size   int64
		want   string
	}{
		{"MEMORY.DMP", []byte("PAGEDU64"), big, "crashdump"},
		{"dump.bin", []byte("PAGEDUMP"), big, "crashdump"},
		{"host.lime", []byte("EMiL\x01\x00\x00\x00"), big, "lime"},
		{"capture", []byte("EMiL\x01\x00\x00\x00"), big, "lime"},
		{"vm.core", elfCore, big, "elfcore"},
		{"guest", elfCore, big, "elfcore"},
		{"program", elfExec, big, ""},
		{"physmem.raw", []byte{0, 0, 0, 0}, big, "raw"},
		{"Win10.vmem", []byte{0x53, 0xff}, big, "raw"},
		{"lsass.dmp", []byte("MDMP"), big, ""},
		{"other.dmp", []byte("xxxx"), big, ""},
		{"small.raw", []byte{0}, 1 << 20, ""},
		{"disk.img", []byte{0}, big, ""},
	}
	for _, c := range cases {
		p := filepath.Join(dir, c.name)
		writeImage(t, p, c.header, c.size)
		if got := memoryKind(p); got != c.want {
			t.Errorf("%s: memoryKind = %q, want %q", c.name, got, c.want)
		}
	}
	got := findMemoryImages(dir)
	if len(got) != 8 {
		t.Fatalf("findMemoryImages = %v", got)
	}
}

func TestFlattenRows(t *testing.T) {
	rows, err := flattenRows([]byte(`[{"PID": 4, "ImageFileName": "System", "File output": "Disabled", "__children": [
		{"PID": 300, "ImageFileName": "smss.exe", "__children": [{"PID": 400, "ImageFileName": "csrss.exe", "__children": []}]}]},
		{"PID": 9, "Offset": 18446603336221196288, "__children": []}]`))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 4 {
		t.Fatalf("rows = %d", len(rows))
	}
	if colString(rows[2], "ImageFileName") != "csrss.exe" || rows[0]["File output"] != nil {
		t.Fatalf("rows = %v", rows)
	}
	// Large addresses must not lose precision.
	if colString(rows[3], "Offset") != "18446603336221196288" {
		t.Fatalf("offset = %s", colString(rows[3], "Offset"))
	}
}

func TestExecutable(t *testing.T) {
	for in, want := range map[string]string{
		`"C:\Users\Bob Smith\AppData\Local\Temp\a b.exe" -x`: `C:\Users\Bob Smith\AppData\Local\Temp\a b.exe`,
		`C:\Users\Bob Smith\AppData\Local\Temp\x.exe -k`:     `C:\Users\Bob Smith\AppData\Local\Temp\x.exe`,
		`/tmp/.kworker-x 99999`:                              `/tmp/.kworker-x`,
		`python3 -m http.server /tmp/x`:                      `python3`,
	} {
		if got := executable(in); got != want {
			t.Errorf("executable(%q) = %q, want %q", in, got, want)
		}
	}
}

// Linux outputs shaped like Volatility 2.28 on an Ubuntu 24.04 guest.
var linuxOutputs = map[string]string{
	"banners.Banners": `[{"Banner": "Linux version 6.8.0-147-generic (buildd@lcy02-amd64-081) #147-Ubuntu SMP", "Offset": 1, "__children": []}]`,
	"linux.pslist.PsList": `[
		{"COMM": "systemd", "PID": 1, "PPID": 0, "TID": 1, "UID": 0, "CREATION TIME": "2026-12-07T18:59:42.091059+00:00", "File output": "Disabled", "__children": []},
		{"COMM": ".kworker-x", "PID": 1006, "PPID": 1, "TID": 1006, "UID": 0, "CREATION TIME": "2026-12-07T19:00:10+00:00", "__children": []}]`,
	"linux.psaux.PsAux": `[
		{"ARGS": "/tmp/.kworker-x 99999", "COMM": ".kworker-x", "PID": 1006, "PPID": 1, "__children": []},
		{"ARGS": "python3 -m http.server 4444", "COMM": "python3", "PID": 1009, "PPID": 1, "__children": []}]`,
	"linux.psscan.PsScan": `[
		{"COMM": "systemd", "EXIT_STATE": "TASK_RUNNING", "PID": 1, "PPID": 0, "TID": 1, "__children": []},
		{"COMM": "systemd", "EXIT_STATE": "TASK_RUNNING", "PID": 1, "PPID": 0, "TID": 77, "__children": []},
		{"COMM": "journalctl", "EXIT_STATE": "EXIT_DEAD", "PID": 1032, "PPID": 1, "TID": 1032, "__children": []},
		{"COMM": "rootkitd", "EXIT_STATE": "TASK_RUNNING", "PID": 666, "PPID": 1, "TID": 666, "__children": []}]`,
	"linux.sockstat.Sockstat":             `[{"Process Name": "python3", "PID": 1009, "Family": "AF_INET", "Proto": "TCP", "Source Addr": "0.0.0.0", "Source Port": "4444", "Destination Addr": "203.0.113.9", "Destination Port": "0", "State": "LISTEN", "__children": []}]`,
	"linux.bash.Bash":                     `[]`,
	"linux.malware.malfind.Malfind":       `[{"PID": 831, "Process": "unattended-upgr", "Path": "Anonymous Mapping", "Protection": "rwx", "Hexdump": "00 00 00 00", "__children": []}]`,
	"linux.hidden_modules.Hidden_modules": `[]`,
}

type fakeVol struct {
	out   map[string]string
	calls []string
}

func (f *fakeVol) run(_ context.Context, _, plugin string) ([]byte, string, error) {
	f.calls = append(f.calls, plugin)
	if o, ok := f.out[plugin]; ok {
		return []byte(o), "Volatility 3 Framework 2.28.2", nil
	}
	return nil, "vol: error: argument PLUGIN: invalid choice " + plugin, errors.New("exit status 2")
}

func TestRunMemoryLinux(t *testing.T) {
	dir := t.TempDir()
	img := filepath.Join(dir, "mem", "guest.lime")
	writeImage(t, img, []byte("EMiL"), minMemoryImage)
	f := &fakeVol{out: linuxOutputs}
	ev := &uacRec{}
	fs := &memFindings{}
	stats, res, err := runMemory(context.Background(), f.run, dir, "memtest-vm", findMemoryImages(dir), ev, fs, &strings.Builder{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 1 || res[0].OS != "linux" || !strings.HasPrefix(res[0].Kernel, "Linux version 6.8.0-147") {
		t.Fatalf("res = %+v", res)
	}
	// hidden_modules: the new name is unknown here, the old one answers.
	if res[0].Plugins["linux.hidden_modules.Hidden_modules"] != 0 || len(res[0].Errors) != 0 {
		t.Fatalf("plugins = %v errors = %v", res[0].Plugins, res[0].Errors)
	}
	if ev.byArtifact["Mémoire/Processus"] != 2 || ev.byArtifact["Mémoire/Réseau"] != 1 {
		t.Fatalf("events = %v", ev.byArtifact)
	}
	if stats["events"] != 10 {
		t.Fatalf("stats = %v", stats)
	}
	var net string
	for _, m := range ev.msgs {
		if strings.Contains(m, "4444") {
			net = m
		}
	}
	if !strings.Contains(net, "Destination Addr=203.0.113.9") {
		t.Fatalf("network message = %q", net)
	}
	if ev.ts[0] == nil || ev.ts[0].Year() != 2026 {
		t.Fatalf("pslist ts = %v", ev.ts[0])
	}
	if ev.data[0]["image"] != "mem/guest.lime" {
		t.Fatalf("data = %v", ev.data[0])
	}
	got := map[string]Finding{}
	for _, x := range fs.items {
		got[x.RuleID] = x
	}
	if len(fs.items) != 3 {
		t.Fatalf("findings = %+v", fs.items)
	}
	if h := got["vol:hidden-process"]; h.Severity != "high" || !strings.Contains(h.Target, "rootkitd (PID 666)") {
		t.Fatalf("hidden = %+v", h)
	}
	if x := got["vol:temp-exec"]; x.Severity != "medium" || !strings.Contains(x.Target, "/tmp/.kworker-x") || x.Host != "memtest-vm" {
		t.Fatalf("temp exec = %+v", x)
	}
	if m := got["vol:malfind"]; m.Severity != "medium" {
		t.Fatalf("malfind = %+v", m)
	}
}

func TestRunMemoryWindows(t *testing.T) {
	dir := t.TempDir()
	writeImage(t, filepath.Join(dir, "MEMORY.DMP"), []byte("PAGEDU64"), minMemoryImage)
	f := &fakeVol{out: map[string]string{
		"banners.Banners": `[]`,
		"windows.pslist.PsList": `[{"PID": 4, "PPID": 0, "ImageFileName": "System", "CreateTime": "2026-12-01T08:00:00+00:00", "ExitTime": null, "__children": []},
			{"PID": 4242, "PPID": 900, "ImageFileName": "updater.exe", "CreateTime": "2026-12-01T09:00:00+00:00", "ExitTime": null, "__children": []}]`,
		"windows.psscan.PsScan": `[{"PID": 4, "ImageFileName": "System", "ExitTime": null, "__children": []},
			{"PID": 5000, "ImageFileName": "old.exe", "ExitTime": "2026-12-01T08:30:00+00:00", "__children": []}]`,
		"windows.cmdline.CmdLine": `[{"PID": 4242, "Process": "updater.exe", "Args": "C:\\Users\\Bob Smith\\AppData\\Local\\Temp\\updater.exe /silent", "__children": []},
			{"PID": 800, "Process": "svchost.exe", "Args": "C:\\Windows\\system32\\svchost.exe -k netsvcs", "__children": []}]`,
		"windows.netscan.NetScan": `[{"Proto": "TCPv4", "LocalAddr": "10.0.0.5", "LocalPort": 49812, "ForeignAddr": "198.51.100.7", "ForeignPort": 443, "State": "ESTABLISHED", "PID": 4242, "Owner": "updater.exe", "Created": "2026-12-01T09:01:00+00:00", "__children": []}]`,
		// windows.info and svcscan fail (e.g. a symbol problem): the run goes on.
		"windows.malfind.Malfind": `[{"PID": 4242, "Process": "updater.exe", "Protection": "PAGE_EXECUTE_READWRITE", "Hexdump": "4d 5a 90 00 03 00", "__children": []},
			{"PID": 800, "Process": "svchost.exe", "Protection": "PAGE_EXECUTE_READWRITE", "Hexdump": "fc 48 83 e4", "__children": []},
			{"PID": 800, "Process": "svchost.exe", "Protection": "PAGE_EXECUTE_READWRITE", "Hexdump": "00 00 00 00", "__children": []},
			{"PID": 1672, "Process": "MsMpEng.exe", "Protection": "PAGE_EXECUTE_READWRITE", "Hexdump": "00 00", "__children": []}]`,
	}}
	ev := &uacRec{}
	fs := &memFindings{}
	_, res, err := runMemory(context.Background(), f.run, dir, "", findMemoryImages(dir), ev, fs, &strings.Builder{})
	if err != nil {
		t.Fatal(err)
	}
	if res[0].OS != "windows" {
		t.Fatalf("os = %s", res[0].OS)
	}
	if _, ok := res[0].Errors["windows.svcscan.SvcScan"]; !ok {
		t.Fatalf("errors = %v", res[0].Errors)
	}
	// malfind: new name absent, old name used.
	if res[0].Plugins["windows.malfind.Malfind"] != 4 {
		t.Fatalf("plugins = %v", res[0].Plugins)
	}
	sev := map[string][]string{}
	for _, x := range fs.items {
		sev[x.RuleID] = append(sev[x.RuleID], x.Severity)
	}
	if strings.Join(sev["vol:malfind-pe"], ",") != "critical" || strings.Join(sev["vol:malfind"], ",") != "medium,low" {
		t.Fatalf("malfind = %v", sev)
	}
	if len(sev["vol:hidden-process"]) != 0 {
		t.Fatalf("exited process reported as hidden: %v", sev)
	}
	if len(sev["vol:temp-exec"]) != 1 {
		t.Fatalf("temp exec = %v", sev)
	}
}

func TestRunMemoryNoSymbols(t *testing.T) {
	dir := t.TempDir()
	writeImage(t, filepath.Join(dir, "x.lime"), []byte("EMiL"), minMemoryImage)
	f := &fakeVol{out: map[string]string{
		"banners.Banners": `[{"Banner": "Linux version 3.10.0-1160.el7.x86_64", "__children": []}]`,
	}}
	_, res, err := runMemory(context.Background(), func(ctx context.Context, img, p string) ([]byte, string, error) {
		if p == "banners.Banners" {
			return f.run(ctx, img, p)
		}
		return nil, "Unsatisfied requirement plugins.PsList.kernel.symbol_table_name", errors.New("exit status 1")
	}, dir, "", findMemoryImages(dir), &uacRec{}, &memFindings{}, &strings.Builder{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res[0].Errors["symboles"], "ISF") {
		t.Fatalf("errors = %v", res[0].Errors)
	}
}

func TestUnpackMemoryImage(t *testing.T) {
	up := filepath.Join(t.TempDir(), "srv01.raw")
	writeImage(t, up, []byte{0}, minMemoryImage)
	dir := filepath.Join(t.TempDir(), "files")
	det, err := unpack(context.Background(), up, dir, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if det.Format != FormatMemory || det.Meta["memory_format"] != "raw" {
		t.Fatalf("det = %+v", det)
	}
	if imgs := findMemoryImages(dir); len(imgs) != 1 || filepath.Base(imgs[0]) != "srv01.raw" {
		t.Fatalf("images = %v", imgs)
	}
	// The upload stays for a later re-import.
	if !fileExists(up) {
		t.Fatal("upload removed")
	}
}
