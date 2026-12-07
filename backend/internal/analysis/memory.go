package analysis

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/hbriffaux/dfir-orc/backend/internal/execx"
	"github.com/hbriffaux/dfir-orc/backend/internal/sources"
)

// Memory analysis with Volatility 3 (ADR 0018).

const FormatMemory = "memory"

// minMemoryImage is the smallest file considered a memory image: smaller
// files with a memory extension are more likely something else.
const minMemoryImage = 32 << 20

// maxMemoryImages caps how many images one run analyses.
const maxMemoryImages = 4

// volPluginTimeout bounds one plugin on one image.
const volPluginTimeout = 45 * time.Minute

// VolatilityConfig holds the symbol settings of the memory engine.
type VolatilityConfig struct {
	// CacheDir keeps Volatility's symbol cache (Windows PDB conversions,
	// remote ISF files) between runs.
	CacheDir string
	// ISFURL is the remote ISF index for Linux and macOS kernels ("" = none).
	ISFURL string
	// Offline forbids every download (Microsoft symbol server, remote ISF).
	Offline bool
}

// Raw images without a header are recognised by their extension only.
var memoryExts = map[string]bool{".raw": true, ".mem": true, ".vmem": true, ".lime": true, ".dmp": true,
	".core": true, ".elf": true, ".avml": true}

// memoryKind identifies a memory image by its header ("" if not one).
func memoryKind(p string) string {
	st, err := os.Stat(p)
	if err != nil || !st.Mode().IsRegular() || st.Size() < minMemoryImage {
		return ""
	}
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	var h [32]byte
	n, _ := io.ReadFull(f, h[:])
	b := h[:n]
	ext := strings.ToLower(filepath.Ext(p))
	switch {
	case bytes.HasPrefix(b, []byte("PAGEDU64")), bytes.HasPrefix(b, []byte("PAGEDUMP")):
		return "crashdump"
	case bytes.HasPrefix(b, []byte("EMiL")):
		return "lime"
	case bytes.HasPrefix(b, []byte("AVML")):
		return "avml"
	case len(b) >= 18 && bytes.HasPrefix(b, []byte("\x7fELF")) && b[16] == 4 && b[17] == 0:
		return "elfcore" // ET_CORE (QEMU / virsh dump, kdump)
	case bytes.HasPrefix(b, []byte("MDMP")):
		return "" // process minidump, not a full memory image
	case ext == ".dmp":
		return "" // .dmp without a crash dump header
	case memoryExts[ext]:
		return "raw"
	}
	return ""
}

// findMemoryImages lists the memory images of a collection, largest first.
func findMemoryImages(dir string) []string {
	type img struct {
		path string
		size int64
	}
	var out []img
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil
		}
		if memoryKind(p) != "" {
			if info, err := d.Info(); err == nil {
				out = append(out, img{p, info.Size()})
			}
		}
		return nil
	})
	sort.Slice(out, func(i, j int) bool {
		if out[i].size != out[j].size {
			return out[i].size > out[j].size
		}
		return out[i].path < out[j].path
	})
	paths := make([]string, len(out))
	for i, x := range out {
		paths[i] = x.path
	}
	return paths
}

// volRunner runs one Volatility plugin on an image and returns its JSON
// output. stderr is returned for the log.
type volRunner func(ctx context.Context, image, plugin string) (stdout []byte, stderr string, err error)

// newVolRunner runs Volatility from the installed wheel with the system
// Python (dependencies come from the image's Debian packages).
func newVolRunner(vol sources.Installed, symbolDirs []string, cfg VolatilityConfig, work string) volRunner {
	return func(ctx context.Context, image, plugin string) ([]byte, string, error) {
		ctx, cancel := context.WithTimeout(ctx, volPluginTimeout)
		defer cancel()
		args := []string{"-c", "import sys\nfrom volatility3.cli import main\nsys.argv[0] = 'vol'\nmain()",
			"-q", "-r", "json", "-f", image}
		if cfg.CacheDir != "" {
			args = append(args, "--cache-path", cfg.CacheDir)
		}
		for _, d := range symbolDirs {
			args = append(args, "-s", d)
		}
		if cfg.Offline {
			args = append(args, "--offline")
		} else if cfg.ISFURL != "" {
			args = append(args, "-u", cfg.ISFURL)
		}
		args = append(args, plugin)
		var out bytes.Buffer
		l, err := execx.Run(ctx, execx.Opts{Dir: work, Stdout: &out, Env: []string{"PYTHONPATH=" + vol.Dir}}, "python3", args...)
		return out.Bytes(), l, err
	}
}

// memPlugin is a Volatility plugin run by the engine. Names lists the
// plugin under its current name first, then older names, so that a pinned
// older Volatility still works.
type memPlugin struct {
	Names []string
	// Artifact shown in the timeline.
	Artifact string
	// TS lists the columns holding the event time, in order of preference.
	TS []string
	// Msg lists the columns that make up the timeline message.
	Msg []string
}

var memPlugins = map[string][]memPlugin{
	"windows": {
		{Names: []string{"windows.info.Info"}, Artifact: "Mémoire/Info", Msg: []string{"Variable", "Value"}},
		{Names: []string{"windows.pslist.PsList"}, Artifact: "Mémoire/Processus", TS: []string{"CreateTime"},
			Msg: []string{"ImageFileName", "PID", "PPID", "SessionId", "ExitTime"}},
		{Names: []string{"windows.psscan.PsScan"}, Artifact: "Mémoire/Processus (scan)", TS: []string{"CreateTime"},
			Msg: []string{"ImageFileName", "PID", "PPID", "ExitTime"}},
		{Names: []string{"windows.cmdline.CmdLine"}, Artifact: "Mémoire/Lignes de commande", Msg: []string{"Process", "PID", "Args"}},
		{Names: []string{"windows.netscan.NetScan"}, Artifact: "Mémoire/Réseau", TS: []string{"Created"},
			Msg: []string{"Proto", "LocalAddr", "LocalPort", "ForeignAddr", "ForeignPort", "State", "Owner", "PID"}},
		{Names: []string{"windows.svcscan.SvcScan"}, Artifact: "Mémoire/Services",
			Msg: []string{"Name", "Display", "State", "Start", "Binary", "Dll", "PID"}},
		{Names: []string{"windows.malware.malfind.Malfind", "windows.malfind.Malfind"}, Artifact: "Mémoire/Code injecté",
			Msg: []string{"Process", "PID", "Protection", "Tag", "Notes"}},
	},
	"linux": {
		{Names: []string{"linux.pslist.PsList"}, Artifact: "Mémoire/Processus", TS: []string{"CREATION TIME"},
			Msg: []string{"COMM", "PID", "PPID", "UID"}},
		{Names: []string{"linux.psaux.PsAux"}, Artifact: "Mémoire/Lignes de commande", Msg: []string{"COMM", "PID", "PPID", "ARGS"}},
		{Names: []string{"linux.psscan.PsScan"}, Artifact: "Mémoire/Processus (scan)", Msg: []string{"COMM", "PID", "TID", "PPID", "EXIT_STATE"}},
		{Names: []string{"linux.sockstat.Sockstat"}, Artifact: "Mémoire/Réseau",
			Msg: []string{"Process Name", "PID", "Family", "Proto", "Source Addr", "Source Port", "Destination Addr", "Destination Port", "State"}},
		{Names: []string{"linux.bash.Bash"}, Artifact: "Mémoire/Historique bash", TS: []string{"CommandTime"},
			Msg: []string{"Process", "PID", "Command"}},
		{Names: []string{"linux.malware.malfind.Malfind", "linux.malfind.Malfind"}, Artifact: "Mémoire/Code injecté",
			Msg: []string{"Process", "PID", "Path", "Protection"}},
		{Names: []string{"linux.malware.hidden_modules.Hidden_modules", "linux.hidden_modules.Hidden_modules"},
			Artifact: "Mémoire/Modules cachés", Msg: []string{"Name", "Address"}},
	},
	"mac": {
		{Names: []string{"mac.pslist.PsList"}, Artifact: "Mémoire/Processus", Msg: []string{"COMM", "PID", "PPID"}},
		{Names: []string{"mac.psaux.Psaux"}, Artifact: "Mémoire/Lignes de commande", Msg: []string{"Command", "PID", "Arguments"}},
		{Names: []string{"mac.netstat.Netstat"}, Artifact: "Mémoire/Réseau",
			Msg: []string{"Process", "PID", "Proto", "Local IP", "Local Port", "Remote IP", "Remote Port", "State"}},
		{Names: []string{"mac.bash.Bash"}, Artifact: "Mémoire/Historique bash", TS: []string{"CommandTime"},
			Msg: []string{"Process", "PID", "Command"}},
		{Names: []string{"mac.malfind.Malfind"}, Artifact: "Mémoire/Code injecté", Msg: []string{"Process", "PID", "Protection"}},
	},
}

// imageResult is what the engine learnt from one image.
type imageResult struct {
	File    string            `json:"file"`
	OS      string            `json:"os"`
	Kernel  string            `json:"kernel,omitempty"`
	Plugins map[string]int    `json:"plugins"`
	Errors  map[string]string `json:"errors,omitempty"`
}

// memoryOS guesses the OS of an image from the kernel banners Volatility
// finds. Windows kernels have no such banner.
func memoryOS(rows []map[string]any) (osName, kernel string) {
	for _, r := range rows {
		b, _ := r["Banner"].(string)
		switch {
		case strings.HasPrefix(b, "Linux version"):
			return "linux", bannerLine(b)
		case strings.Contains(b, "Darwin Kernel Version"):
			return "mac", bannerLine(b)
		}
	}
	return "windows", ""
}

func bannerLine(s string) string {
	return clip(strings.SplitN(s, "\n", 2)[0], 160)
}

// flattenRows parses Volatility's JSON renderer output (rows with nested
// __children) into a flat list.
func flattenRows(b []byte) ([]map[string]any, error) {
	var top []map[string]any
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(&top); err != nil {
		return nil, err
	}
	var out []map[string]any
	var walk func(rows []map[string]any)
	walk = func(rows []map[string]any) {
		for _, r := range rows {
			kids, _ := r["__children"].([]any)
			delete(r, "__children")
			delete(r, "File output")
			out = append(out, r)
			var sub []map[string]any
			for _, k := range kids {
				if m, ok := k.(map[string]any); ok {
					sub = append(sub, m)
				}
			}
			walk(sub)
		}
	}
	walk(top)
	return out, nil
}

func colString(r map[string]any, k string) string {
	switch v := r[k].(type) {
	case nil:
		return ""
	case string:
		return v
	case json.Number:
		return v.String()
	case bool:
		if v {
			return "true"
		}
		return "false"
	default:
		b, _ := json.Marshal(v)
		return string(b)
	}
}

func rowMessage(r map[string]any, cols []string) string {
	var parts []string
	for _, c := range cols {
		if v := strings.TrimSpace(colString(r, c)); v != "" && v != "N/A" && v != "-" {
			parts = append(parts, c+"="+v)
		}
	}
	return strings.Join(parts, " ")
}

func rowTime(r map[string]any, cols []string) *time.Time {
	for _, c := range cols {
		if t := parseTS(colString(r, c)); t != nil && t.Year() > 1971 {
			return t
		}
	}
	return nil
}

type memEventSink interface {
	add(ts *time.Time, artifact, message string, data []byte) error
	full() bool
}

// isInvalidPlugin tells a plugin name unknown to this Volatility version.
func isInvalidPlugin(stderr string) bool {
	return strings.Contains(stderr, "invalid choice")
}

// runMemory analyses every memory image of a collection.
func runMemory(ctx context.Context, run volRunner, dir, host string, images []string, events memEventSink, findings findingSink, log io.Writer) (map[string]any, []imageResult, error) {
	var results []imageResult
	totalEvents, totalFindings := 0, 0
	if len(images) > maxMemoryImages {
		fmt.Fprintf(log, "%d images mémoire, seules les %d plus grosses sont analysées\n", len(images), maxMemoryImages)
		images = images[:maxMemoryImages]
	}
	for _, img := range images {
		rel, _ := filepath.Rel(dir, img)
		rel = filepath.ToSlash(rel)
		res := imageResult{File: rel, Plugins: map[string]int{}, Errors: map[string]string{}}
		fmt.Fprintf(log, "== %s\n", rel)

		out, stderr, err := run(ctx, img, "banners.Banners")
		if ctx.Err() != nil {
			return nil, results, ctx.Err()
		}
		var banners []map[string]any
		if err == nil {
			banners, _ = flattenRows(out)
		} else {
			fmt.Fprintf(log, "banners : %s\n", tail(stderr, 1000))
		}
		res.OS, res.Kernel = memoryOS(banners)
		fmt.Fprintf(log, "système : %s %s\n", res.OS, res.Kernel)

		per := map[string][]map[string]any{}
		ok := 0
		for _, p := range memPlugins[res.OS] {
			var rows []map[string]any
			var perr error
			name := p.Names[0]
			for _, n := range p.Names {
				name = n
				start := time.Now()
				out, stderr, err := run(ctx, img, n)
				if ctx.Err() != nil {
					return nil, results, ctx.Err()
				}
				if err != nil && isInvalidPlugin(stderr) {
					perr = fmt.Errorf("plugin absent de cette version")
					continue
				}
				if err != nil {
					perr = fmt.Errorf("%v : %s", err, tail(strings.TrimSpace(stderr), 400))
					break
				}
				rows, perr = flattenRows(out)
				fmt.Fprintf(log, "%s : %d lignes en %s\n", n, len(rows), time.Since(start).Round(time.Second))
				break
			}
			if perr != nil {
				res.Errors[name] = perr.Error()
				fmt.Fprintf(log, "%s : échec : %v\n", name, perr)
				continue
			}
			ok++
			res.Plugins[name] = len(rows)
			per[p.Artifact] = rows
			for _, r := range rows {
				if events.full() {
					break
				}
				r["image"] = rel
				data, _ := json.Marshal(r)
				if err := events.add(rowTime(r, p.TS), p.Artifact, rowMessage(r, p.Msg), data); err != nil {
					return nil, results, err
				}
				totalEvents++
			}
		}
		if ok == 0 {
			// Usually missing symbols: say so instead of failing silently.
			res.Errors["symboles"] = symbolHint(res.OS)
		}
		n, err := memoryFindings(res, per, host, findings)
		if err != nil {
			return nil, results, err
		}
		totalFindings += n
		if len(res.Errors) == 0 {
			res.Errors = nil
		}
		results = append(results, res)
	}
	stats := map[string]any{"images": results, "events": totalEvents, "detections": totalFindings}
	return stats, results, nil
}

func symbolHint(osName string) string {
	if osName == "windows" {
		return "aucun plugin n'a abouti : symboles Windows introuvables (accès au serveur de symboles Microsoft, ou paquet de symboles hors ligne) ou image non reconnue"
	}
	return "aucun plugin n'a abouti : pas de symboles (ISF) pour ce noyau. Ajouter une source « Symboles Volatility » contenant l'ISF du noyau"
}

// benignRWX are processes that allocate executable writable memory by
// design (Microsoft Defender scanning and emulation engines).
var benignRWX = map[string]bool{"msmpeng.exe": true, "nissrv.exe": true, "mssense.exe": true, "mpdefendercoreservice.exe": true}

// tempDirs are where malware commonly runs from.
var tempDirs = []string{"/tmp/", "/var/tmp/", "/dev/shm/", `\appdata\local\temp\`, `\windows\temp\`, `\users\public\`, `\programdata\`, `\$recycle.bin\`}

func inTempDir(s string) bool {
	l := strings.ToLower(s)
	for _, d := range tempDirs {
		if strings.Contains(l, d) {
			return true
		}
	}
	return false
}

// executable returns the program part of a command line: the quoted
// first token, the text up to ".exe" (Windows paths may hold spaces), or
// the first word.
func executable(args string) string {
	args = strings.TrimSpace(args)
	if strings.HasPrefix(args, `"`) {
		if j := strings.IndexByte(args[1:], '"'); j >= 0 {
			return args[1 : j+1]
		}
		return args[1:]
	}
	if i := strings.Index(strings.ToLower(args), ".exe"); i >= 0 {
		return args[:i+4]
	}
	if i := strings.IndexByte(args, ' '); i > 0 {
		return args[:i]
	}
	return args
}

// memoryFindings derives detections from the plugin rows of one image.
func memoryFindings(res imageResult, per map[string][]map[string]any, host string, sink findingSink) (int, error) {
	n := 0
	add := func(sev, title, id, target string, r map[string]any) error {
		data, _ := json.Marshal(r)
		n++
		return sink.add(Finding{Severity: sev, RuleTitle: title, RuleID: id, Host: host, Target: target, Data: data})
	}
	proc := func(r map[string]any, nameCol string) string {
		return fmt.Sprintf("%s (PID %s) — %s", colString(r, nameCol), colString(r, "PID"), res.File)
	}

	// Injected code. A PE header in an anonymous executable region is one
	// finding per region; other regions (JIT compilers, antivirus) are
	// grouped into one finding per process to keep the noise down.
	type rwx struct {
		first   map[string]any
		regions []map[string]any
	}
	var order []string
	byProc := map[string]*rwx{}
	for _, r := range per["Mémoire/Code injecté"] {
		hex := strings.ToLower(strings.TrimSpace(colString(r, "Hexdump")))
		if strings.HasPrefix(hex, "4d 5a") {
			if err := add("critical", "Exécutable PE injecté en mémoire (malfind)", "vol:malfind-pe",
				proc(r, "Process")+" "+colString(r, "Protection"), r); err != nil {
				return n, err
			}
			continue
		}
		k := colString(r, "PID") + "|" + colString(r, "Process")
		g := byProc[k]
		if g == nil {
			g = &rwx{first: r}
			byProc[k] = g
			order = append(order, k)
		}
		region := map[string]any{"protection": colString(r, "Protection")}
		for _, c := range []string{"Start VPN", "End VPN", "Start", "End", "Tag", "Path", "Hexdump"} {
			if v := colString(r, c); v != "" {
				region[c] = v
			}
		}
		g.regions = append(g.regions, region)
	}
	for _, k := range order {
		g := byProc[k]
		sev := "medium"
		if benignRWX[strings.ToLower(colString(g.first, "Process"))] {
			sev = "low"
		}
		d := map[string]any{"Process": colString(g.first, "Process"), "PID": colString(g.first, "PID"),
			"image": res.File, "regions": g.regions}
		target := fmt.Sprintf("%s : %d zone(s)", proc(g.first, "Process"), len(g.regions))
		if err := add(sev, "Mémoire exécutable et inscriptible sans fichier (malfind)", "vol:malfind", target, d); err != nil {
			return n, err
		}
	}

	// Processes found by scanning but missing from the kernel's list.
	listed := map[string]bool{}
	for _, r := range per["Mémoire/Processus"] {
		listed[colString(r, "PID")] = true
	}
	if len(listed) > 0 {
		for _, r := range per["Mémoire/Processus (scan)"] {
			pid := colString(r, "PID")
			if listed[pid] || pid == "0" {
				continue
			}
			alive := false
			name := "ImageFileName"
			if res.OS == "windows" {
				et := colString(r, "ExitTime")
				alive = et == "" || et == "N/A"
			} else {
				name = "COMM"
				alive = colString(r, "EXIT_STATE") == "TASK_RUNNING" && colString(r, "TID") == pid
			}
			if !alive {
				continue
			}
			if err := add("high", "Processus caché : trouvé par scan mais absent de la liste du noyau", "vol:hidden-process", proc(r, name), r); err != nil {
				return n, err
			}
		}
	}

	// Processes started from a temporary or world-writable directory.
	for _, r := range per["Mémoire/Lignes de commande"] {
		args := colString(r, "Args")
		name := "Process"
		switch res.OS {
		case "linux":
			args, name = colString(r, "ARGS"), "COMM"
		case "mac":
			args, name = colString(r, "Arguments"), "Command"
		}
		if inTempDir(executable(args)) {
			if err := add("medium", "Processus lancé depuis un répertoire temporaire", "vol:temp-exec", proc(r, name)+" : "+clip(args, 300), r); err != nil {
				return n, err
			}
		}
	}

	// Kernel modules hidden from the module list (rootkit).
	for _, r := range per["Mémoire/Modules cachés"] {
		if err := add("high", "Module noyau caché", "vol:hidden-module", colString(r, "Name")+" — "+res.File, r); err != nil {
			return n, err
		}
	}
	return n, nil
}
