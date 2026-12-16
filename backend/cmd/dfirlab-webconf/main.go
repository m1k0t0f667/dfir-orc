// Command dfirlab-webconf runs on the collected server, inside the DFIR-ORC
// collector built by DFIR Lab. It reads the IIS configuration (shared
// configuration included) and the HTTP.sys registry settings, then writes:
//
//   - a GetThis configuration targeting the directories the configuration
//     declares (logs, HTTPERR, failed request traces, site content), which
//     the next command of the collector runs;
//   - a JSON report of what it read, kept in the collector's output.
//
// Arguments, in DFIR-ORC's style: /getthis=<path> /report=<path>
// [/from=YYYY-MM-DD] [/to=YYYY-MM-DD] [/unlimited]. See ADR 0026.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hbriffaux/dfir-orc/backend/internal/webconf"
)

var version = "dev"

func main() {
	args := map[string]string{}
	for _, a := range os.Args[1:] {
		a = strings.TrimLeft(a, "/-")
		k, v, _ := strings.Cut(a, "=")
		args[strings.ToLower(k)] = strings.Trim(v, `"`)
	}
	if args["getthis"] == "" || args["report"] == "" {
		fmt.Fprintln(os.Stderr, "usage : dfirlab-webconf /getthis=<fichier> /report=<fichier> [/from=AAAA-MM-JJ] [/to=AAAA-MM-JJ] [/unlimited]")
		os.Exit(2)
	}
	var o webconf.CollectOptions
	_, o.Unlimited = args["unlimited"]
	for _, d := range []struct {
		key string
		dst *time.Time
	}{{"from", &o.From}, {"to", &o.To}} {
		if v := args[d.key]; v != "" {
			t, err := time.Parse(time.DateOnly, v)
			if err != nil {
				fmt.Fprintf(os.Stderr, "date /%s invalide : %v\n", d.key, err)
				os.Exit(2)
			}
			*d.dst = t
		}
	}

	r := collect()
	r.Tool = "dfirlab-webconf " + version
	r.Host, _ = os.Hostname()

	cfg := r.GetThisConfig(o)
	if err := writePrivateFile(expandWin(args["getthis"]), cfg); err != nil {
		fmt.Fprintln(os.Stderr, "configuration GetThis :", err)
		os.Exit(1)
	}
	r.GetThis = string(cfg)
	rep, _ := json.MarshalIndent(r, "", "  ")
	if err := writeFile(expandWin(args["report"]), rep); err != nil {
		fmt.Fprintln(os.Stderr, "rapport :", err)
		os.Exit(1)
	}
	for _, t := range r.Targets {
		state := "collecté"
		if !t.Collectable {
			state = "NON collectable : " + t.Reason
		}
		fmt.Printf("%-9s %-30s %s (%s)\n", t.Kind, t.Site, t.Path, state)
	}
	for _, n := range r.Notes {
		fmt.Printf("[%s] %s %s\n", n.Level, n.Site, n.Message)
	}
}

// collect reads the configuration of the local server. A server without
// IIS still gets a report (no site) and a GetThis configuration.
func collect() *webconf.Report {
	env := webconf.Env{Getenv: os.Getenv, FSType: fsType, ReadFile: os.ReadFile}
	dir := inetsrvConfigDir()
	appHostPath := filepath.Join(dir, "applicationHost.config")
	files := []webconf.ConfigFile{}

	shared := ""
	redirPath := filepath.Join(dir, "redirection.config")
	if b, err := os.ReadFile(redirPath); err == nil {
		files = append(files, webconf.ConfigFile{Path: winPath(redirPath), Read: true})
		if p := webconf.SharedConfigPath(b); p != "" {
			shared = env.Resolve(p)
			appHostPath = filepath.Join(shared, "applicationHost.config")
		}
	}
	b, err := os.ReadFile(appHostPath)
	var r *webconf.Report
	if err == nil {
		r, err = webconf.Analyze(env, b, winPath(appHostPath))
	}
	if err != nil || r == nil {
		r = &webconf.Report{GeneratedAt: time.Now().UTC(), LogInUTF8: true, CentralMode: "Site",
			HTTPErr: webconf.HTTPErr{Directory: `%SystemRoot%\System32\LogFiles`, Source: "default", Enabled: true,
				Resolved: env.Resolve(`%SystemRoot%\System32\LogFiles\HTTPERR`)}}
		msg := "IIS absent"
		if err != nil && !os.IsNotExist(err) {
			msg = err.Error()
		}
		files = append(files, webconf.ConfigFile{Path: winPath(appHostPath), Error: msg})
	}
	r.ConfigFiles = append(files, r.ConfigFiles...)
	r.SharedConfig = shared
	if p := filepath.Join(dir, "administration.config"); fileExists(p) {
		r.ConfigFiles = append(r.ConfigFiles, webconf.ConfigFile{Path: winPath(p), Read: true})
	}
	if d, enabled, ok := httpErrSettings(); ok {
		r.SetHTTPErr(env, d, enabled)
	}
	r.Plan(env)
	return r
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}

// winPath returns the path as the server knows it: a 32-bit process reads
// System32 through Sysnative.
func winPath(p string) string {
	return strings.Replace(p, `\Sysnative\`, `\System32\`, 1)
}

// expandWin expands %VARIABLES% the way cmd.exe does.
func expandWin(s string) string {
	return webconf.Env{Getenv: os.Getenv}.Resolve(s)
}

func writeFile(p string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	return os.WriteFile(p, b, 0o644)
}
