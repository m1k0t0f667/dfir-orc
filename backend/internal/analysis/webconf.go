package analysis

import (
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/hbriffaux/dfir-orc/backend/internal/logfiles"
	"github.com/hbriffaux/dfir-orc/backend/internal/webconf"
	"github.com/hbriffaux/dfir-orc/backend/internal/weblogs"
)

// webConfReport is a dfirlab-webconf report found in a collection.
type webConfReport struct {
	rel string
	r   *webconf.Report
}

// findWebConfReports reads the webconf.json files written by the collector
// (archive DFIRLab_WebConf, ADR 0026).
func findWebConfReports(dir string, log io.Writer) []webConfReport {
	var out []webConfReport
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() || !strings.EqualFold(d.Name(), "webconf.json") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		var r webconf.Report
		if err := json.Unmarshal(b, &r); err != nil || !strings.HasPrefix(r.Tool, "dfirlab-webconf") {
			fmt.Fprintf(log, "rapport de configuration IIS illisible : %s\n", p)
			return nil
		}
		rel, _ := filepath.Rel(dir, p)
		out = append(out, webConfReport{rel: filepath.ToSlash(rel), r: &r})
		return nil
	})
	return out
}

// collectedFiles indexes the GetThis.csv files of a DFIR-ORC collection:
// the original path (without drive) of every collected file, and the
// original path of each sample file by its name in the archive.
type collectedFiles struct {
	paths  []string          // lower-cased, backslashes
	byData map[string]string // lower-cased data file name -> original path
}

func readGetThisCSVs(dir string) *collectedFiles {
	c := &collectedFiles{byData: map[string]string{}}
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() || !strings.EqualFold(d.Name(), "GetThis.csv") {
			return nil
		}
		f, err := os.Open(p)
		if err != nil {
			return nil
		}
		defer f.Close()
		cr, err := csvReader(f)
		if err != nil {
			return nil
		}
		head, err := cr.Read()
		if err != nil {
			return nil
		}
		iFull, iSample := -1, -1
		for i, h := range head {
			switch strings.TrimSpace(h) {
			case "FullName":
				iFull = i
			case "SampleName":
				iSample = i
			}
		}
		if iFull < 0 {
			return nil
		}
		for {
			rec, err := cr.Read()
			if err != nil {
				break
			}
			if iFull >= len(rec) || rec[iFull] == "" {
				continue
			}
			full := rec[iFull]
			c.paths = append(c.paths, strings.ToLower(full))
			if iSample >= 0 && iSample < len(rec) && rec[iSample] != "" {
				s := strings.ReplaceAll(rec[iSample], `\`, "/")
				c.byData[strings.ToLower(filepath.Base(s))] = full
			}
		}
		return nil
	})
	return c
}

// count returns how many collected files lie under dir (a Windows path,
// drive letter ignored: GetThis records paths relative to the volume).
func (c *collectedFiles) count(dir string) int {
	_, rest, ok := webconf.SplitVolume(dir)
	if !ok {
		return 0
	}
	prefix := strings.ToLower(strings.TrimRight(rest, `\`)) + `\`
	n := 0
	for _, p := range c.paths {
		if strings.HasPrefix(p, prefix) {
			n++
		}
	}
	return n
}

// originalPath returns where a collected file came from, when known.
func (c *collectedFiles) originalPath(path string) string {
	return c.byData[strings.ToLower(filepath.Base(path))]
}

type webConfCoverage struct {
	findings int
	sites    int
	source   string // collecteur | hors ligne | ""
}

// checkWebConf reports what the IIS configuration says about the logs:
// logging turned off or sent to ETW only, directories DFIR-ORC cannot read,
// and directories the configuration declares but from which nothing was
// collected. It uses the collector's report when present, otherwise the
// collected applicationHost.config (with Windows default values for the
// environment variables).
func checkWebConf(dir string, reports []webConfReport, configs []weblogs.ConfigFile, host string, findings findingSink, levels map[string]int, log io.Writer) (webConfCoverage, error) {
	var cov webConfCoverage
	files := readGetThisCSVs(dir)
	var rep *webconf.Report
	repFile := ""
	if len(reports) > 0 {
		sort.Slice(reports, func(i, j int) bool { return reports[i].r.GeneratedAt.After(reports[j].r.GeneratedAt) })
		rep, repFile, cov.source = reports[0].r, reports[0].rel, "collecteur"
	} else {
		rep, repFile = offlineWebConf(configs, files, log)
		if rep == nil {
			return cov, nil
		}
		cov.source = "hors ligne"
	}
	cov.sites = len(rep.Sites)
	fmt.Fprintf(log, "configuration IIS (%s, %s) : %d sites, %d dossiers déclarés, %d remarques\n",
		cov.source, repFile, len(rep.Sites), len(rep.Targets), len(rep.Notes))

	add := func(id, title, level, target string, extra map[string]any) error {
		data := map[string]any{
			"rule": map[string]any{"title": title, "id": id, "level": level, "author": "DFIR Lab",
				"source": "plateforme/iis-webconf"},
			"report": repFile, "config_source": cov.source,
		}
		for k, v := range extra {
			data[k] = v
		}
		b, _ := json.Marshal(data)
		sev := normSeverity(level)
		if err := findings.add(Finding{Severity: sev, RuleTitle: title, RuleID: id, Host: host, Target: target, Data: b}); err != nil {
			return err
		}
		levels[sev]++
		cov.findings++
		return nil
	}

	for _, n := range rep.Notes {
		if n.Code == "not-collectable" {
			continue // reported below with the target
		}
		title, ok := webConfNoteTitles[n.Code]
		if !ok {
			continue
		}
		target := n.Message
		if n.Site != "" {
			target = n.Site + " — " + n.Message
		}
		if err := add("dfirlab-webconf-"+n.Code, title, n.Level, target, map[string]any{"site": n.Site, "reason": n.Message}); err != nil {
			return cov, err
		}
	}

	haveCSV := len(files.paths) > 0
	for _, t := range rep.Targets {
		if t.Kind == webconf.KindConfig {
			continue
		}
		extra := map[string]any{"site": t.Site, "kind": t.Kind, "path": t.Path, "format": t.Format}
		if !t.Collectable {
			if err := add("dfirlab-webconf-not-collectable", "Dossier IIS hors de portée de DFIR-ORC", "medium",
				fmt.Sprintf("%s : %s (%s)", targetLabel(t), t.Path, t.Reason), merge(extra, map[string]any{"reason": t.Reason})); err != nil {
				return cov, err
			}
			continue
		}
		if !haveCSV {
			continue // not a DFIR-ORC collection (or GetThis.csv missing): cannot tell
		}
		n := files.count(t.Path)
		fmt.Fprintf(log, "  %s %s : %d fichiers collectés\n", t.Kind, t.Path, n)
		if n > 0 {
			continue
		}
		level := "medium"
		switch {
		case t.Kind == webconf.KindLogs || t.Kind == webconf.KindFTPLogs:
		case cov.source == "hors ligne":
			// The stock ORC configuration does not look for these.
			level = "informational"
		default:
			level = "low"
		}
		if err := add("dfirlab-webconf-not-collected", "Dossier déclaré par la configuration IIS sans fichier collecté", level,
			fmt.Sprintf("%s : %s — dossier vide, purgé, ou collecte incomplète (plafond de taille, archive décochée)", targetLabel(t), t.Path),
			extra); err != nil {
			return cov, err
		}
	}
	return cov, nil
}

func merge(a, b map[string]any) map[string]any {
	for k, v := range b {
		a[k] = v
	}
	return a
}

func targetLabel(t webconf.Target) string {
	label := map[string]string{
		webconf.KindLogs: "journaux", webconf.KindFTPLogs: "journaux FTP", webconf.KindHTTPErr: "HTTPERR",
		webconf.KindFREB: "traces de requêtes en échec", webconf.KindContent: "contenu du site",
	}[t.Kind]
	if t.Site != "" {
		return label + " du site " + t.Site
	}
	return label
}

var webConfNoteTitles = map[string]string{
	"logging-disabled": "Journalisation IIS désactivée",
	"etw-only":         "Journal IIS envoyé uniquement vers ETW",
	"dont-log":         "Requêtes IIS exclues du journal (dontLog)",
	"custom-format":    "Journal IIS confié à un module personnalisé",
	"binary-log":       "Journal IIS central binaire",
	"missing-fields":   "Champs utiles absents des journaux IIS",
	"httperr-disabled": "Journal d'erreurs HTTP.sys désactivé",
}

// offlineWebConf rebuilds the report from the collected live
// applicationHost.config (not the inetpub\history copies).
func offlineWebConf(configs []weblogs.ConfigFile, files *collectedFiles, log io.Writer) (*webconf.Report, string) {
	for _, cf := range configs {
		if !strings.EqualFold(cf.Name, "applicationHost.config") {
			continue
		}
		orig := files.originalPath(cf.Path)
		where := strings.ToLower(orig)
		if where == "" {
			where = strings.ToLower(strings.ReplaceAll(cf.Rel, "/", `\`))
		}
		if !strings.Contains(where, `\inetsrv\config\`) || strings.Contains(where, `\history\`) {
			continue
		}
		b, err := os.ReadFile(cf.Path)
		if err != nil {
			continue
		}
		name := orig
		if name == "" {
			name = logfiles.OriginalName(cf.Path)
		}
		r, err := webconf.Analyze(webconf.Env{}, b, name)
		if err != nil {
			fmt.Fprintf(log, "applicationHost.config illisible (%s) : %v\n", cf.Rel, err)
			continue
		}
		r.Offline = true
		r.Plan(webconf.Env{})
		return r, cf.Rel
	}
	return nil, ""
}
