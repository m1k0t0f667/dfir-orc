package analysis

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/hbriffaux/dfir-orc/backend/internal/sigma"
	"github.com/hbriffaux/dfir-orc/backend/internal/sources"
	"github.com/hbriffaux/dfir-orc/backend/internal/weblogs"
)

const maxFindingsPerRule = 1000

// webEvent adapts a parsed log line to the Sigma evaluator.
type webEvent struct {
	fields map[string]string // lower-cased names
	raw    string
}

func (e webEvent) Field(n string) (string, bool) {
	v, ok := e.fields[strings.ToLower(n)]
	return v, ok
}
func (e webEvent) Raw() string { return e.raw }

type webRuleSet struct {
	access, errors []*sigma.Rule
	correlations   []*sigma.Rule
	suppressed     map[*sigma.Rule]bool // only used through correlations
	correlated     map[*sigma.Rule]bool // hits must be kept for correlations
	loaded         int
	unsupported    []string
}

func isAccessRule(r *sigma.Rule) bool {
	return strings.EqualFold(r.Logsource.Category, "webserver")
}

func isErrorRule(r *sigma.Rule) bool {
	switch strings.ToLower(r.Logsource.Service) {
	case "apache", "nginx", "error", "php":
		return r.Logsource.Category == ""
	}
	return false
}

// loadWebRules gathers the embedded platform rules and the web server rules
// of every enabled Sigma source.
func loadWebRules(ctx context.Context, reg *sources.Registry) (*webRuleSet, error) {
	var srcs []sources.Installed
	if reg != nil {
		var err error
		if srcs, err = reg.ByRole(ctx, sources.RoleSigmaRules); err != nil {
			return nil, err
		}
	}
	return loadWebRulesFrom(srcs)
}

// loadWebRulesFromDirs is loadWebRules for plain directories (tests).
func loadWebRulesFromDirs(dirs ...string) (*webRuleSet, error) {
	var srcs []sources.Installed
	for _, d := range dirs {
		srcs = append(srcs, sources.Installed{ID: filepath.Base(d), Dir: d})
	}
	return loadWebRulesFrom(srcs)
}

func loadWebRulesFrom(srcs []sources.Installed) (*webRuleSet, error) {
	rs := &webRuleSet{suppressed: map[*sigma.Rule]bool{}, correlated: map[*sigma.Rule]bool{}}
	var all []*sigma.Rule
	add := func(name string, data []byte, strict bool) error {
		rules, err := sigma.Parse(data, name)
		if err != nil {
			if strict {
				return fmt.Errorf("règle plateforme %s : %w", name, err)
			}
			rs.unsupported = append(rs.unsupported, name+" : "+firstLine(err.Error()))
			return nil
		}
		for _, r := range rules {
			st := strings.ToLower(r.Status)
			if st == "deprecated" || st == "unsupported" {
				continue
			}
			all = append(all, r)
		}
		return nil
	}
	for _, f := range weblogs.PlatformRules() {
		if err := add(f.Name, f.Data, true); err != nil {
			return nil, err
		}
	}
	for _, src := range srcs {
		_ = filepath.WalkDir(src.Dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(strings.ToLower(p), ".yml") {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return nil
			}
			// Cheap pre-filter before parsing ~4000 Sigma files.
			s := string(b)
			if !strings.Contains(s, "webserver") && !strings.Contains(s, "service: apache") && !strings.Contains(s, "service: nginx") {
				return nil
			}
			rel, _ := filepath.Rel(src.Dir, p)
			return add(src.ID+"/"+filepath.ToSlash(rel), b, false)
		})
	}

	refs := map[string]*sigma.Rule{}
	for _, r := range all {
		if r.IsCorrelation() {
			continue
		}
		for _, k := range r.Ref() {
			refs[k] = r
		}
	}
	for _, r := range all {
		switch {
		case r.IsCorrelation():
			ok := true
			for _, ref := range r.Correlation.Rules {
				base, found := refs[ref]
				if !found {
					ok = false
					rs.unsupported = append(rs.unsupported, r.Source+" : règle référencée introuvable "+ref)
					break
				}
				rs.correlated[base] = true
				if !r.Correlation.Generate {
					rs.suppressed[base] = true
				}
			}
			if ok {
				rs.correlations = append(rs.correlations, r)
				rs.loaded++
			}
		case isAccessRule(r):
			rs.access = append(rs.access, r)
			rs.loaded++
		case isErrorRule(r):
			rs.errors = append(rs.errors, r)
			rs.loaded++
		}
	}
	return rs, nil
}

// runWebLogs parses web server logs into the timeline and evaluates the web
// rules. It returns a skip reason when the collection holds no web log.
func runWebLogs(ctx context.Context, reg *sources.Registry, dir, host string, events eventSink, findings findingSink, log io.Writer) (map[string]any, string, error) {
	nEvents, routine := 0, 0
	files, dups, err := weblogs.Discover(dir)
	if err != nil {
		return nil, "", err
	}
	if len(files) == 0 {
		return nil, "aucun journal web (Apache, nginx ou PHP) dans la collecte", nil
	}
	for _, d := range dups {
		fmt.Fprintf(log, "doublon ignoré : %s (identique à %s)\n", d.Rel, d.SameAs)
	}
	rules, err := loadWebRules(ctx, reg)
	if err != nil {
		return nil, "", err
	}
	fmt.Fprintf(log, "%d journaux web, %d règles chargées (%d accès, %d erreurs, %d corrélations), %d ignorées\n",
		len(files), rules.loaded, len(rules.access), len(rules.errors), len(rules.correlations), len(rules.unsupported))
	for _, u := range rules.unsupported {
		fmt.Fprintf(log, "  règle ignorée : %s\n", u)
	}
	// Access logs first: their UTC offset is used to place error logs
	// (Apache 2.4 and nginx error logs carry local time without offset).
	sort.SliceStable(files, func(i, j int) bool { return files[i].Kind == weblogs.KindAccess && files[j].Kind != weblogs.KindAccess })

	var (
		hits       []sigma.Hit
		perRule    = map[*sigma.Rule]int{}
		levels     = map[string]int{}
		offsets    = map[int]int{}
		offset     = 0
		offsetNote = "UTC supposé (aucun journal d'accès)"
		lines      = map[string]int{}
		skipped    = 0
		nFindings  = 0
		capped     = map[string]int{}
	)
	emit := func(r *sigma.Rule, ev weblogs.Event, we webEvent, ts time.Time, tzNote string) error {
		if perRule[r] >= maxFindingsPerRule {
			capped[r.Title]++
			return nil
		}
		perRule[r]++
		sev := normSeverity(r.Level)
		levels[sev]++
		nFindings++
		data, _ := json.Marshal(map[string]any{
			"rule":   ruleMeta(r),
			"file":   ev.File,
			"line":   ev.Line,
			"raw":    ev.Raw,
			"fields": ev.Fields,
			"tz":     tzNote,
		})
		t := ts
		return findings.add(Finding{TS: &t, Severity: sev, RuleTitle: r.Title, RuleID: firstNonEmpty(r.ID, r.Name),
			Host: host, Target: fmt.Sprintf("%s:%d", ev.File, ev.Line), Data: data})
	}

	offsetDone := false
	for _, lf := range files {
		if lf.Kind == weblogs.KindError && !offsetDone {
			offsetDone = true
			best, n := 0, 0
			for off, c := range offsets {
				if c > n || (c == n && off < best) {
					best, n = off, c
				}
			}
			if n > 0 {
				offset = best
				offsetNote = "décalage " + fmtOffset(best) + " déduit des journaux d'accès"
			}
			fmt.Fprintf(log, "heure des journaux d'erreurs : %s\n", offsetNote)
		}
		ruleList := rules.access
		if lf.Kind == weblogs.KindError {
			ruleList = rules.errors
		}
		parsed, bad, err := weblogs.Parse(ctx, lf, 0, func(ev weblogs.Event) error {
			ts := ev.TS
			tz := "fuseau du journal"
			if lf.Kind == weblogs.KindAccess {
				offsets[ev.Offset]++
			} else if !ev.TZKnown {
				ts = ts.Add(-time.Duration(offset) * time.Second)
				tz = offsetNote
			}
			lowered := make(map[string]string, len(ev.Fields))
			for k, v := range ev.Fields {
				lowered[strings.ToLower(k)] = v
			}
			we := webEvent{fields: lowered, raw: ev.Raw}
			matched := false
			for _, r := range ruleList {
				if !r.Match(we) {
					continue
				}
				matched = true
				if rules.correlated[r] {
					hits = append(hits, sigma.Hit{Rule: r, TS: ts, Event: we})
				}
				if !rules.suppressed[r] {
					if err := emit(r, ev, we, ts, tz); err != nil {
						return err
					}
				}
			}
			// Every line is evaluated by the rules, but only lines worth
			// reading go to the timeline: routine successful GET/HEAD
			// requests (millions per server) stay in the raw files.
			if lf.Kind == weblogs.KindAccess && !matched && routineAccess(ev) {
				routine++
				return nil
			}
			if events.full() {
				return nil
			}
			data, _ := json.Marshal(map[string]any{"file": ev.File, "line": ev.Line, "raw": ev.Raw, "tz": tz})
			t := ts
			if err := events.add(&t, webArtifact(lf), webMessage(ev), data); err != nil {
				return err
			}
			nEvents++
			return nil
		})
		if err != nil {
			return nil, "", fmt.Errorf("%s : %w", lf.Rel, err)
		}
		lines[lf.Kind] += parsed
		skipped += bad
		fmt.Fprintf(log, "%s (%s) : %d lignes, %d non reconnues\n", lf.Rel, lf.Kind, parsed, bad)
	}

	for _, c := range rules.correlations {
		for _, m := range c.Correlate(hits) {
			sev := normSeverity(c.Level)
			levels[sev]++
			nFindings++
			var evs []map[string]any
			for i, h := range m.Hits {
				if i >= 20 {
					break
				}
				we := h.Event.(webEvent)
				evs = append(evs, map[string]any{"rule": h.Rule.Title, "ts": h.TS, "raw": we.raw})
			}
			data, _ := json.Marshal(map[string]any{"rule": ruleMeta(c), "window_start": m.Start, "window_end": m.End,
				"group": m.Group, "events": evs, "tz": offsetNote})
			t := m.Start
			if err := findings.add(Finding{TS: &t, Severity: sev, RuleTitle: c.Title, RuleID: firstNonEmpty(c.ID, c.Name), Host: host,
				Target: fmt.Sprintf("%d événements corrélés entre %s et %s UTC", len(m.Hits), m.Start.Format("2006-01-02 15:04:05"), m.End.Format("15:04:05")),
				Data:   data}); err != nil {
				return nil, "", err
			}
		}
	}
	for title, n := range capped {
		fmt.Fprintf(log, "règle « %s » : %d détections supplémentaires non enregistrées (plafond %d)\n", title, n, maxFindingsPerRule)
	}
	return map[string]any{
		"detections":     nFindings,
		"levels":         levels,
		"files":          len(files),
		"access_lines":   lines[weblogs.KindAccess],
		"error_lines":    lines[weblogs.KindError],
		"unparsed_lines": skipped,
		"rules":          rules.loaded,
		"rules_ignored":  len(rules.unsupported),
		"error_log_time": offsetNote,
		"events":         nEvents,
		"routine_access": routine,
		"duplicates":     len(dups),
	}, "", nil
}

// routineAccess reports read-only requests that need not be copied to the
// timeline unless a rule matched them: successful GET/HEAD, and GET/HEAD
// without a status code (mod_ssl ssl_request_log, which repeats the requests
// of ssl_access_log without the HTTP status).
func routineAccess(ev weblogs.Event) bool {
	switch strings.ToUpper(ev.Fields["cs-method"]) {
	case "GET", "HEAD":
	default:
		return false
	}
	status := ev.Fields["sc-status"]
	if status == "" {
		return true
	}
	st, err := strconv.Atoi(status)
	return err == nil && st < 400
}

func webArtifact(lf weblogs.LogFile) string {
	prefix := "WebLogs.Access/"
	if lf.Kind == weblogs.KindError {
		prefix = "WebLogs.Error/"
	}
	return prefix + lf.Rel
}

func webMessage(ev weblogs.Event) string {
	f := ev.Fields
	if ev.Kind == weblogs.KindAccess {
		msg := fmt.Sprintf("%s %s → %s", f["cs-method"], f["cs-uri"], f["sc-status"])
		if f["c-ip"] != "" {
			msg += " | client: " + f["c-ip"]
		}
		if ua := f["cs-user-agent"]; ua != "" {
			msg += " | UA: " + clip(ua, 120)
		}
		return clip(msg, maxMessageChars)
	}
	msg := f["message"]
	if lvl := f["level"]; lvl != "" {
		prefix := lvl
		if f["module"] != "" {
			prefix = f["module"] + ":" + lvl
		}
		msg = "[" + prefix + "] " + msg
	}
	if f["client"] != "" {
		msg += " | client: " + f["client"]
	}
	return clip(msg, maxMessageChars)
}

func ruleMeta(r *sigma.Rule) map[string]any {
	return map[string]any{"title": r.Title, "id": r.ID, "level": r.Level, "status": r.Status, "date": r.Date,
		"author": r.Author, "description": r.Description, "references": r.References, "tags": r.Tags,
		"source": r.Source}
}

func fmtOffset(sec int) string {
	sign := "+"
	if sec < 0 {
		sign, sec = "-", -sec
	}
	return fmt.Sprintf("%s%02d:%02d", sign, sec/3600, (sec%3600)/60)
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}
