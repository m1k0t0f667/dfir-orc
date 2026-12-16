package analysis

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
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
	*sigmaSet
	access, errors []*sigma.Rule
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
func loadWebRules(ctx context.Context, reg *sources.Registry, extra []sources.Installed) (*webRuleSet, error) {
	srcs, err := sigmaSources(ctx, reg)
	if err != nil {
		return nil, err
	}
	return loadWebRulesFrom(append(srcs, extra...))
}

// loadWebRulesFromDirs is loadWebRules for plain directories (tests).
func loadWebRulesFromDirs(dirs ...string) (*webRuleSet, error) {
	return loadWebRulesFrom(dirSources(dirs...))
}

func loadWebRulesFrom(srcs []sources.Installed) (*webRuleSet, error) {
	set, err := loadSigmaSet(srcs, weblogs.PlatformRules(),
		func(s string) bool {
			return strings.Contains(s, "webserver") || strings.Contains(s, "service: apache") || strings.Contains(s, "service: nginx")
		},
		func(r *sigma.Rule) bool { return isAccessRule(r) || isErrorRule(r) })
	if err != nil {
		return nil, err
	}
	rs := &webRuleSet{sigmaSet: set}
	for _, r := range set.rules {
		if isAccessRule(r) {
			rs.access = append(rs.access, r)
		} else {
			rs.errors = append(rs.errors, r)
		}
	}
	return rs, nil
}

// runWebLogs parses web server logs into the timeline and evaluates the web
// rules. It returns a skip reason when the collection holds no web log.
func runWebLogs(ctx context.Context, reg *sources.Registry, extra []sources.Installed, dir, host string, events eventSink, findings findingSink, log io.Writer) (map[string]any, string, error) {
	return runWebLogsRequests(ctx, reg, extra, dir, host, events, findings, nil, log)
}

// runWebLogsRequests is runWebLogs that also keeps every access log line
// in requests (nil: not kept) for the HTTP investigation view.
func runWebLogsRequests(ctx context.Context, reg *sources.Registry, extra []sources.Installed, dir, host string, events eventSink, findings findingSink,
	requests requestSink, log io.Writer) (map[string]any, string, error) {
	nEvents, routine, nRequests := 0, 0, 0
	files, dups, err := weblogs.Discover(dir)
	if err != nil {
		return nil, "", err
	}
	configs, err := weblogs.DiscoverConfigs(dir)
	if err != nil {
		return nil, "", err
	}
	webConfReports := findWebConfReports(dir, log)
	if len(files) == 0 && len(configs) == 0 && len(webConfReports) == 0 {
		return nil, "aucun journal web (Apache, nginx, PHP, IIS) ni configuration IIS dans la collecte", nil
	}
	configLevels := map[string]int{}
	nConfigFindings, err := checkIISConfigs(configs, host, findings, configLevels, log)
	if err != nil {
		return nil, "", err
	}
	coverage, err := checkWebConf(dir, webConfReports, configs, host, findings, configLevels, log)
	if err != nil {
		return nil, "", err
	}
	nConfigFindings += coverage.findings
	for _, d := range dups {
		fmt.Fprintf(log, "doublon ignoré : %s (identique à %s)\n", d.Rel, d.SameAs)
	}
	rules, err := loadWebRules(ctx, reg, extra)
	if err != nil {
		return nil, "", err
	}
	fmt.Fprintf(log, "%d journaux web, %d règles chargées (%d accès, %d erreurs, %d corrélations), %d ignorées\n",
		len(files), rules.loaded(), len(rules.access), len(rules.errors), len(rules.correlations), len(rules.unsupported))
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
				if ev.TZKnown {
					offsets[ev.Offset]++
				} else {
					tz = "heure locale du serveur, fuseau inconnu (format IIS natif)"
				}
			} else if !ev.TZKnown {
				ts = ts.Add(-time.Duration(offset) * time.Second)
				tz = offsetNote
			}
			lowered := make(map[string]string, len(ev.Fields))
			for k, v := range ev.Fields {
				lowered[strings.ToLower(k)] = v
			}
			we := webEvent{fields: lowered, raw: ev.Raw}
			var alt *webEvent
			if len(ev.Alt) > 0 {
				af := make(map[string]string, len(lowered))
				for k, v := range lowered {
					af[k] = v
				}
				for k, v := range ev.Alt {
					af[strings.ToLower(k)] = v
				}
				alt = &webEvent{fields: af, raw: ev.Raw}
			}
			matched := false
			for _, r := range ruleList {
				if !r.Match(we) && (alt == nil || !r.Match(*alt)) {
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
			if requests != nil && lf.Kind == weblogs.KindAccess && !requests.full() {
				if err := requests.add(ev, ts, matched); err != nil {
					return err
				}
				nRequests++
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
	for sev, n := range configLevels {
		levels[sev] += n
	}
	nFindings += nConfigFindings
	for title, n := range capped {
		fmt.Fprintf(log, "règle « %s » : %d détections supplémentaires non enregistrées (plafond %d)\n", title, n, maxFindingsPerRule)
	}
	return map[string]any{
		"detections":      nFindings,
		"levels":          levels,
		"files":           len(files),
		"access_lines":    lines[weblogs.KindAccess],
		"error_lines":     lines[weblogs.KindError],
		"unparsed_lines":  skipped,
		"rules":           rules.loaded(),
		"rules_ignored":   len(rules.unsupported),
		"error_log_time":  offsetNote,
		"events":          nEvents,
		"routine_access":  routine,
		"requests":        nRequests,
		"requests_capped": requests != nil && requests.full(),
		"duplicates":      len(dups),
		"config_files":    len(configs),
		"config_findings": nConfigFindings,
		"iis_sites":       coverage.sites,
		"iis_config_read": coverage.source,
	}, "", nil
}

// checkIISConfigs reports the security-relevant entries of the IIS and
// ASP.NET configuration files (modules, filters, handlers, machineKey).
func checkIISConfigs(configs []weblogs.ConfigFile, host string, findings findingSink, levels map[string]int, log io.Writer) (int, error) {
	n := 0
	for _, cf := range configs {
		list, err := weblogs.CheckConfig(cf)
		if err != nil {
			fmt.Fprintf(log, "configuration %s illisible : %v\n", cf.Rel, err)
			continue
		}
		fmt.Fprintf(log, "configuration %s (%s) : %d points à vérifier\n", cf.Rel, cf.Name, len(list))
		for _, c := range list {
			data, _ := json.Marshal(map[string]any{
				"rule": map[string]any{"title": c.Title, "id": c.ID, "level": c.Level, "author": "DFIR Lab",
					"description": c.Advice, "source": "plateforme/iis-config"},
				"file": c.File, "original_name": c.Original, "line": c.Line, "element": c.Element,
				"attributes": c.Attrs, "reason": c.Reason, "advice": c.Advice,
			})
			if err := findings.add(Finding{Severity: normSeverity(c.Level), RuleTitle: c.Title, RuleID: c.ID, Host: host,
				Target: fmt.Sprintf("%s:%d — %s", c.Original, c.Line, c.Reason), Data: data}); err != nil {
				return n, err
			}
			levels[normSeverity(c.Level)]++
			n++
		}
	}
	return n, nil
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
