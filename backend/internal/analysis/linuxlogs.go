package analysis

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/hbriffaux/dfir-orc/backend/internal/journald"
	"github.com/hbriffaux/dfir-orc/backend/internal/linuxlogs"
	"github.com/hbriffaux/dfir-orc/backend/internal/sigma"
	"github.com/hbriffaux/dfir-orc/backend/internal/sources"
)

// linuxEvent adapts a parsed Linux log line to the Sigma evaluator.
// Keyword rules search the raw line plus the values decoded from auditd
// hexadecimal encoding.
type linuxEvent struct {
	fields map[string]string // lower-cased names
	search string
	lower  string // search, lowercased once for every keyword rule
}

func (e linuxEvent) Field(n string) (string, bool) {
	v, ok := e.fields[strings.ToLower(n)]
	return v, ok
}
func (e linuxEvent) Raw() string { return e.search }
func (e linuxEvent) LowerRaw() string { return e.lower }

// linuxServices are the "product: linux" log sources the engine feeds;
// "" is a rule without service (any Linux log, shell histories included).
// Rules with a category (process_creation, file_event...) need an EDR
// telemetry the collections do not contain.
var linuxServices = map[string]bool{
	"": true, "auth": true, "sshd": true, "sudo": true, "cron": true, "syslog": true,
	"vsftpd": true, "clamav": true, "guacamole": true, "auditd": true,
}

func linuxRuleService(r *sigma.Rule) (string, bool) {
	ls := r.Logsource
	if !strings.EqualFold(ls.Product, "linux") || ls.Category != "" {
		return "", false
	}
	s := strings.ToLower(ls.Service)
	return s, linuxServices[s]
}

type linuxRuleSet struct {
	*sigmaSet
	byService map[string][]*sigma.Rule
}

func loadLinuxRules(ctx context.Context, reg *sources.Registry, extra []sources.Installed) (*linuxRuleSet, error) {
	srcs, err := sigmaSources(ctx, reg)
	if err != nil {
		return nil, err
	}
	return loadLinuxRulesFrom(append(srcs, extra...))
}

func loadLinuxRulesFrom(srcs []sources.Installed) (*linuxRuleSet, error) {
	set, err := loadSigmaSet(srcs, linuxlogs.PlatformRules(),
		func(s string) bool { return strings.Contains(s, "product: linux") },
		func(r *sigma.Rule) bool { _, ok := linuxRuleService(r); return ok })
	if err != nil {
		return nil, err
	}
	rs := &linuxRuleSet{sigmaSet: set, byService: map[string][]*sigma.Rule{}}
	for _, r := range set.rules {
		s, _ := linuxRuleService(r)
		rs.byService[s] = append(rs.byService[s], r)
	}
	return rs, nil
}

// services lists the rule services that apply to an event.
func linuxEventServices(ev *linuxlogs.Event) []string {
	out := []string{""}
	switch ev.Kind {
	case linuxlogs.KindAudit:
		return append(out, "auditd")
	case linuxlogs.KindVsftpd:
		return append(out, "vsftpd")
	case linuxlogs.KindHistory:
		return out
	}
	out = append(out, "syslog")
	switch ev.Kind {
	case linuxlogs.KindAuth:
		out = append(out, "auth")
	case linuxlogs.KindJournal:
		// The journal holds every facility: auth.log is what a syslog
		// daemon files under auth and authpriv.
		if f := ev.Fields["facility"]; f == "auth" || f == "authpriv" {
			out = append(out, "auth")
		}
	case linuxlogs.KindCron:
		if ev.Program != "cron" {
			out = append(out, "cron")
		}
	}
	switch ev.Program {
	case "sshd", "sudo", "cron", "vsftpd", "clamav", "guacamole":
		out = append(out, ev.Program)
	}
	return out
}

// Audit records worth reading in the timeline. The others (SYSCALL, PATH,
// CWD, PROCTITLE... millions on a busy host) are evaluated by the rules but
// only copied when a rule matched them.
var auditTimelineTypes = map[string]bool{
	"EXECVE": true, "USER_AUTH": true, "USER_LOGIN": true, "USER_LOGOUT": true, "USER_START": true,
	"USER_END": true, "USER_CMD": true, "USER_TTY": true, "TTY": true, "USER_CHAUTHTOK": true,
	"USER_ACCT": true, "USER_ERR": true, "USER_MGMT": true, "ADD_USER": true, "DEL_USER": true,
	"ADD_GROUP": true, "DEL_GROUP": true, "GRP_MGMT": true, "LOGIN": true, "SERVICE_START": true,
	"SERVICE_STOP": true, "SYSTEM_BOOT": true, "SYSTEM_SHUTDOWN": true, "SYSTEM_RUNLEVEL": true,
	"CONFIG_CHANGE": true, "DAEMON_START": true, "DAEMON_END": true, "DAEMON_ABORT": true,
	"AVC": true, "SELINUX_ERR": true,
}

func auditInTimeline(typ string) bool {
	return auditTimelineTypes[typ] || strings.HasPrefix(typ, "ANOM_")
}

// linuxFileOrder reads the most valuable logs first: the timeline has a
// global row limit that a large messages file could otherwise exhaust. The
// journal comes last: its entries are compared with the text lines already
// read, to leave out those a syslog daemon copied there.
var linuxFileOrder = map[string]int{
	linuxlogs.KindAuth: 0, linuxlogs.KindAudit: 1, linuxlogs.KindHistory: 2,
	linuxlogs.KindCron: 3, linuxlogs.KindVsftpd: 4, linuxlogs.KindSyslog: 5,
	linuxlogs.KindJournal: 6,
}

// runLinuxLogs parses Linux system logs into the timeline and evaluates the
// "product: linux" Sigma rules. It returns a skip reason when the
// collection holds no Linux log.
func runLinuxLogs(ctx context.Context, reg *sources.Registry, extra []sources.Installed, dir, host string, events eventSink, findings findingSink, log io.Writer) (map[string]any, string, error) {
	return runLinuxLogsWith(ctx, func() (*linuxRuleSet, error) { return loadLinuxRules(ctx, reg, extra) }, dir, host, events, findings, log)
}

// runLinuxLogsWith is runLinuxLogs with its rule loader, called only when
// the collection holds Linux logs (tests pass a prepared set).
func runLinuxLogsWith(ctx context.Context, load func() (*linuxRuleSet, error), dir, host string, events eventSink, findings findingSink, log io.Writer) (map[string]any, string, error) {
	files, dups, err := linuxlogs.Discover(dir)
	if err != nil {
		return nil, "", err
	}
	if len(files) == 0 {
		return nil, "aucun journal Linux (auth/secure, syslog/messages, journald, cron, auditd, vsftpd, historique shell) dans la collecte", nil
	}
	for _, d := range dups {
		fmt.Fprintf(log, "doublon ignoré : %s (identique à %s)\n", d.Rel, d.SameAs)
	}
	rules, err := load()
	if err != nil {
		return nil, "", err
	}
	loc, zoneNote := linuxlogs.Location(dir)
	fmt.Fprintf(log, "%d journaux Linux, %d règles chargées (%d corrélations), %d ignorées ; heure syslog : %s\n",
		len(files), rules.loaded(), len(rules.correlations), len(rules.unsupported), zoneNote)
	for _, u := range rules.unsupported {
		fmt.Fprintf(log, "  règle ignorée : %s\n", u)
	}
	sort.SliceStable(files, func(i, j int) bool { return linuxFileOrder[files[i].Kind] < linuxFileOrder[files[j].Kind] })

	hits := newHitStore(rules.correlations, len(rules.correlated))
	var (
		perRule     = map[*sigma.Rule]int{}
		capped      = map[string]int{}
		levels      = map[string]int{}
		lines       = map[string]int{}
		skipped     = 0
		nFindings   = 0
		nEvents     = 0
		notInTL     = 0
		timelineCap = false
		// Journal entries also present in a text log, fields journald
		// stored in a way that is not read, journal files left out.
		twins      linuxlogs.Twins
		nTwins     = 0
		undecoded  = 0
		unreadable = 0
		incomplete = 0
		hasJournal = false
	)
	for _, lf := range files {
		hasJournal = hasJournal || lf.Kind == linuxlogs.KindJournal
	}
	for _, lf := range files {
		handle := func(ev linuxlogs.Event) error {
			search := ev.Search()
			le := linuxEvent{fields: ev.Fields, search: search, lower: strings.ToLower(search)}
			var ts *time.Time
			if ev.HasTS {
				t := ev.TS
				ts = &t
			}
			matched := false
			for _, svc := range linuxEventServices(&ev) {
				for _, r := range rules.byService[svc] {
					if !r.Match(le) {
						continue
					}
					matched = true
					if rules.correlated[r] && ts != nil {
						hits.add(r, *ts, le)
					}
					if rules.suppressed[r] {
						continue
					}
					if perRule[r] >= maxFindingsPerRule {
						capped[r.Title]++
						continue
					}
					perRule[r]++
					sev := normSeverity(r.Level)
					levels[sev]++
					nFindings++
					data, _ := json.Marshal(map[string]any{"rule": ruleMeta(r), "file": ev.File, "line": ev.Line,
						"raw": ev.Raw, "fields": ev.Fields, "tz": ev.TZNote})
					if err := findings.add(Finding{TS: ts, Severity: sev, RuleTitle: r.Title, RuleID: firstNonEmpty(r.ID, r.Name),
						Host: host, Target: fmt.Sprintf("%s:%d", ev.File, ev.Line), Data: data}); err != nil {
						return err
					}
				}
			}
			if ev.Kind == linuxlogs.KindAudit && !matched && !auditInTimeline(ev.Fields["type"]) {
				notInTL++
				return nil
			}
			if events.full() {
				timelineCap = true
				return nil
			}
			data, _ := json.Marshal(map[string]any{"file": ev.File, "line": ev.Line, "raw": ev.Raw, "fields": ev.Fields, "tz": ev.TZNote})
			if err := events.add(ts, linuxArtifact(lf), linuxMessage(&ev), data); err != nil {
				return err
			}
			nEvents++
			return nil
		}
		if lf.Kind == linuxlogs.KindJournal {
			same := 0
			parsed, bad, st, err := linuxlogs.ParseJournal(ctx, lf, func(ev linuxlogs.Event) error {
				if twins.Take(&ev) {
					same++
					return nil
				}
				return handle(ev)
			})
			if err != nil {
				if !errors.Is(err, journald.ErrNotJournal) && !errors.Is(err, journald.ErrUnsupported) {
					return nil, "", fmt.Errorf("%s : %w", lf.Rel, err)
				}
				// Not a journal, or one this reader does not know: the
				// other logs are still worth reading.
				unreadable++
				fmt.Fprintf(log, "%s (journal) : non lu, %v\n", lf.Rel, err)
				continue
			}
			lines[lf.Kind] += parsed - same
			skipped += bad
			nTwins += same
			fmt.Fprintf(log, "%s (journal, %s) : %d entrées, %d sans message, %d déjà lues dans un journal texte\n",
				lf.Rel, st.State, parsed, bad, same)
			if st.BadEntries > 0 || st.Stopped != "" {
				fmt.Fprintf(log, "  fichier abîmé : %d entrées illisibles ; %s\n", st.BadEntries, firstNonEmpty(st.Stopped, "lu jusqu'au bout"))
			}
			if read := uint64(st.Entries + st.BadEntries); st.Stopped != "" || read < st.Declared || st.Undecoded[journald.OverBudget] > 0 {
				// Entries the file should hold were not read: say so where
				// the analyst looks, not only in the log.
				incomplete++
				fmt.Fprintf(log, "  lecture incomplète : %d entrées annoncées par l'en-tête, %d lues\n", st.Declared, read)
			}
			for reason, n := range st.Undecoded {
				undecoded += n
				fmt.Fprintf(log, "  %d champs non lus (%s)\n", n, reason)
			}
			if st.Truncated > 0 {
				fmt.Fprintf(log, "  %d champs coupés à %d Kio\n", st.Truncated, journald.MaxValue>>10)
			}
			continue
		}
		parsed, bad, err := linuxlogs.Parse(ctx, lf, loc, zoneNote, func(ev linuxlogs.Event) error {
			if hasJournal {
				twins.Note(&ev)
			}
			return handle(ev)
		})
		if err != nil {
			return nil, "", fmt.Errorf("%s : %w", lf.Rel, err)
		}
		lines[lf.Kind] += parsed
		skipped += bad
		fmt.Fprintf(log, "%s (%s) : %d lignes, %d non reconnues\n", lf.Rel, lf.Kind, parsed, bad)
	}
	if twins.Full {
		fmt.Fprintf(log, "journaux texte trop nombreux pour être tous comparés au journal : des messages peuvent figurer deux fois\n")
	}

	for _, c := range rules.correlations {
		for _, m := range c.Correlate(hits.hits) {
			sev := normSeverity(c.Level)
			levels[sev]++
			nFindings++
			var evs []map[string]any
			for i, h := range m.Hits {
				if i >= 20 {
					break
				}
				evs = append(evs, map[string]any{"rule": h.Rule.Title, "ts": h.TS, "raw": h.Event.Raw()})
			}
			data, _ := json.Marshal(map[string]any{"rule": ruleMeta(c), "window_start": m.Start, "window_end": m.End,
				"group": m.Group, "events": evs})
			t := m.Start
			if err := findings.add(Finding{TS: &t, Severity: sev, RuleTitle: c.Title, RuleID: firstNonEmpty(c.ID, c.Name), Host: host,
				Target: fmt.Sprintf("%d événements corrélés entre %s et %s UTC%s", len(m.Hits),
					m.Start.Format("2006-01-02 15:04:05"), m.End.Format("15:04:05"), groupSuffix(m.Group)),
				Data: data}); err != nil {
				return nil, "", err
			}
		}
	}
	// A correlation computed on part of its events may have missed what
	// came after: said with the detections, not only in the log.
	hitsDropped := 0
	for r, n := range hits.dropped {
		hitsDropped += n
		levels["medium"]++
		nFindings++
		fmt.Fprintf(log, "règle « %s » : %d événements non comptés par les corrélations (mémoire)\n", r.Title, n)
		data, _ := json.Marshal(map[string]any{"rule": ruleMeta(r), "not_counted": n,
			"note": "Trop d'événements pour être tous gardés en mémoire : les corrélations qui s'appuient sur cette règle n'ont compté que les premiers lus."})
		if err := findings.add(Finding{Severity: "medium", RuleTitle: "Corrélation incomplète : " + r.Title, RuleID: "dfirlab:correlation-incomplete",
			Host: host, Target: fmt.Sprintf("%d événements non comptés", n), Data: data}); err != nil {
			return nil, "", err
		}
	}
	for title, n := range capped {
		fmt.Fprintf(log, "règle « %s » : %d détections supplémentaires non enregistrées (plafond %d)\n", title, n, maxFindingsPerRule)
	}
	if timelineCap {
		fmt.Fprintf(log, "timeline pleine : les lignes suivantes ont été analysées mais non copiées\n")
	}
	return map[string]any{
		"detections":       nFindings,
		"levels":           levels,
		"files":            len(files),
		"lines":            lines,
		"unparsed_lines":   skipped,
		"rules":            rules.loaded(),
		"rules_ignored":    len(rules.unsupported),
		"syslog_time":      zoneNote,
		"events":           nEvents,
		"audit_not_copied": notInTL,
		"timeline_full":    timelineCap,
		"duplicates":       len(dups),
		// journald: entries left out because a text log holds the same
		// message, fields and files that could not be read.
		"journal_twins":      nTwins,
		"journal_undecoded":  undecoded,
		"journal_unreadable": unreadable,
		"journal_incomplete": incomplete,
		"correlation_capped": hitsDropped,
	}, "", nil
}

func groupSuffix(g map[string]string) string {
	if len(g) == 0 {
		return ""
	}
	keys := make([]string, 0, len(g))
	for k := range g {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+g[k])
	}
	return " (" + strings.Join(parts, ", ") + ")"
}

func linuxArtifact(lf linuxlogs.LogFile) string {
	name := map[string]string{
		linuxlogs.KindAuth: "Auth", linuxlogs.KindSyslog: "Syslog", linuxlogs.KindCron: "Cron",
		linuxlogs.KindAudit: "Auditd", linuxlogs.KindVsftpd: "Vsftpd", linuxlogs.KindHistory: "ShellHistory",
		linuxlogs.KindJournal: "Journald",
	}[lf.Kind]
	return "LinuxLogs." + name + "/" + lf.Rel
}

func linuxMessage(ev *linuxlogs.Event) string {
	f := ev.Fields
	switch ev.Kind {
	case linuxlogs.KindHistory:
		return clip("$ "+f["command"], maxMessageChars)
	case linuxlogs.KindAudit:
		typ := f["type"]
		if typ == "EXECVE" {
			return clip("EXECVE: "+f["cmdline"], maxMessageChars)
		}
		msg := typ
		for _, k := range []string{"op", "acct", "exe", "addr", "terminal", "key", "syscall", "name", "res", "success"} {
			if v := f[k]; v != "" && v != "?" && v != "(null)" {
				msg += " " + k + "=" + v
			}
		}
		return clip(msg, maxMessageChars)
	case linuxlogs.KindVsftpd:
		return clip("vsftpd: "+f["message"], maxMessageChars)
	}
	if p := f["program"]; p != "" {
		return clip(p+": "+f["message"], maxMessageChars)
	}
	return clip(f["message"], maxMessageChars)
}
