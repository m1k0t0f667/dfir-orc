// Package report renders the incident report of a case (ADR 0013): the
// findings confirmed by triage, their chronology, the indicators of
// compromise and the versions of the tools and rules that produced them.
//
// The report is built from a Report value assembled by the API; rendering
// is pure (no database access) so it can be tested in isolation.
package report

import (
	"net"
	"sort"
	"strings"
	"time"
)

// MaxTimeline bounds the chronology; the summary tables stay complete.
const MaxTimeline = 500

type Report struct {
	GeneratedAt time.Time
	GeneratedBy string
	Case        Case
	Machines    []Machine
	// Confirmed findings (triage status true_positive).
	Findings []Finding
	// Open findings still to be triaged (new, in_progress), by severity.
	Pending map[string]int
	// Findings set aside by triage.
	FalsePositive, Benign, Suppressed int
	IOCs                              []IOC
}

type Case struct {
	ID          int64
	Name        string
	Description string
	Status      string
	CreatedBy   string
	CreatedAt   time.Time
}

type Machine struct {
	Collection string
	Hostname   string
	OS         string
	Format     string
	SHA256     string
	Size       int64
	ImportedAt time.Time
	Runs       []Run
}

type Run struct {
	Engine     string
	Status     string
	FinishedAt *time.Time
	Versions   map[string]string
}

type Finding struct {
	Collection string
	Host       string
	Engine     string
	TS         *time.Time
	Severity   string
	Rule       string
	RuleID     string
	Target     string
	Note       string
	TriagedBy  string
}

type IOC struct {
	Type        string
	Value       string
	Description string
	Severity    string
	Source      string
	Global      bool // platform-wide indicator that matched in this case
	Hits        int  // findings of the IOC engine, outside false positives
}

var severityOrder = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}

// Severities lists the severities from the most to the least serious.
var Severities = []string{"critical", "high", "medium", "low", "informational"}

var severityLabels = map[string]string{
	"critical": "Critique", "high": "Élevée", "medium": "Moyenne", "low": "Faible", "informational": "Info",
}

var engineLabels = map[string]string{
	"timeline": "Timeline", "hayabusa": "Hayabusa", "chainsaw": "Chainsaw", "yara": "YARA",
	"weblogs": "Journaux web", "linuxlogs": "Journaux Linux", "memory": "Mémoire", "processes": "Processus", "ioc": "IOC",
}

var statusLabels = map[string]string{"open": "Ouvert", "closed": "Clos"}

func SeverityLabel(s string) string { return label(severityLabels, s) }
func EngineLabel(s string) string   { return label(engineLabels, s) }

func label(m map[string]string, k string) string {
	if v, ok := m[k]; ok {
		return v
	}
	return k
}

func sevRank(s string) int {
	if r, ok := severityOrder[s]; ok {
		return r
	}
	return len(severityOrder)
}

// RuleSummary groups the confirmed findings of one rule.
type RuleSummary struct {
	Rule        string
	Engine      string
	Severity    string
	Hosts       []string
	Count       int
	First, Last *time.Time
}

// Summary groups the confirmed findings by rule, most serious first.
func (r *Report) Summary() []RuleSummary {
	idx := map[string]*RuleSummary{}
	var out []*RuleSummary
	hosts := map[string]map[string]bool{}
	for _, f := range r.Findings {
		k := f.Engine + "\x00" + f.Rule + "\x00" + f.Severity
		s := idx[k]
		if s == nil {
			s = &RuleSummary{Rule: f.Rule, Engine: f.Engine, Severity: f.Severity}
			idx[k] = s
			hosts[k] = map[string]bool{}
			out = append(out, s)
		}
		s.Count++
		if h := machineName(f); !hosts[k][h] {
			hosts[k][h] = true
			s.Hosts = append(s.Hosts, h)
		}
		if f.TS != nil {
			if s.First == nil || f.TS.Before(*s.First) {
				s.First = f.TS
			}
			if s.Last == nil || f.TS.After(*s.Last) {
				s.Last = f.TS
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if sevRank(a.Severity) != sevRank(b.Severity) {
			return sevRank(a.Severity) < sevRank(b.Severity)
		}
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		return a.Rule < b.Rule
	})
	res := make([]RuleSummary, len(out))
	for i, s := range out {
		sort.Strings(s.Hosts)
		res[i] = *s
	}
	return res
}

func machineName(f Finding) string {
	if f.Host != "" {
		return f.Host
	}
	return f.Collection
}

// Timeline returns the confirmed findings in chronological order (undated
// ones last), capped at MaxTimeline, and whether it was truncated.
func (r *Report) Timeline() ([]Finding, bool) {
	out := append([]Finding(nil), r.Findings...)
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i].TS, out[j].TS
		switch {
		case a == nil && b == nil:
			return false
		case a == nil:
			return false
		case b == nil:
			return true
		}
		return a.Before(*b)
	})
	if len(out) > MaxTimeline {
		return out[:MaxTimeline], true
	}
	return out, false
}

// Period is the span of the dated confirmed findings.
func (r *Report) Period() (first, last *time.Time) {
	for _, f := range r.Findings {
		if f.TS == nil {
			continue
		}
		if first == nil || f.TS.Before(*first) {
			first = f.TS
		}
		if last == nil || f.TS.After(*last) {
			last = f.TS
		}
	}
	return first, last
}

// ConfirmedBySeverity counts the confirmed findings per severity.
func (r *Report) ConfirmedBySeverity() map[string]int {
	m := map[string]int{}
	for _, f := range r.Findings {
		m[f.Severity]++
	}
	return m
}

// PendingTotal is the number of findings still to be triaged.
func (r *Report) PendingTotal() int {
	n := 0
	for _, v := range r.Pending {
		n += v
	}
	return n
}

// Notes returns the analyst notes of confirmed findings, deduplicated.
func (r *Report) Notes() []Finding {
	seen := map[string]bool{}
	var out []Finding
	tl, _ := r.Timeline()
	for _, f := range tl {
		n := strings.TrimSpace(f.Note)
		if n == "" || seen[f.Rule+"\x00"+n] {
			continue
		}
		seen[f.Rule+"\x00"+n] = true
		out = append(out, f)
	}
	return out
}

// Defang neutralises an indicator so that it cannot be clicked or resolved
// by mistake when the report is opened or forwarded.
func Defang(typ, v string) string {
	switch typ {
	case "url":
		v = strings.Replace(v, "http://", "hxxp://", 1)
		v = strings.Replace(v, "https://", "hxxps://", 1)
		v = strings.Replace(v, "ftp://", "fxp://", 1)
		return defangDots(v)
	case "domain":
		return defangDots(v)
	case "ip":
		if ip := net.ParseIP(v); ip != nil && ip.To4() != nil {
			return defangDots(v)
		}
		return strings.ReplaceAll(v, ":", "[:]")
	}
	return v
}

// defangDots brackets the dots of the host part (example[.]com).
func defangDots(v string) string {
	if i := strings.Index(v, "://"); i >= 0 {
		start := i + 3
		end := strings.IndexAny(v[start:], "/?#")
		if end < 0 {
			end = len(v) - start
		}
		host := v[start : start+end]
		return v[:start] + strings.ReplaceAll(host, ".", "[.]") + v[start+end:]
	}
	return strings.ReplaceAll(v, ".", "[.]")
}
