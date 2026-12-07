package report

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

const tsLayout = "2006-01-02 15:04:05"

// FormatTS renders a timestamp in UTC; undated findings show a dash.
func FormatTS(t *time.Time) string {
	if t == nil || t.IsZero() {
		return "—"
	}
	return t.UTC().Format(tsLayout) + " UTC"
}

// FormatSize renders a byte count in binary units.
func FormatSize(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d o", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cio", float64(n)/float64(div), "KMGTPE"[exp])
}

// mdCell escapes a value for a Markdown table cell.
func mdCell(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "—"
	}
	r := strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ", "|", `\|`, "`", "'", "<", "&lt;", ">", "&gt;")
	return r.Replace(s)
}

// mdCode wraps a value in inline code, choosing a fence the value cannot close.
func mdCode(s string) string {
	s = strings.NewReplacer("\r\n", " ", "\n", " ", "|", `\|`).Replace(s)
	fence := "`"
	for strings.Contains(s, fence) {
		fence += "`"
	}
	pad := ""
	if strings.HasPrefix(s, "`") || strings.HasSuffix(s, "`") {
		pad = " "
	}
	return fence + pad + s + pad + fence
}

// mdQuote escapes free text (case description, notes) as a quoted paragraph.
func mdQuote(s string) string {
	s = strings.NewReplacer("<", "&lt;", ">", "&gt;").Replace(strings.TrimSpace(s))
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = "> " + strings.TrimRight(l, "\r")
	}
	return strings.Join(lines, "\n")
}

func truncate(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

// severityCounts renders "Critique : 2, Élevée : 5".
func severityCounts(m map[string]int) string {
	var parts []string
	for _, s := range Severities {
		if m[s] > 0 {
			parts = append(parts, fmt.Sprintf("%s : %d", SeverityLabel(s), m[s]))
		}
	}
	if len(parts) == 0 {
		return "aucune"
	}
	return strings.Join(parts, ", ")
}

func versions(m map[string]string) string {
	if len(m) == 0 {
		return ""
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = k + " " + m[k]
	}
	return strings.Join(parts, ", ")
}

// Markdown renders the report as a Markdown document.
func Markdown(r *Report) string {
	var b strings.Builder
	p := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }

	p("# Rapport d'incident : %s\n\n", strings.ReplaceAll(r.Case.Name, "\n", " "))
	p("| | |\n|---|---|\n")
	p("| Dossier | n° %d, %s |\n", r.Case.ID, mdCell(label(statusLabels, r.Case.Status)))
	p("| Ouvert le | %s par %s |\n", FormatTS(&r.Case.CreatedAt), mdCell(r.Case.CreatedBy))
	p("| Rapport généré le | %s par %s |\n\n", FormatTS(&r.GeneratedAt), mdCell(r.GeneratedBy))
	p("Toutes les heures sont en UTC. Les indicateurs réseau sont neutralisés (`hxxp`, `[.]`).\n\n")

	// 1. Summary
	p("## 1. Synthèse\n\n")
	if strings.TrimSpace(r.Case.Description) != "" {
		p("%s\n\n", mdQuote(r.Case.Description))
	}
	first, last := r.Period()
	p("- Machines analysées : %d\n", len(r.Machines))
	p("- Détections confirmées : %d (%s)\n", len(r.Findings), severityCounts(r.ConfirmedBySeverity()))
	if first != nil {
		p("- Période d'activité confirmée : du %s au %s\n", FormatTS(first), FormatTS(last))
	}
	p("- Indicateurs de compromission : %d\n", len(r.IOCs))
	p("- Écartées au tri : %d faux positifs, %d bénignes, %d supprimées par règle\n", r.FalsePositive, r.Benign, r.Suppressed)
	if n := r.PendingTotal(); n > 0 {
		p("\n> **Rapport provisoire** : %d détections restent à qualifier (%s). Elles ne figurent pas dans ce rapport.\n", n, severityCounts(r.Pending))
	}
	p("\n")

	// 2. Machines
	p("## 2. Machines analysées\n\n")
	if len(r.Machines) == 0 {
		p("Aucune collecte rattachée au dossier.\n\n")
	} else {
		p("| Machine | Collecte | Système | Format | Taille | Importée le | SHA-256 |\n|---|---|---|---|---|---|---|\n")
		for _, m := range r.Machines {
			p("| %s | %s | %s | %s | %s | %s | %s |\n", mdCell(m.Hostname), mdCell(m.Collection), mdCell(m.OS), mdCell(m.Format),
				FormatSize(m.Size), FormatTS(&m.ImportedAt), codeOrDash(m.SHA256))
		}
		p("\n")
	}

	// 3. Confirmed findings
	p("## 3. Détections confirmées\n\n")
	summary := r.Summary()
	if len(summary) == 0 {
		p("Aucune détection n'a été confirmée (statut « vrai positif ») à ce stade.\n\n")
	} else {
		p("| Gravité | Règle | Moteur | Machines | Nb | Première | Dernière |\n|---|---|---|---|---|---|---|\n")
		for _, s := range summary {
			p("| %s | %s | %s | %s | %d | %s | %s |\n", SeverityLabel(s.Severity), mdCell(s.Rule), EngineLabel(s.Engine),
				mdCell(strings.Join(s.Hosts, ", ")), s.Count, FormatTS(s.First), FormatTS(s.Last))
		}
		p("\n")
		if notes := r.Notes(); len(notes) > 0 {
			p("### Notes d'analyse\n\n")
			for _, f := range notes {
				who := ""
				if f.TriagedBy != "" {
					who = " (" + mdCell(f.TriagedBy) + ")"
				}
				p("- **%s** sur %s%s :\n\n%s\n\n", mdCell(f.Rule), mdCell(machineName(f)), who, indent(mdQuote(f.Note)))
			}
		}
	}

	// 4. Timeline
	p("## 4. Chronologie\n\n")
	tl, cut := r.Timeline()
	if len(tl) == 0 {
		p("Aucun événement confirmé.\n\n")
	} else {
		p("| Horodatage | Machine | Gravité | Règle | Élément |\n|---|---|---|---|---|\n")
		for _, f := range tl {
			p("| %s | %s | %s | %s | %s |\n", FormatTS(f.TS), mdCell(machineName(f)), SeverityLabel(f.Severity), mdCell(f.Rule),
				mdCell(truncate(f.Target, 300)))
		}
		if cut {
			p("\nChronologie limitée aux %d premiers événements sur %d.\n", MaxTimeline, len(r.Findings))
		}
		p("\n")
	}

	// 5. IOCs
	p("## 5. Indicateurs de compromission\n\n")
	if len(r.IOCs) == 0 {
		p("Aucun indicateur rattaché au dossier.\n\n")
	} else {
		p("| Type | Valeur | Gravité | Description | Source | Correspondances |\n|---|---|---|---|---|---|\n")
		for _, i := range r.IOCs {
			src := i.Source
			if i.Global {
				src = strings.TrimSpace(src + " (bibliothèque globale)")
			}
			p("| %s | %s | %s | %s | %s | %d |\n", mdCell(i.Type), mdCode(Defang(i.Type, i.Value)), SeverityLabel(i.Severity),
				mdCell(i.Description), mdCell(src), i.Hits)
		}
		p("\n")
	}

	// 6. Method
	p("## 6. Méthode et versions\n\n")
	p("Les détections proviennent des moteurs ci-dessous, avec les versions de règles et d'outils enregistrées lors de chaque analyse.\n\n")
	for _, m := range r.Machines {
		p("**%s** (%s)\n\n", mdCell(m.Hostname), mdCell(m.Collection))
		if len(m.Runs) == 0 {
			p("- Aucune analyse.\n\n")
			continue
		}
		for _, run := range m.Runs {
			line := fmt.Sprintf("- %s : %s", EngineLabel(run.Engine), run.Status)
			if run.FinishedAt != nil {
				line += ", " + FormatTS(run.FinishedAt)
			}
			if v := versions(run.Versions); v != "" {
				line += " ; " + mdCell(v)
			}
			p("%s\n", line)
		}
		p("\n")
	}
	return b.String()
}

func codeOrDash(s string) string {
	if s == "" {
		return "—"
	}
	return mdCode(s)
}

func indent(s string) string {
	return "  " + strings.ReplaceAll(s, "\n", "\n  ")
}
