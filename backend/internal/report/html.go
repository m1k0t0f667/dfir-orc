package report

import (
	"bytes"
	"html/template"
	"strings"
	"time"
)

// HTML renders the report as a self-contained page, laid out for printing
// (the browser's "save as PDF" produces the deliverable).
func HTML(r *Report) (string, error) {
	tl, cut := r.Timeline()
	first, last := r.Period()
	data := map[string]any{
		"R":         r,
		"Summary":   r.Summary(),
		"Notes":     r.Notes(),
		"Timeline":  tl,
		"Cut":       cut,
		"Max":       MaxTimeline,
		"First":     first,
		"Last":      last,
		"Confirmed": severityCounts(r.ConfirmedBySeverity()),
		"Pending":   r.PendingTotal(),
		"PendingBy": severityCounts(r.Pending),
	}
	var buf bytes.Buffer
	if err := page.Execute(&buf, data); err != nil {
		return "", err
	}
	return buf.String(), nil
}

var page = template.Must(template.New("report").Funcs(template.FuncMap{
	"ts":       FormatTS,
	"tsv":      func(t time.Time) string { return FormatTS(&t) },
	"sev":      SeverityLabel,
	"engine":   EngineLabel,
	"status":   func(s string) string { return label(statusLabels, s) },
	"size":     FormatSize,
	"defang":   Defang,
	"join":     strings.Join,
	"trunc":    truncate,
	"versions": versions,
	"machine":  machineName,
}).Parse(`<!doctype html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Rapport d'incident : {{.R.Case.Name}}</title>
<style>
:root { --fg: #1d2128; --muted: #5d6573; --line: #d9dde3; --bg: #ffffff; --head: #f3f5f8;
  --critical: #a4161a; --high: #d9480f; --medium: #b08900; --low: #2b6cb0; --informational: #5d6573; }
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--fg); font: 14px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; }
main { max-width: 1100px; margin: 0 auto; padding: 32px 24px 64px; }
h1 { font-size: 26px; margin: 0 0 12px; }
h2 { font-size: 19px; margin: 36px 0 12px; padding-bottom: 6px; border-bottom: 2px solid var(--fg); break-after: avoid; }
h3 { font-size: 15px; margin: 20px 0 8px; }
.meta { color: var(--muted); margin: 0 0 4px; }
.note { color: var(--muted); font-size: 12.5px; }
.warn { border-left: 4px solid var(--high); background: #fff4e6; padding: 10px 14px; margin: 14px 0; }
blockquote { margin: 8px 0; padding: 6px 14px; border-left: 3px solid var(--line); white-space: pre-wrap; color: #333a45; }
table { width: 100%; border-collapse: collapse; margin: 8px 0 4px; font-size: 12.5px; }
th, td { text-align: left; vertical-align: top; padding: 5px 8px; border-bottom: 1px solid var(--line); overflow-wrap: anywhere; }
th { background: var(--head); font-weight: 600; }
tr { break-inside: avoid; }
td.num { text-align: right; white-space: nowrap; }
td.nowrap { white-space: nowrap; }
code { font: 12px ui-monospace, SFMono-Regular, Menlo, monospace; overflow-wrap: anywhere; }
.sev { font-weight: 600; white-space: nowrap; }
.sev-critical { color: var(--critical); } .sev-high { color: var(--high); } .sev-medium { color: var(--medium); }
.sev-low { color: var(--low); } .sev-informational { color: var(--informational); }
ul.kpi { padding-left: 18px; }
@media print { main { padding: 0; max-width: none; } h2 { margin-top: 24px; } @page { margin: 16mm 14mm; } }
@media (max-width: 700px) { main { padding: 20px 16px 48px; } .scroll { overflow-x: auto; } }
</style>
</head>
<body>
<main>
<h1>Rapport d'incident : {{.R.Case.Name}}</h1>
<p class="meta">Dossier n° {{.R.Case.ID}}, {{status .R.Case.Status}}. Ouvert le {{tsv .R.Case.CreatedAt}}{{with .R.Case.CreatedBy}} par {{.}}{{end}}.</p>
<p class="meta">Rapport généré le {{tsv .R.GeneratedAt}}{{with .R.GeneratedBy}} par {{.}}{{end}}.</p>
<p class="note">Toutes les heures sont en UTC. Les indicateurs réseau sont neutralisés (hxxp, [.]).</p>

<h2>1. Synthèse</h2>
{{with .R.Case.Description}}<blockquote>{{.}}</blockquote>{{end}}
<ul class="kpi">
<li>Machines analysées : {{len .R.Machines}}</li>
<li>Détections confirmées : {{len .R.Findings}} ({{.Confirmed}})</li>
{{if .First}}<li>Période d'activité confirmée : du {{ts .First}} au {{ts .Last}}</li>{{end}}
<li>Indicateurs de compromission : {{len .R.IOCs}}</li>
<li>Écartées au tri : {{.R.FalsePositive}} faux positifs, {{.R.Benign}} bénignes, {{.R.Suppressed}} supprimées par règle</li>
</ul>
{{if .Pending}}<div class="warn"><strong>Rapport provisoire</strong> : {{.Pending}} détections restent à qualifier ({{.PendingBy}}). Elles ne figurent pas dans ce rapport.</div>{{end}}

<h2>2. Machines analysées</h2>
{{if .R.Machines}}<div class="scroll"><table>
<tr><th>Machine</th><th>Collecte</th><th>Système</th><th>Format</th><th>Taille</th><th>Importée le</th><th>SHA-256</th></tr>
{{range .R.Machines}}<tr><td>{{.Hostname}}</td><td>{{.Collection}}</td><td>{{.OS}}</td><td>{{.Format}}</td><td class="num">{{size .Size}}</td><td class="nowrap">{{tsv .ImportedAt}}</td><td><code>{{.SHA256}}</code></td></tr>
{{end}}</table></div>{{else}}<p>Aucune collecte rattachée au dossier.</p>{{end}}

<h2>3. Détections confirmées</h2>
{{if .Summary}}<div class="scroll"><table>
<tr><th>Gravité</th><th>Règle</th><th>Moteur</th><th>Machines</th><th>Nb</th><th>Première</th><th>Dernière</th></tr>
{{range .Summary}}<tr><td class="sev sev-{{.Severity}}">{{sev .Severity}}</td><td>{{.Rule}}</td><td>{{engine .Engine}}</td><td>{{join .Hosts ", "}}</td><td class="num">{{.Count}}</td><td class="nowrap">{{ts .First}}</td><td class="nowrap">{{ts .Last}}</td></tr>
{{end}}</table></div>
{{if .Notes}}<h3>Notes d'analyse</h3>
{{range .Notes}}<p><strong>{{.Rule}}</strong> sur {{machine .}}{{with .TriagedBy}} ({{.}}){{end}} :</p><blockquote>{{.Note}}</blockquote>
{{end}}{{end}}{{else}}<p>Aucune détection n'a été confirmée (statut « vrai positif ») à ce stade.</p>{{end}}

<h2>4. Chronologie</h2>
{{if .Timeline}}<div class="scroll"><table>
<tr><th>Horodatage</th><th>Machine</th><th>Gravité</th><th>Règle</th><th>Élément</th></tr>
{{range .Timeline}}<tr><td class="nowrap">{{ts .TS}}</td><td>{{machine .}}</td><td class="sev sev-{{.Severity}}">{{sev .Severity}}</td><td>{{.Rule}}</td><td>{{trunc .Target 300}}</td></tr>
{{end}}</table></div>
{{if .Cut}}<p class="note">Chronologie limitée aux {{.Max}} premiers événements sur {{len .R.Findings}}.</p>{{end}}{{else}}<p>Aucun événement confirmé.</p>{{end}}

<h2>5. Indicateurs de compromission</h2>
{{if .R.IOCs}}<div class="scroll"><table>
<tr><th>Type</th><th>Valeur</th><th>Gravité</th><th>Description</th><th>Source</th><th>Correspondances</th></tr>
{{range .R.IOCs}}<tr><td>{{.Type}}</td><td><code>{{defang .Type .Value}}</code></td><td class="sev sev-{{.Severity}}">{{sev .Severity}}</td><td>{{.Description}}</td><td>{{.Source}}{{if .Global}} (bibliothèque globale){{end}}</td><td class="num">{{.Hits}}</td></tr>
{{end}}</table></div>{{else}}<p>Aucun indicateur rattaché au dossier.</p>{{end}}

<h2>6. Méthode et versions</h2>
<p>Les détections proviennent des moteurs ci-dessous, avec les versions de règles et d'outils enregistrées lors de chaque analyse.</p>
{{range .R.Machines}}<h3>{{.Hostname}} ({{.Collection}})</h3>
{{if .Runs}}<ul>{{range .Runs}}<li>{{engine .Engine}} : {{.Status}}{{with .FinishedAt}}, {{ts .}}{{end}}{{with versions .Versions}} ; {{.}}{{end}}</li>{{end}}</ul>{{else}}<p>Aucune analyse.</p>{{end}}
{{end}}
</main>
</body>
</html>
`))
