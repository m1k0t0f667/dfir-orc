package purge

import (
	"fmt"
	"strings"
	"time"
)

var kindLabel = map[string]string{KindCase: "dossier", KindCollection: "collecte", KindCollector: "collecteur"}

// Certificate renders the deletion report in Markdown.
func Certificate(d Deletion) string {
	var b strings.Builder
	date := func(t *time.Time) string {
		if t == nil {
			return "—"
		}
		return t.UTC().Format("2006-01-02 15:04:05 UTC")
	}
	fmt.Fprintf(&b, "# Procès-verbal de suppression n° %d\n\n", d.ID)
	fmt.Fprintf(&b, "- Objet : %s n° %d\n", kindLabel[d.Kind], d.TargetID)
	fmt.Fprintf(&b, "- Demandée par : %s\n- Demandée le : %s\n- Terminée le : %s\n", d.RequestedBy, date(&d.RequestedAt), date(d.FinishedAt))
	if d.Status == "done" {
		b.WriteString("- État : **terminée et vérifiée**\n")
	} else {
		fmt.Fprintf(&b, "- État : **INCOMPLÈTE** — %s\n", strings.ReplaceAll(firstNonEmpty(d.Error, d.Step, d.Status), "\n", " "))
	}
	r := d.Report
	b.WriteString("\n## Éléments supprimés\n\n")
	if len(r.Collections) > 0 {
		b.WriteString("| Collecte | SHA-256 de l'archive importée | Octets | Événements |\n|---|---|---|---|\n")
		for _, c := range r.Collections {
			fmt.Fprintf(&b, "| %d | `%s` | %d | %d |\n", c.ID, firstNonEmpty(c.SHA256, "—"), c.Size, c.Events)
		}
		b.WriteString("\n")
	}
	if len(r.Collectors) > 0 {
		b.WriteString("| Collecteur | SHA-256 du fichier généré | Octets |\n|---|---|---|\n")
		for _, c := range r.Collectors {
			fmt.Fprintf(&b, "| %d | `%s` | %d |\n", c.ID, firstNonEmpty(c.SHA256, "—"), c.Size)
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "Détections : %d. Indicateurs propres au dossier : %d.\n", r.Findings, r.IOCs)
	if d.Status == "done" {
		b.WriteString("\n## Contrôles\n\n")
		for _, c := range r.Checks {
			fmt.Fprintf(&b, "- %s\n", c)
		}
		method := "effacement des fichiers, suppression des lignes dans la base du dossier"
		if d.Kind == KindCase {
			method = "suppression de la base de données du dossier (`DROP DATABASE`) et de son répertoire"
		}
		fmt.Fprintf(&b, "\nMéthode : %s, réécriture de %d tables (`VACUUM FULL`), %d rotation(s) du journal WAL.\n",
			method, len(r.Tables), r.WALRotations)
	}
	b.WriteString(`
## Limites

- Les blocs libérés ne sont pas réécrits sur le disque : leur relecture suppose un accès direct au support.
- Ne sont pas couverts : sauvegardes et instantanés du serveur, journaux des conteneurs, rapports et fichiers déjà téléchargés, archives d'origine, règles et indicateurs communs à toute la plateforme.
`)
	return b.String()
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}
