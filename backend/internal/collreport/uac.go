package collreport

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

// uac.log holds one line per event: "<date> <time> <tz> <LEVEL> <message>".
// Each artifact opens with "INF Parsing <artifact>"; the commands it runs
// are logged as "CMD <command>[ 2> <stderr>]", with the stderr lines
// joined by "/n".
var reUACLine = regexp.MustCompile(`^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} [+-]\d{4} (DBG|INF|ERR|CMD|WRN) (.*)$`)

// Messages of a command that looked for something that does not exist.
var reUACMissing = regexp.MustCompile(`(?i)no such file or directory|not found|cannot access|does not exist|no such process|introuvable|aucun fichier`)

func buildUAC(dir string) (*Report, error) {
	s, err := readText(filepath.Join(dir, "uac.log"), 256<<20)
	if err != nil {
		return nil, nil
	}
	r := &Report{Format: "uac", Notes: []string{}, Sources: []string{"uac.log"}}
	type art struct {
		item     Item
		cmds     int
		failed   int // commands with an error on stderr
		missing  int // commands whose stderr only says "not found"
		errs     int // ERR lines
		empty    int // outputs reported empty (debug mode only)
		skipped  bool
		category string
	}
	var arts []*art
	var cur *art
	var first, last string
	for _, l := range lines(s) {
		m := reUACLine.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		ts := l[:25]
		if first == "" {
			first = ts
		}
		last = ts
		level, msg := m[1], m[2]
		if level == "INF" && strings.HasPrefix(msg, "Parsing ") {
			name := strings.TrimSpace(strings.TrimPrefix(msg, "Parsing "))
			cat := name
			if i := strings.Index(name, "/"); i > 0 {
				cat = name[:i]
			}
			cur = &art{item: Item{Name: name}, category: cat}
			arts = append(arts, cur)
			continue
		}
		if level == "INF" && strings.HasPrefix(msg, "Artifacts collection completed") {
			cur = nil
			continue
		}
		if cur == nil {
			if level == "ERR" {
				r.Notes = append(r.Notes, "Erreur hors artefact : "+clipMsg(msg))
			}
			continue
		}
		switch level {
		case "ERR":
			cur.errs++
			addMessage(&cur.item, msg)
		case "DBG":
			if strings.HasPrefix(msg, "Empty output file") || strings.HasPrefix(msg, "Empty compressed output file") {
				cur.empty++
			}
		case "INF":
			if strings.Contains(msg, "not satisfied. Skipping") {
				cur.skipped = true
				addMessage(&cur.item, msg)
			}
		case "CMD":
			cur.cmds++
			cmd, stderr, ok := strings.Cut(msg, " 2> ")
			if !ok {
				continue
			}
			lines := strings.Split(stderr, "/n")
			allMissing := true
			for _, e := range lines {
				if strings.TrimSpace(e) != "" && !reUACMissing.MatchString(e) {
					allMissing = false
				}
			}
			if allMissing {
				cur.missing++
			} else {
				cur.failed++
			}
			addMessage(&cur.item, clipMsg(cmd)+" → "+strings.Join(lines, " | "))
		}
	}
	r.Start, r.End = uacTime(first), uacTime(last)
	if len(arts) == 0 {
		r.Notes = append(r.Notes, "Aucun artefact trouvé dans uac.log.")
		return r, nil
	}
	if cur != nil {
		r.Notes = append(r.Notes, "uac.log s'arrête pendant l'artefact "+cur.item.Name+" : collecte interrompue ?")
	}
	groups := map[string]*Group{}
	var order []string
	var all []Item
	for _, a := range arts {
		it := a.item
		switch {
		case a.errs > 0:
			it.Status = Failed
		case a.cmds == 0 && a.skipped:
			it.Status = Skipped
			it.Detail = "condition non remplie sur ce système"
		case a.failed > 0 && a.failed+a.missing == a.cmds:
			it.Status = Failed
		case a.failed > 0:
			it.Status = Partial
		case a.cmds > 0 && a.missing == a.cmds, a.cmds > 0 && a.empty >= a.cmds:
			it.Status = NotFound
		case a.missing > 0:
			it.Status = Partial
		default:
			it.Status = Collected
		}
		if a == cur {
			it.Status = Interrupted
		}
		if a.cmds > 0 {
			it.Detail = joinDetail(it.Detail, fmt.Sprintf("%d commande%s", a.cmds, plural(a.cmds)))
			if a.missing > 0 {
				it.Detail = joinDetail(it.Detail, fmt.Sprintf("%d sans cible présente", a.missing))
			}
			if a.failed > 0 {
				it.Detail = joinDetail(it.Detail, fmt.Sprintf("%d en erreur", a.failed))
			}
		}
		g := groups[a.category]
		if g == nil {
			g = &Group{Name: a.category}
			groups[a.category] = g
			order = append(order, a.category)
		}
		g.Items = append(g.Items, it)
		all = append(all, it)
	}
	for _, name := range order {
		g := groups[name]
		g.Status = worst(g.Items)
		r.Groups = append(r.Groups, *g)
	}
	r.Totals = []Total{tally("Artefacts", all)}
	if !strings.Contains(s, "DBG ") {
		r.Notes = append(r.Notes, "UAC n'écrit les fichiers de sortie vides qu'en mode débogage (--debug) : "+
			"un artefact « collecté » a pu ne rien produire. Seules les erreurs des commandes sont sûres.")
	}
	return r, nil
}

func clipMsg(s string) string {
	if len(s) > 200 {
		return s[:200] + "…"
	}
	return s
}

// uacTime turns "2026-12-01 10:00:00 +0100" into RFC 3339.
func uacTime(s string) string {
	if len(s) < 25 {
		return ""
	}
	return s[:10] + "T" + s[11:19] + s[20:23] + ":" + s[23:25]
}
