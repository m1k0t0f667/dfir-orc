package collreport

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// DFIR-ORC writes, next to the ORC_*.7z archives, an outcome file
// (ORC_<SystemType>_<Computer>_<TimeStamp>_Outcome.json) listing every
// command with its exit code. Each GetThis command adds Statistics.json to
// its output archive: the number of matches of every ntfs_find rule.

type orcOutcome struct {
	DfirOrc struct {
		Outcome struct {
			Start        string `json:"start"`
			End          string `json:"end"`
			Timestamp    string `json:"timestamp"`
			ComputerName string `json:"computer_name"`
			WolfLauncher struct {
				Version string `json:"version"`
			} `json:"wolf_launcher"`
			CommandSet []orcCommandSet `json:"command_set"`
		} `json:"outcome"`
	} `json:"dfir-orc"`
}

type orcCommandSet struct {
	Name    string `json:"name"`
	Start   string `json:"start"`
	End     string `json:"end"`
	Archive struct {
		Name string `json:"name"`
	} `json:"archive"`
	Commands []orcCommand `json:"commands"`
}

type orcCommand struct {
	Name     string          `json:"name"`
	Tool     string          `json:"tool"`
	Start    string          `json:"start"`
	End      string          `json:"end"`
	ExitCode json.RawMessage `json:"exit_code"`
	Output   []struct {
		Name   string `json:"name"`
		Source string `json:"source"`
	} `json:"output"`
}

type orcStatistics struct {
	DfirOrc map[string]struct {
		Statistics struct {
			NtfsFind []struct {
				Description string `json:"description"`
				Match       int64  `json:"match"`
				Miss        int64  `json:"miss"`
			} `json:"ntfs_find"`
		} `json:"statistics"`
	} `json:"dfir-orc"`
}

// orcTree is what a walk of the extracted collection finds.
type orcTree struct {
	root     string
	outcomes []string          // relative paths
	dirs     map[string]string // lower-cased directory name -> relative path (first found)
	stats    []string          // relative paths of Statistics.json
}

func walkORC(dir string) orcTree {
	t := orcTree{root: dir, dirs: map[string]string{}}
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(dir, p)
		rel = filepath.ToSlash(rel)
		name := strings.ToLower(d.Name())
		switch {
		case d.IsDir():
			if _, seen := t.dirs[name]; !seen && rel != "." {
				t.dirs[name] = rel
			}
		case !d.Type().IsRegular():
		case strings.HasSuffix(name, "_outcome.json") || name == "outcome.json":
			t.outcomes = append(t.outcomes, rel)
		case name == "statistics.json":
			t.stats = append(t.stats, rel)
		}
		return nil
	})
	sort.Strings(t.outcomes)
	sort.Strings(t.stats)
	return t
}

// read reads a file of the collection, confined to it (see readTextIn).
func (t orcTree) read(rel string, limit int64) (string, error) { return readTextIn(t.root, rel, limit) }

// plainName reports whether a name read from the outcome is a bare file
// name, without directory nor "..".
func plainName(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.ContainsAny(name, `/\:`)
}

func buildORC(dir string, protected []string) (*Report, error) {
	t := walkORC(dir)
	r := &Report{Format: "orc", Notes: []string{}, Sources: []string{}}
	locked := map[string]bool{} // lower-cased archive file names
	for _, p := range protected {
		locked[strings.ToLower(path.Base(filepath.ToSlash(p)))] = true
	}
	usedStats := map[string]bool{}

	var oc *orcOutcome
	for _, rel := range t.outcomes {
		s, err := t.read(rel, 64<<20)
		if err != nil {
			continue
		}
		var o orcOutcome
		if json.Unmarshal([]byte(s), &o) != nil || len(o.DfirOrc.Outcome.CommandSet) == 0 {
			continue
		}
		if oc == nil || o.DfirOrc.Outcome.Timestamp > oc.DfirOrc.Outcome.Timestamp {
			if oc != nil {
				r.Notes = append(r.Notes, "Plusieurs fichiers Outcome dans la collecte : seul le plus récent est utilisé.")
			}
			oc = &o
			r.Sources = []string{rel}
		}
	}

	var commands, rules []Item
	if oc != nil {
		out := oc.DfirOrc.Outcome
		r.Start, r.End = out.Start, out.End
		if out.WolfLauncher.Version != "" {
			r.Tool = "DFIR-ORC " + out.WolfLauncher.Version
		}
		for _, cs := range out.CommandSet {
			g := Group{Name: cs.Name, Start: cs.Start, End: cs.End}
			archive := cs.Archive.Name
			archiveDir, extracted := "", false
			if archive != "" && plainName(archive) {
				stem := strings.TrimSuffix(archive, filepath.Ext(archive))
				archiveDir, extracted = t.dirs[strings.ToLower(stem)]
				g.Name = cs.Name + " (" + archive + ")"
			}
			for _, c := range cs.Commands {
				it := orcCommandItem(c)
				if archive != "" && !extracted {
					switch {
					case locked[strings.ToLower(archive)]:
						it.Detail = joinDetail(it.Detail, "archive protégée par mot de passe : contenu non lu")
					default:
						it.Detail = joinDetail(it.Detail, "archive absente de la collecte")
					}
				}
				if extracted {
					orcGetThis(t, archiveDir, c, &it, locked, usedStats)
				}
				rules = append(rules, it.Children...)
				g.Items = append(g.Items, it)
			}
			g.Status = worst(g.Items)
			commands = append(commands, g.Items...)
			r.Groups = append(r.Groups, g)
		}
	} else {
		r.Notes = append(r.Notes, "Fichier Outcome de DFIR-ORC absent : les codes de sortie des commandes sont inconnus. "+
			"DFIR-ORC l'écrit à côté des archives ORC_*.7z (ORC_…_Outcome.json) ; joignez-le à l'envoi pour un bilan complet.")
	}

	// GetThis outputs the outcome does not describe (no outcome file, or
	// an archive it does not list).
	orphans := map[string][]Item{}
	for _, rel := range t.stats {
		if usedStats[rel] {
			continue
		}
		cmdDir := path.Dir(rel)
		it := Item{Name: path.Base(cmdDir), Tool: "GetThis", Status: Unknown, Detail: "code de sortie inconnu"}
		orcRules(t, rel, &it)
		orcLimits(t, path.Dir(cmdDir), it.Name, &it)
		r.Sources = append(r.Sources, rel)
		rules = append(rules, it.Children...)
		group := path.Base(path.Dir(cmdDir))
		orphans[group] = append(orphans[group], it)
	}
	for _, name := range sortedKeysItems(orphans) {
		g := Group{Name: name, Items: orphans[name]}
		g.Status = worst(g.Items)
		commands = append(commands, g.Items...)
		r.Groups = append(r.Groups, g)
	}
	// Protected archives the outcome does not mention.
	if oc == nil && len(protected) > 0 {
		g := Group{Name: "Archives protégées", Status: Unknown}
		for _, p := range protected {
			g.Items = append(g.Items, Item{Name: path.Base(filepath.ToSlash(p)), Status: Unknown,
				Detail: "archive protégée par mot de passe : déverrouillez-la depuis le résumé pour lire son contenu"})
		}
		r.Groups = append(r.Groups, g)
	}

	if len(r.Groups) == 0 {
		return r, nil
	}
	r.Totals = append(r.Totals, tally("Commandes", commands))
	if len(rules) > 0 {
		r.Totals = append(r.Totals, tally("Règles de recherche (GetThis)", rules))
	}
	return r, nil
}

func sortedKeysItems(m map[string][]Item) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func joinDetail(a, b string) string {
	if a == "" {
		return b
	}
	return a + " ; " + b
}

// orcCommandItem turns one command of the outcome into an item, from its
// exit code alone.
func orcCommandItem(c orcCommand) Item {
	it := Item{Name: c.Name, Tool: c.Tool}
	if s := seconds(c.Start, c.End); s != nil {
		it.Seconds = s
	}
	code, ok := exitCode(c.ExitCode)
	switch {
	case !ok:
		it.Status = Interrupted
		it.Detail = "pas de code de sortie : commande interrompue (délai dépassé ou arrêt de DFIR-ORC)"
	case code == 0:
		it.Status = Collected
		it.ExitCode = hex(code)
	default:
		it.Status = Failed
		it.ExitCode = hex(code)
		it.Detail = "code de sortie " + hex(code)
	}
	return it
}

// orcGetThis completes a GetThis command with the matches of its rules
// and the samples left out by a limit.
func orcGetThis(t orcTree, archiveDir string, c orcCommand, it *Item, locked, used map[string]bool) {
	var out []string // output archives of the command
	for _, o := range c.Output {
		if strings.EqualFold(filepath.Ext(o.Name), ".7z") {
			out = append(out, o.Name)
		}
	}
	if len(out) == 0 && strings.HasPrefix(strings.ToLower(c.Name), "getthis") {
		out = []string{c.Name + ".7z"}
	}
	for _, o := range out {
		if !plainName(o) {
			continue
		}
		stem := strings.TrimSuffix(o, filepath.Ext(o))
		stats := archiveDir + "/" + stem + "/Statistics.json"
		found := ""
		for _, s := range t.stats {
			if strings.EqualFold(s, stats) {
				found = s
			}
		}
		if found == "" {
			if locked[strings.ToLower(o)] {
				it.Detail = joinDetail(it.Detail, o+" protégée par mot de passe : déverrouillez-la depuis le résumé pour voir les fichiers trouvés")
			}
			continue
		}
		used[found] = true
		if it.Tool == "" {
			it.Tool = "GetThis"
		}
		orcRules(t, found, it)
	}
	if it.Tool == "GetThis" || len(it.Children) > 0 {
		orcLimits(t, archiveDir, c.Name, it)
		for _, o := range c.Output {
			if plainName(o.Name) && strings.EqualFold(filepath.Ext(o.Name), ".log") && !strings.EqualFold(o.Name, c.Name+".log") {
				orcLogFailures(t, archiveDir+"/"+o.Name, it)
			}
		}
	}
}

// orcRules adds one child per ntfs_find rule of a Statistics.json.
func orcRules(t orcTree, rel string, it *Item) {
	s, err := t.read(rel, 16<<20)
	if err != nil {
		return
	}
	var st orcStatistics
	if json.Unmarshal([]byte(s), &st) != nil {
		return
	}
	found, missing := 0, 0
	for _, tool := range st.DfirOrc {
		for _, nf := range tool.Statistics.NtfsFind {
			if strings.HasPrefix(nf.Description, "<ntfs_exclude") {
				continue
			}
			child := Item{Name: nf.Description, Files: i64(nf.Match)}
			if nf.Match > 0 {
				child.Status = Collected
				found++
			} else {
				child.Status = NotFound
				missing++
			}
			it.Children = append(it.Children, child)
		}
	}
	sort.SliceStable(it.Children, func(i, j int) bool {
		return it.Children[i].Status == NotFound && it.Children[j].Status != NotFound
	})
	if found+missing > 0 {
		it.Detail = joinDetail(it.Detail, fmt.Sprintf("%d règle%s : %d avec des fichiers, %d sans correspondance",
			found+missing, plural(found+missing), found, missing))
	}
}

var reLimit = regexp.MustCompile(`(?i): (Exceeds (global )?per sample size limit|(Global )?sample count reached|(Global )?total sample size limit reached) \(`)

// orcLimits reads the console output of a GetThis command for the samples
// it found but did not collect because of a limit.
func orcLimits(t orcTree, archiveDir, command string, it *Item) {
	if !plainName(command) {
		return
	}
	rel := archiveDir + "/" + command + ".log"
	s, err := t.read(rel, 64<<20)
	if err != nil {
		return
	}
	n := 0
	for _, l := range lines(s) {
		if reLimit.MatchString(l) {
			n++
			addMessage(it, l)
		}
	}
	if n > 0 {
		it.Detail = joinDetail(it.Detail, fmt.Sprintf("%d fichier%s trouvé%s mais non collecté%s (limite de taille ou de nombre)", n, plural(n), plural(n), plural(n)))
		if it.Status == Collected {
			it.Status = Partial
		}
	}
}

// orcLogFailures reads a GetThis file log for samples that could not be written.
func orcLogFailures(t orcTree, rel string, it *Item) {
	s, err := t.read(rel, 64<<20)
	if err != nil {
		return
	}
	n := 0
	for _, l := range lines(s) {
		if strings.Contains(l, "[FAILED]") {
			n++
			addMessage(it, l)
		}
	}
	if n > 0 {
		it.Detail = joinDetail(it.Detail, fmt.Sprintf("%d fichier%s en échec de copie", n, plural(n)))
		if it.Status == Collected {
			it.Status = Partial
		}
	}
}

func plural(n int) string {
	if n > 1 {
		return "s"
	}
	return ""
}

// exitCode reads an exit code written as a number or a string (decimal or 0x hex).
func exitCode(raw json.RawMessage) (uint32, bool) {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return 0, false
	}
	if unq, err := strconv.Unquote(s); err == nil {
		s = strings.TrimSpace(unq)
	}
	var v int64
	var err error
	if strings.HasPrefix(strings.ToLower(s), "0x") {
		var u uint64
		u, err = strconv.ParseUint(s[2:], 16, 64)
		v = int64(u)
	} else {
		var f float64
		f, err = strconv.ParseFloat(s, 64)
		v = int64(f)
	}
	if err != nil {
		return 0, false
	}
	return uint32(v), true
}

func hex(code uint32) string { return fmt.Sprintf("0x%08X", code) }

func seconds(start, end string) *float64 {
	a, err1 := time.Parse(time.RFC3339Nano, start)
	b, err2 := time.Parse(time.RFC3339Nano, end)
	if err1 != nil || err2 != nil || b.Before(a) {
		return nil
	}
	s := b.Sub(a).Seconds()
	return &s
}
