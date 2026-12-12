package analysis

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/hbriffaux/dfir-orc/backend/internal/execx"
	"github.com/hbriffaux/dfir-orc/backend/internal/sources"
)

// Finding is a detection produced by an engine.
type Finding struct {
	TS        *time.Time
	Severity  string
	RuleTitle string
	RuleID    string
	Host      string
	Target    string
	Data      []byte
}

type findingSink interface {
	add(f Finding) error
}

func normSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "crit", "critical", "emerg", "emergency", "alert":
		return "critical"
	case "high":
		return "high"
	case "med", "medium":
		return "medium"
	case "low":
		return "low"
	}
	return "informational"
}

func parseTS(s string) *time.Time {
	if t, ok := parseTime(s, false); ok {
		return &t
	}
	return nil
}

// ---------------------------------------------------------------- Hayabusa

func runHayabusa(ctx context.Context, reg *sources.Registry, dir, work string, sink findingSink, log io.Writer) (map[string]any, error) {
	bin, err := reg.Primary(ctx, sources.RoleHayabusaBin)
	if err != nil {
		return nil, err
	}
	rules, err := reg.Primary(ctx, sources.RoleHayabusaRules)
	if err != nil {
		return nil, err
	}
	out := filepath.Join(work, "hayabusa.jsonl")
	args := []string{"dfir-timeline", "-d", dir, "-r", rules.Dir, "-c", filepath.Join(rules.Dir, "config"),
		"-t", "jsonl", "-o", out, "-w", "-C", "-q", "-K", "-N", "-O", "-Q", "--target-file-ext", "evtx_data"}
	l, err := execx.Run(ctx, execx.Opts{Dir: work}, bin.Entry, args...)
	io.WriteString(log, tail(l, 4000))
	if err != nil {
		return nil, err
	}
	f, err := os.Open(out)
	if os.IsNotExist(err) {
		return map[string]any{"detections": 0}, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 32<<20)
	n := 0
	levels := map[string]int{}
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var d struct {
			Timestamp string `json:"Timestamp"`
			RuleTitle string `json:"RuleTitle"`
			Level     string `json:"Level"`
			Computer  string `json:"Computer"`
			Channel   string `json:"Channel"`
			EventID   any    `json:"EventID"`
			RuleID    string `json:"RuleID"`
		}
		if json.Unmarshal(line, &d) != nil {
			continue
		}
		sev := normSeverity(d.Level)
		levels[sev]++
		if err := sink.add(Finding{TS: parseTS(d.Timestamp), Severity: sev, RuleTitle: d.RuleTitle, RuleID: d.RuleID,
			Host: d.Computer, Target: fmt.Sprintf("%s / %v", d.Channel, d.EventID), Data: append([]byte(nil), line...)}); err != nil {
			return nil, err
		}
		n++
	}
	return map[string]any{"detections": n, "levels": levels}, sc.Err()
}

// ---------------------------------------------------------------- Chainsaw

func runChainsaw(ctx context.Context, reg *sources.Registry, extra []sources.Installed, dir, work string, sink findingSink, log io.Writer) (map[string]any, error) {
	bin, err := reg.Primary(ctx, sources.RoleChainsawBin)
	if err != nil {
		return nil, err
	}
	args := []string{"hunt", dir, "--jsonl", "-o", filepath.Join(work, "chainsaw.jsonl"), "-q", "--skip-errors", "--extension", "evtx"}
	nRules := 0
	chRules, _ := reg.ByRole(ctx, sources.RoleChainsawRules)
	mapping := ""
	for _, r := range chRules {
		if d := filepath.Join(r.Dir, "rules"); dirExists(d) {
			args = append(args, "-r", d)
			nRules++
		}
		if m := filepath.Join(r.Dir, "mappings", "sigma-event-logs-all.yml"); mapping == "" && fileExists(m) {
			mapping = m
		}
	}
	if mapping == "" {
		// Fall back to the mappings shipped with the binary.
		if m := filepath.Join(filepath.Dir(bin.Entry), "mappings", "sigma-event-logs-all.yml"); fileExists(m) {
			mapping = m
		}
	}
	sigma, _ := reg.ByRole(ctx, sources.RoleSigmaRules)
	sigma = append(sigma, extra...)
	if mapping != "" {
		for _, s := range sigma {
			for _, sub := range []string{"rules", "rules-emerging-threats", "rules-threat-hunting"} {
				if d := filepath.Join(s.Dir, sub); dirExists(d) {
					args = append(args, "-s", d)
					nRules++
				}
			}
			if !dirExists(filepath.Join(s.Dir, "rules")) && dirExists(s.Dir) {
				args = append(args, "-s", s.Dir)
				nRules++
			}
		}
		args = append(args, "--mapping", mapping)
	}
	if nRules == 0 {
		return nil, fmt.Errorf("aucune règle Chainsaw/Sigma active")
	}
	l, err := execx.Run(ctx, execx.Opts{Dir: work}, bin.Entry, args...)
	io.WriteString(log, tail(l, 4000))
	if err != nil {
		return nil, err
	}
	f, err := os.Open(filepath.Join(work, "chainsaw.jsonl"))
	if os.IsNotExist(err) {
		return map[string]any{"detections": 0}, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 64<<20)
	n := 0
	levels := map[string]int{}
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var d struct {
			Group     string          `json:"group"`
			Kind      string          `json:"kind"`
			Name      string          `json:"name"`
			Timestamp string          `json:"timestamp"`
			Level     string          `json:"level"`
			ID        string          `json:"id"`
			Document  json.RawMessage `json:"document"`
			Documents json.RawMessage `json:"documents"`
		}
		if json.Unmarshal(line, &d) != nil {
			continue
		}
		host, target := "", d.Group
		var doc struct {
			Path string `json:"path"`
			Data struct {
				Event struct {
					System struct {
						Computer string `json:"Computer"`
						Channel  string `json:"Channel"`
						EventID  any    `json:"EventID"`
					} `json:"System"`
				} `json:"Event"`
			} `json:"data"`
		}
		raw := d.Document
		if len(raw) == 0 && len(d.Documents) > 0 {
			var docs []json.RawMessage
			if json.Unmarshal(d.Documents, &docs) == nil && len(docs) > 0 {
				raw = docs[0]
				target = fmt.Sprintf("%s (agrégat de %d événements)", d.Group, len(docs))
			}
		}
		if len(raw) > 0 && json.Unmarshal(raw, &doc) == nil {
			host = doc.Data.Event.System.Computer
			if doc.Data.Event.System.Channel != "" {
				target = fmt.Sprintf("%s / %v", doc.Data.Event.System.Channel, doc.Data.Event.System.EventID)
			}
		}
		sev := normSeverity(d.Level)
		levels[sev]++
		if err := sink.add(Finding{TS: parseTS(d.Timestamp), Severity: sev, RuleTitle: d.Name, RuleID: d.ID,
			Host: host, Target: target, Data: append([]byte(nil), line...)}); err != nil {
			return nil, err
		}
		n++
	}
	return map[string]any{"detections": n, "levels": levels}, sc.Err()
}

// ---------------------------------------------------------------- YARA

func runYara(ctx context.Context, y *Yara, dir, host string, sink findingSink, log io.Writer) (map[string]any, string, error) {
	rs, err := y.Ensure(ctx)
	if err != nil {
		return nil, "", err
	}
	fmt.Fprintf(log, "jeu de règles %s : %d fichiers compilés, %d ignorés\n", rs.Version, rs.Files, len(rs.Skipped))
	bin, err := exec.LookPath("yara")
	if err != nil {
		return nil, "", fmt.Errorf("yara introuvable")
	}
	args := []string{"-C", rs.Path, "-r", "-w", "-m", "-N", "--skip-larger=268435456", "-p", "4"}
	args = append(args, externalDefs()...)
	args = append(args, dir)
	var stdout bytes.Buffer
	l, err := execx.Run(ctx, execx.Opts{Stdout: &stdout}, bin, args...)
	io.WriteString(log, tail(l, 4000))
	if err != nil && stdout.Len() == 0 {
		return nil, rs.Version, err
	}
	n := 0
	levels := map[string]int{}
	sc := bufio.NewScanner(&stdout)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		rule, meta, file, ok := parseYaraLine(sc.Text())
		if !ok {
			continue
		}
		rel, _ := filepath.Rel(dir, file)
		sev := yaraSeverity(meta)
		levels[sev]++
		data, _ := json.Marshal(map[string]any{"rule": rule, "meta": meta, "file": rel})
		title := rule
		if desc := meta["description"]; desc != "" {
			title = rule + " — " + desc
		}
		if err := sink.add(Finding{Severity: sev, RuleTitle: title, RuleID: rule, Host: host, Target: rel, Data: data}); err != nil {
			return nil, rs.Version, err
		}
		n++
	}
	return map[string]any{"detections": n, "levels": levels, "rules_files": rs.Files}, rs.Version, nil
}

// parseYaraLine parses `Rule [k="v",n=1] /path/to/file` (output of yara -m).
func parseYaraLine(line string) (string, map[string]string, string, bool) {
	sp := strings.IndexByte(line, ' ')
	if sp <= 0 {
		return "", nil, "", false
	}
	rule, rest := line[:sp], line[sp+1:]
	meta := map[string]string{}
	if strings.HasPrefix(rest, "[") {
		i, inStr := 1, false
		key, val := "", strings.Builder{}
		readingKey := true
		for ; i < len(rest); i++ {
			c := rest[i]
			if inStr {
				if c == '\\' && i+1 < len(rest) {
					val.WriteByte(rest[i+1])
					i++
					continue
				}
				if c == '"' {
					inStr = false
					continue
				}
				val.WriteByte(c)
				continue
			}
			switch {
			case c == '"':
				inStr = true
			case c == '=' && readingKey:
				readingKey = false
			case c == ',' || c == ']':
				if key != "" {
					// yara -m prints integers as "score =60": trim both sides.
					meta[strings.ToLower(strings.TrimSpace(key))] = strings.TrimSpace(val.String())
				}
				key, readingKey = "", true
				val.Reset()
				if c == ']' {
					rest = strings.TrimPrefix(rest[i+1:], " ")
					return rule, meta, rest, rest != ""
				}
			case readingKey:
				key += string(c)
			default:
				val.WriteByte(c)
			}
		}
		return "", nil, "", false
	}
	return rule, meta, rest, rest != ""
}

func yaraSeverity(meta map[string]string) string {
	if s, ok := meta["severity"]; ok {
		return normSeverity(s)
	}
	var score int
	if _, err := fmt.Sscan(meta["score"], &score); err == nil {
		switch {
		case score >= 90:
			return "critical"
		case score >= 75:
			return "high"
		case score >= 50:
			return "medium"
		default:
			return "low"
		}
	}
	return "medium"
}

func tail(s string, n int) string {
	if len(s) > n {
		return "…" + s[len(s)-n:]
	}
	return s
}
