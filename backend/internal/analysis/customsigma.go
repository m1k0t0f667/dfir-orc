package analysis

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
	"gopkg.in/yaml.v3"

	"github.com/hbriffaux/dfir-orc/backend/internal/sigma"
	"github.com/hbriffaux/dfir-orc/backend/internal/sources"
)

// Analyst Sigma rules (table sigma_rules, ADR 0020) are written to a
// directory of the run and handed to the engines as one more Sigma source,
// named "maison": findings then cite "maison/<file>" as their source.
const (
	customSigmaSource = "maison"
	customSigmaKey    = "custom-sigma-rules"
)

// Engines fed by Sigma rules (SigmaRuleInfo.Engine).
const (
	SigmaEngineWeb      = EngineWebLogs
	SigmaEngineLinux    = EngineLinuxLogs
	SigmaEngineChainsaw = EngineChainsaw
)

type customRule struct {
	id      int64
	name    string
	content string
}

func loadCustomSigma(ctx context.Context, db *pgxpool.Pool) ([]customRule, error) {
	if db == nil {
		return nil, nil
	}
	rows, err := db.Query(ctx, `SELECT id, name, content FROM sigma_rules WHERE enabled ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []customRule
	for rows.Next() {
		var r customRule
		if err := rows.Scan(&r.id, &r.name, &r.content); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func customSigmaVersionOf(rules []customRule) string {
	if len(rules) == 0 {
		return ""
	}
	h := sha256.New()
	for _, r := range rules {
		fmt.Fprintf(h, "%d\x00%s\x00%s\x00", r.id, r.name, r.content)
	}
	return hex.EncodeToString(h.Sum(nil))[:12]
}

// customSigmaVersions returns the version entry of the enabled analyst rules
// (none when there is none, so that older runs are not reported outdated).
func customSigmaVersions(ctx context.Context, db *pgxpool.Pool) (map[string]string, error) {
	rules, err := loadCustomSigma(ctx, db)
	if err != nil {
		return nil, err
	}
	if v := customSigmaVersionOf(rules); v != "" {
		return map[string]string{customSigmaKey: v}, nil
	}
	return map[string]string{}, nil
}

// usesCustomSigma lists the engines that evaluate analyst Sigma rules.
func usesCustomSigma(engine string) bool {
	return engine == EngineWebLogs || engine == EngineLinuxLogs || engine == EngineChainsaw
}

var reUnsafeFile = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// writeCustomSigma writes the enabled analyst rules that concern engine
// under work and returns them as a source (nil when there is none), with
// the version entry of the whole rule set.
func writeCustomSigma(ctx context.Context, db *pgxpool.Pool, work, engine string) ([]sources.Installed, string, error) {
	rules, err := loadCustomSigma(ctx, db)
	if err != nil || len(rules) == 0 {
		return nil, "", err
	}
	dir := filepath.Join(work, "sigma-"+customSigmaSource, customSigmaSource)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, "", err
	}
	n := 0
	for _, r := range rules {
		info, _ := ValidateSigma(r.content)
		keep := false
		for _, i := range info {
			if i.Engine == engine {
				keep = true
			}
		}
		if !keep {
			continue
		}
		name := fmt.Sprintf("%d-%s.yml", r.id, strings.Trim(reUnsafeFile.ReplaceAllString(r.name, "_"), "_"))
		if err := os.WriteFile(filepath.Join(dir, name), []byte(r.content), 0o644); err != nil {
			return nil, "", err
		}
		n++
	}
	version := customSigmaVersionOf(rules)
	if n == 0 {
		return nil, version, nil
	}
	return []sources.Installed{{ID: customSigmaSource, Dir: dir}}, version, nil
}

// SigmaRuleInfo summarises one document of a Sigma file.
type SigmaRuleInfo struct {
	Title       string `json:"title"`
	ID          string `json:"id,omitempty"`
	Level       string `json:"level,omitempty"`
	Logsource   string `json:"logsource"`
	Correlation bool   `json:"correlation,omitempty"`
	// Engine evaluating the rule (weblogs, linuxlogs, chainsaw), "" when
	// no engine has the logs it needs.
	Engine string `json:"engine"`
	Note   string `json:"note,omitempty"`
}

type rawSigmaDoc struct {
	Title       string          `yaml:"title"`
	ID          string          `yaml:"id"`
	Level       string          `yaml:"level"`
	Logsource   sigma.Logsource `yaml:"logsource"`
	Detection   map[string]any  `yaml:"detection"`
	Correlation map[string]any  `yaml:"correlation"`
}

func logsourceText(l sigma.Logsource) string {
	var parts []string
	for _, kv := range [][2]string{{"product", l.Product}, {"category", l.Category}, {"service", l.Service}} {
		if kv[1] != "" {
			parts = append(parts, kv[0]+": "+kv[1])
		}
	}
	if len(parts) == 0 {
		return "(aucune)"
	}
	return strings.Join(parts, ", ")
}

// sigmaEngineFor tells which engine evaluates a rule with this log source.
func sigmaEngineFor(l sigma.Logsource) string {
	r := &sigma.Rule{Logsource: l}
	switch {
	case isAccessRule(r) || isErrorRule(r):
		return SigmaEngineWeb
	case strings.EqualFold(l.Product, "windows"):
		return SigmaEngineChainsaw
	}
	if _, ok := linuxRuleService(r); ok {
		return SigmaEngineLinux
	}
	return ""
}

// ValidateSigma checks a Sigma file (one or several YAML documents) and
// describes its rules. Rules for the built-in engines (web and Linux logs)
// must compile; Windows rules, run by Chainsaw, only need a title, a log
// source and a detection, since Chainsaw supports modifiers this evaluator
// does not.
func ValidateSigma(content string) ([]SigmaRuleInfo, error) {
	if strings.TrimSpace(content) == "" {
		return nil, errors.New("fichier vide")
	}
	var docs []rawSigmaDoc
	dec := yaml.NewDecoder(bytes.NewReader([]byte(content)))
	for {
		var d rawSigmaDoc
		if err := dec.Decode(&d); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("YAML invalide : %w", err)
		}
		if d.Title == "" && d.Detection == nil && d.Correlation == nil {
			continue // empty document
		}
		docs = append(docs, d)
	}
	if len(docs) == 0 {
		return nil, errors.New("aucune règle Sigma dans le fichier")
	}
	compiled := map[string]bool{}
	if rules, err := sigma.Parse([]byte(content), "validation"); err == nil {
		for _, r := range rules {
			compiled[r.Title] = true
		}
	} else {
		// Only acceptable when every rule is left to Chainsaw.
		for _, d := range docs {
			if d.Correlation != nil || sigmaEngineFor(d.Logsource) != SigmaEngineChainsaw {
				return nil, fmt.Errorf("règle « %s » : %s", d.Title, firstLine(err.Error()))
			}
		}
	}
	var out []SigmaRuleInfo
	for _, d := range docs {
		if d.Title == "" {
			return nil, errors.New("une règle n'a pas de titre (title)")
		}
		info := SigmaRuleInfo{Title: d.Title, ID: d.ID, Level: d.Level, Logsource: logsourceText(d.Logsource), Correlation: d.Correlation != nil}
		if d.Correlation != nil {
			info.Logsource = "corrélation"
			// A correlation runs in the engine of the rules it references:
			// take the engine of the other documents of the file.
			for _, o := range docs {
				if o.Correlation == nil {
					if e := sigmaEngineFor(o.Logsource); e != "" {
						info.Engine = e
						break
					}
				}
			}
			if info.Engine == SigmaEngineChainsaw {
				info.Engine, info.Note = "", "corrélations non prises en charge sur les journaux Windows"
			}
		} else {
			if d.Detection == nil {
				return nil, fmt.Errorf("règle « %s » : section detection absente", d.Title)
			}
			info.Engine = sigmaEngineFor(d.Logsource)
			switch {
			case info.Engine == "":
				info.Note = "aucun moteur ne dispose de ces journaux (" + info.Logsource + ")"
			case info.Engine == SigmaEngineChainsaw && !compiled[d.Title]:
				info.Note = "syntaxe vérifiée par Chainsaw lors de l'analyse"
			}
		}
		out = append(out, info)
	}
	return out, nil
}
