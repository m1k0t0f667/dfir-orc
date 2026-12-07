package analysis

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/hbriffaux/dfir-orc/backend/internal/logfiles"
	"github.com/hbriffaux/dfir-orc/backend/internal/sigma"
	"github.com/hbriffaux/dfir-orc/backend/internal/sources"
)

// sigmaSet is the part of the Sigma rule sources a log engine evaluates.
type sigmaSet struct {
	rules        []*sigma.Rule        // detection rules accepted by the engine
	correlations []*sigma.Rule        // correlations over those rules
	suppressed   map[*sigma.Rule]bool // only used through correlations
	correlated   map[*sigma.Rule]bool // hits must be kept for correlations
	unsupported  []string
}

func (s *sigmaSet) loaded() int { return len(s.rules) + len(s.correlations) }

// loadSigmaSet parses the embedded platform rules (a parse error there is a
// bug and fails the analysis) and the rules of every Sigma source. prefilter
// cheaply skips files before parsing (thousands of rules); keep selects the
// detection rules the engine can evaluate. Correlations are kept when every
// rule they reference is.
func loadSigmaSet(srcs []sources.Installed, platform []logfiles.RuleFile, prefilter func(string) bool, keep func(*sigma.Rule) bool) (*sigmaSet, error) {
	set := &sigmaSet{suppressed: map[*sigma.Rule]bool{}, correlated: map[*sigma.Rule]bool{}}
	var all []*sigma.Rule
	add := func(name string, data []byte, strict bool) error {
		rules, err := sigma.Parse(data, name)
		if err != nil {
			if strict {
				return fmt.Errorf("règle plateforme %s : %w", name, err)
			}
			set.unsupported = append(set.unsupported, name+" : "+firstLine(err.Error()))
			return nil
		}
		for _, r := range rules {
			st := strings.ToLower(r.Status)
			if st == "deprecated" || st == "unsupported" {
				continue
			}
			all = append(all, r)
		}
		return nil
	}
	for _, f := range platform {
		if err := add(f.Name, f.Data, true); err != nil {
			return nil, err
		}
	}
	for _, src := range srcs {
		_ = filepath.WalkDir(src.Dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(strings.ToLower(p), ".yml") {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil || !prefilter(string(b)) {
				return nil
			}
			rel, _ := filepath.Rel(src.Dir, p)
			return add(src.ID+"/"+filepath.ToSlash(rel), b, false)
		})
	}

	refs := map[string]*sigma.Rule{}
	for _, r := range all {
		if r.IsCorrelation() || !keep(r) {
			continue
		}
		set.rules = append(set.rules, r)
		for _, k := range r.Ref() {
			refs[k] = r
		}
	}
	for _, r := range all {
		if !r.IsCorrelation() {
			continue
		}
		ok := true
		for _, ref := range r.Correlation.Rules {
			if _, found := refs[ref]; !found {
				ok = false
				set.unsupported = append(set.unsupported, r.Source+" : règle référencée introuvable "+ref)
				break
			}
		}
		if !ok {
			continue
		}
		for _, ref := range r.Correlation.Rules {
			base := refs[ref]
			set.correlated[base] = true
			if !r.Correlation.Generate {
				set.suppressed[base] = true
			}
		}
		set.correlations = append(set.correlations, r)
	}
	return set, nil
}

// sigmaSources returns the installed Sigma rule sources (none without a
// registry, in tests).
func sigmaSources(ctx context.Context, reg *sources.Registry) ([]sources.Installed, error) {
	if reg == nil {
		return nil, nil
	}
	return reg.ByRole(ctx, sources.RoleSigmaRules)
}

// dirSources turns plain directories into sources (tests).
func dirSources(dirs ...string) []sources.Installed {
	var srcs []sources.Installed
	for _, d := range dirs {
		srcs = append(srcs, sources.Installed{ID: filepath.Base(d), Dir: d})
	}
	return srcs
}
