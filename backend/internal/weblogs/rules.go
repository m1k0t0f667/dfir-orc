package weblogs

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"io/fs"
	"sort"
)

// Platform rules ship with the binary (versioned with the code); upstream
// Sigma rules come from the dynamically updated sources.
//
//go:embed rules/*.yml
var platformRules embed.FS

type RuleFile struct {
	Name string
	Data []byte
}

func PlatformRules() []RuleFile {
	names, _ := fs.Glob(platformRules, "rules/*.yml")
	sort.Strings(names)
	var out []RuleFile
	for _, n := range names {
		b, _ := platformRules.ReadFile(n)
		out = append(out, RuleFile{Name: "plateforme/" + n[len("rules/"):], Data: b})
	}
	return out
}

// PlatformRulesVersion fingerprints the embedded rules.
func PlatformRulesVersion() string {
	h := sha256.New()
	for _, r := range PlatformRules() {
		h.Write([]byte(r.Name))
		h.Write(r.Data)
	}
	return hex.EncodeToString(h.Sum(nil))[:12]
}
