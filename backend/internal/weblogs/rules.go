package weblogs

import (
	"embed"

	"github.com/hbriffaux/dfir-orc/backend/internal/logfiles"
)

// Platform rules ship with the binary (versioned with the code); upstream
// Sigma rules come from the dynamically updated sources.
//
//go:embed rules/*.yml
var platformRules embed.FS

type RuleFile = logfiles.RuleFile

func PlatformRules() []RuleFile { return logfiles.EmbeddedRules(platformRules) }

// PlatformRulesVersion fingerprints the embedded rules.
func PlatformRulesVersion() string { return logfiles.RulesVersion(PlatformRules()) }
