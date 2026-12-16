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

// parserVersion changes when the engine reads or reports something new, so
// that existing passes are marked as to be re-run. 2: IIS native and NCSA
// formats, ANSI logs, IIS configuration coverage (ADR 0026). 3: every
// request kept for the HTTP investigation view (ADR 0028).
const parserVersion = "3"

// PlatformRulesVersion fingerprints the embedded rules and the parser.
func PlatformRulesVersion() string {
	return logfiles.RulesVersion(append(PlatformRules(), RuleFile{Name: "parser", Data: []byte(parserVersion)}))
}
