// Package sources manages every piece of updatable content the platform
// depends on: tool binaries, detection rules and collection definitions.
//
// Each source is installed into its own versioned directory
// (<root>/<id>/<version>/). Updates are downloaded next to the current
// version and activated atomically, older versions are kept for rollback,
// and consumers always resolve the *current* directory at use time, so a new
// rule set or binary is picked up without restarting or rebuilding anything.
package sources

import (
	"strings"
	"time"
)

// Source types.
const (
	TypeGitHubRelease = "github-release"
	TypeGitHubRepo    = "github-repo"
	TypeHTTP          = "http"
)

// Categories (for display / grouping).
const (
	CategoryTool       = "tool"
	CategoryDetection  = "detection"
	CategoryCollection = "collection"
)

// Roles describe what a source is consumed for. Several sources may share a
// role (e.g. multiple Sigma or YARA repositories); consumers merge them.
const (
	RoleVelociraptorBin       = "velociraptor-bin"
	RoleVelociraptorArtifacts = "velociraptor-artifacts"
	RoleOrcCapsule            = "orc-capsule"
	RoleOrcConfig             = "orc-config"
	RoleOrcTools              = "orc-tools"
	RoleUAC                   = "uac"
	RoleHayabusaBin           = "hayabusa-bin"
	RoleHayabusaRules         = "hayabusa-rules"
	RoleChainsawBin           = "chainsaw-bin"
	RoleChainsawRules         = "chainsaw-rules"
	RoleSigmaRules            = "sigma-rules"
	RoleYaraRules             = "yara-rules"
	RoleVolatility            = "volatility"
	RoleVolatilitySymbols     = "volatility-symbols"
)

// Roles lists the roles users may assign to custom sources, with the
// category each implies.
var Roles = map[string]string{
	RoleVelociraptorBin:       CategoryTool,
	RoleVelociraptorArtifacts: CategoryCollection,
	RoleOrcCapsule:            CategoryTool,
	RoleOrcConfig:             CategoryCollection,
	RoleOrcTools:              CategoryCollection,
	RoleUAC:                   CategoryTool,
	RoleHayabusaBin:           CategoryTool,
	RoleHayabusaRules:         CategoryDetection,
	RoleChainsawBin:           CategoryTool,
	RoleChainsawRules:         CategoryDetection,
	RoleSigmaRules:            CategoryDetection,
	RoleYaraRules:             CategoryDetection,
	RoleVolatility:            CategoryTool,
	RoleVolatilitySymbols:     CategoryDetection,
}

// DetectionRoles are roles whose update changes analysis results.
var DetectionRoles = []string{
	RoleHayabusaBin, RoleHayabusaRules, RoleChainsawBin, RoleChainsawRules,
	RoleSigmaRules, RoleYaraRules, RoleVolatility, RoleVolatilitySymbols,
}

// Spec describes where a source comes from.
//
// Asset patterns and URLs may contain placeholders:
//
//	{tag}      release tag (e.g. v0.77.4)
//	{version}  tag without leading "v" (e.g. 0.77.4)
//	{goarch}   amd64 | arm64
//	{x64arch}  x64 | aarch64
//	{rustarch} x86_64 | aarch64
type Spec struct {
	Type string `json:"type"`
	// GitHub "owner/name" for github-release and github-repo.
	Repo string `json:"repo,omitempty"`
	// Branch / tag tracked by github-repo (default: repository default branch).
	Ref string `json:"ref,omitempty"`
	// Release asset names to download (github-release).
	Assets []string `json:"assets,omitempty"`
	// URLs to download (http).
	URLs []string `json:"urls,omitempty"`
	// Only keep these sub-directories of a repository (github-repo).
	Subpaths []string `json:"subpaths,omitempty"`
	// Base-name glob of the main executable inside the installed directory.
	Entry string `json:"entry,omitempty"`
}

type Source struct {
	ID             string     `json:"id"`
	Name           string     `json:"name"`
	Description    string     `json:"description"`
	Category       string     `json:"category"`
	Role           string     `json:"role"`
	Spec           Spec       `json:"spec"`
	Builtin        bool       `json:"builtin"`
	Enabled        bool       `json:"enabled"`
	AutoUpdate     bool       `json:"auto_update"`
	PinnedVersion  string     `json:"pinned_version"`
	CurrentVersion string     `json:"current_version"`
	LatestVersion  string     `json:"latest_version"`
	LastCheckedAt  *time.Time `json:"last_checked_at"`
	LastUpdatedAt  *time.Time `json:"last_updated_at"`
	LastError      string     `json:"last_error"`
}

// UpdateAvailable reports whether a newer version than the active one is known.
func (s *Source) UpdateAvailable() bool {
	return s.LatestVersion != "" && s.LatestVersion != s.CurrentVersion
}

// Installed is a resolved, ready-to-use source.
type Installed struct {
	ID      string
	Version string
	Dir     string
	Entry   string // absolute path of the main executable, if any
}

// Builtins are the default sources seeded at first start. Users can disable,
// pin or roll back any of them, and add their own sources for any role.
func Builtins() []Source {
	return []Source{
		{
			ID: "velociraptor", Name: "Velociraptor",
			Description: "Moteur Velociraptor (génération des collecteurs offline, catalogue d'artefacts intégré).",
			Category:    CategoryTool, Role: RoleVelociraptorBin,
			Spec: Spec{Type: TypeGitHubRelease, Repo: "Velocidex/velociraptor",
				Assets: []string{"velociraptor-{tag}-linux-{goarch}.gz"}, Entry: "velociraptor-*-linux-*"},
		},
		{
			ID: "velociraptor-exchange", Name: "Velociraptor Artifact Exchange",
			Description: "Artefacts communautaires (Velociraptor artifact exchange), ajoutés au catalogue de collecte.",
			Category:    CategoryCollection, Role: RoleVelociraptorArtifacts,
			Spec: Spec{Type: TypeHTTP,
				URLs: []string{"https://github.com/Velocidex/velociraptor-docs/raw/gh-pages/exchange/artifact_exchange_v2.zip"}},
		},
		{
			ID: "dfir-orc", Name: "DFIR-ORC",
			Description: "Capsule DFIR-ORC (Windows x86/x64) dans laquelle la configuration est embarquée.",
			Category:    CategoryTool, Role: RoleOrcCapsule,
			Spec: Spec{Type: TypeGitHubRelease, Repo: "DFIR-ORC/dfir-orc", Assets: []string{"DFIR-ORC.exe"}},
		},
		{
			ID: "dfir-orc-config", Name: "DFIR-ORC configuration (ANSSI)",
			Description: "Configuration de référence DFIR-ORC : archives, commandes et listes d'artefacts GetThis.",
			Category:    CategoryCollection, Role: RoleOrcConfig,
			Spec: Spec{Type: TypeGitHubRepo, Repo: "DFIR-ORC/dfir-orc-config", Ref: "master", Subpaths: []string{"config"}},
		},
		{
			ID: "sysinternals", Name: "Sysinternals (outils ORC)",
			Description: "autorunsc, handle, tcpvcon, listdlls embarqués dans les collecteurs ORC.",
			Category:    CategoryCollection, Role: RoleOrcTools,
			Spec: Spec{Type: TypeHTTP, URLs: []string{
				"https://download.sysinternals.com/files/Autoruns.zip",
				"https://download.sysinternals.com/files/Handle.zip",
				"https://download.sysinternals.com/files/TCPView.zip",
				"https://download.sysinternals.com/files/ListDlls.zip",
			}},
		},
		{
			ID: "persistencesniper", Name: "PersistenceSniper (outil ORC)",
			Description: "Module PowerShell de détection de persistance utilisé par la configuration ORC.",
			Category:    CategoryCollection, Role: RoleOrcTools,
			Spec: Spec{Type: TypeGitHubRepo, Repo: "last-byte/PersistenceSniper", Ref: "main", Subpaths: []string{"PersistenceSniper"}},
		},
		{
			ID: "uac", Name: "UAC",
			Description: "Unix-like Artifacts Collector : collecteur en shell pour Linux, macOS, ESXi, AIX, Solaris et BSD.",
			Category:    CategoryTool, Role: RoleUAC,
			Spec: Spec{Type: TypeGitHubRelease, Repo: "tclahr/uac", Assets: []string{"uac-{version}.tar.gz"}, Entry: "uac"},
		},
		{
			ID: "hayabusa", Name: "Hayabusa",
			Description: "Moteur de détection Sigma/Hayabusa rapide sur journaux EVTX.",
			Category:    CategoryTool, Role: RoleHayabusaBin,
			Spec: Spec{Type: TypeGitHubRelease, Repo: "Yamato-Security/hayabusa",
				Assets: []string{"hayabusa-{version}-lin-{x64arch}-gnu.zip"}, Entry: "hayabusa-*-lin-*"},
		},
		{
			ID: "hayabusa-rules", Name: "Hayabusa rules",
			Description: "Règles Hayabusa + Sigma converties (Yamato Security).",
			Category:    CategoryDetection, Role: RoleHayabusaRules,
			Spec: Spec{Type: TypeGitHubRepo, Repo: "Yamato-Security/hayabusa-rules", Ref: "main",
				Subpaths: []string{"config", "hayabusa", "sigma"}},
		},
		{
			ID: "volatility3", Name: "Volatility 3",
			Description: "Analyse des images mémoire (Windows, Linux, macOS) : processus, réseau, code injecté.",
			Category:    CategoryTool, Role: RoleVolatility,
			Spec: Spec{Type: TypeGitHubRelease, Repo: "volatilityfoundation/volatility3",
				Assets: []string{"volatility3-{version}-py3-none-any.whl"}},
		},
		{
			ID: "chainsaw", Name: "Chainsaw",
			Description: "Chasse sur EVTX avec règles Sigma et règles Chainsaw (WithSecure).",
			Category:    CategoryTool, Role: RoleChainsawBin,
			Spec: Spec{Type: TypeGitHubRelease, Repo: "WithSecureLabs/chainsaw",
				Assets: []string{"chainsaw_{rustarch}-unknown-linux-gnu.tar.gz"}, Entry: "chainsaw"},
		},
		{
			ID: "chainsaw-rules", Name: "Chainsaw rules & mappings",
			Description: "Règles natives Chainsaw et mappings Sigma → EVTX.",
			Category:    CategoryDetection, Role: RoleChainsawRules,
			Spec: Spec{Type: TypeGitHubRepo, Repo: "WithSecureLabs/chainsaw", Ref: "master", Subpaths: []string{"rules", "mappings"}},
		},
		{
			ID: "sigma", Name: "SigmaHQ",
			Description: "Règles Sigma officielles (rules + emerging threats), utilisées par Chainsaw.",
			Category:    CategoryDetection, Role: RoleSigmaRules,
			Spec: Spec{Type: TypeGitHubRepo, Repo: "SigmaHQ/sigma", Ref: "master",
				Subpaths: []string{"rules", "rules-emerging-threats"}},
		},
		{
			ID: "joe-security-sigma", Name: "Joe Security Sigma rules",
			Description: "Règles Sigma communautaires Joe Security pour le threat hunting sandbox et endpoint.",
			Category:    CategoryDetection, Role: RoleSigmaRules,
			Spec: Spec{Type: TypeGitHubRepo, Repo: "joesecurity/sigma-rules", Ref: "master",
				Subpaths: []string{"rules"}},
		},
		{
			ID: "loldrivers-sigma", Name: "LOLDrivers Sigma rules",
			Description: "Détection du chargement de pilotes vulnérables ou malveillants connus par LOLDrivers.",
			Category:    CategoryDetection, Role: RoleSigmaRules,
			Spec: Spec{Type: TypeGitHubRepo, Repo: "magicsword-io/LOLDrivers", Ref: "main",
				Subpaths: []string{"detections/sigma"}},
		},
		{
			ID: "signature-base", Name: "signature-base (YARA)",
			Description: "Règles YARA de Florian Roth / Nextron (signature-base).",
			Category:    CategoryDetection, Role: RoleYaraRules,
			Spec: Spec{Type: TypeGitHubRepo, Repo: "Neo23x0/signature-base", Ref: "master", Subpaths: []string{"yara"}},
		},
		{
			ID: "loldrivers-yara", Name: "LOLDrivers YARA rules",
			Description: "Signatures YARA de pilotes vulnérables ou malveillants connus par LOLDrivers.",
			Category:    CategoryDetection, Role: RoleYaraRules,
			Spec: Spec{Type: TypeGitHubRepo, Repo: "magicsword-io/LOLDrivers", Ref: "main",
				Subpaths: []string{"detections/yara"}},
		},
	}
}

func expand(s, tag, arch string) string {
	x64, rust := "x64", "x86_64"
	if arch == "arm64" {
		x64, rust = "aarch64", "aarch64"
	}
	return strings.NewReplacer(
		"{tag}", tag,
		"{version}", strings.TrimPrefix(tag, "v"),
		"{goarch}", arch,
		"{x64arch}", x64,
		"{rustarch}", rust,
	).Replace(s)
}

// ShortVersion renders long commit hashes compactly.
func ShortVersion(v string) string {
	if len(v) == 40 && isHex(v) {
		return v[:12]
	}
	return v
}

func isHex(s string) bool {
	for _, r := range s {
		if !strings.ContainsRune("0123456789abcdef", r) {
			return false
		}
	}
	return true
}

func safeName(v string) string {
	b := []byte(v)
	for i, c := range b {
		ok := c == '.' || c == '-' || c == '_' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		if !ok {
			b[i] = '_'
		}
	}
	s := string(b)
	if s == "" || s == "." || s == ".." {
		s = "_"
	}
	return s
}
