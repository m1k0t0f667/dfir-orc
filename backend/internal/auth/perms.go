package auth

import "slices"

// Permissions are fixed in code: a route or a check names one of them, and
// roles, stored in the database, are sets of them (ADR 0023).
const (
	// Platform.
	PermUsersManage     = "users.manage"     // accounts and roles
	PermAuditRead       = "audit.read"       // audit log of the platform
	PermSettingsManage  = "settings.manage"  // settings
	PermSourcesManage   = "sources.manage"   // tools, rules and definitions downloaded by the platform
	PermKeysManage      = "keys.manage"      // collection encryption keys
	PermLibraryWrite    = "library.write"    // profiles, artifacts, YARA and Sigma rules
	PermLibraryTools    = "library.tools"    // artifacts that make the server download tools
	PermGlobalWrite     = "global.write"     // IOCs and suppressions for every case
	PermCasesCreate     = "cases.create"     // open a case
	PermDeletionsManage = "deletions.manage" // follow and retry deletions
	PermCasesPurge      = "cases.purge"      // erase databases and directories left without a case

	// Case.
	PermCaseRead         = "case.read"         // results of a case
	PermCaseUpdate       = "case.update"       // name, description, status
	PermCaseDelete       = "case.delete"       // erase a case
	PermCaseAudit        = "case.audit"        // detailed audit log of a case
	PermCollectionsWrite = "collections.write" // import, analyze, unlock, move, delete collections
	PermCollectorsWrite  = "collectors.write"  // build, download, delete collectors
	PermEvidenceDownload = "evidence.download" // download extracted files
	PermSecretsRead      = "secrets.read"      // see collection passwords
	PermFindingsTriage   = "findings.triage"   // triage and suppress findings
	PermIOCsWrite        = "iocs.write"        // add, import, hunt IOCs
)

const (
	ScopePlatform = "platform"
	ScopeCase     = "case"
)

type Permission struct {
	ID    string `json:"id"`
	Scope string `json:"scope"`
	Label string `json:"label"`
	Text  string `json:"text"`
}

// Permissions is the catalog, in the order shown to administrators.
var Permissions = []Permission{
	{PermCaseRead, ScopeCase, "Consulter les dossiers", "collectes, détections, chronologie, recherche, rapport, export"},
	{PermCaseUpdate, ScopeCase, "Modifier les dossiers", "nom, description, ouverture et clôture"},
	{PermCollectionsWrite, ScopeCase, "Gérer les collectes", "importer, analyser, déverrouiller, déplacer, supprimer"},
	{PermCollectorsWrite, ScopeCase, "Gérer les collecteurs", "créer, reconstruire, télécharger, supprimer"},
	{PermEvidenceDownload, ScopeCase, "Télécharger les preuves", "fichiers extraits des collectes"},
	{PermSecretsRead, ScopeCase, "Voir les mots de passe de collecte", "sinon masqués"},
	{PermFindingsTriage, ScopeCase, "Trier les détections", "statut, assignation, commentaires, suppressions du dossier"},
	{PermIOCsWrite, ScopeCase, "Gérer les IOC du dossier", "ajouter, importer, chasser"},
	{PermCaseAudit, ScopeCase, "Lire le journal du dossier", "journal détaillé, effacé avec le dossier"},
	{PermCaseDelete, ScopeCase, "Supprimer les dossiers", "effacement définitif"},

	{PermCasesCreate, ScopePlatform, "Créer des dossiers", ""},
	{PermLibraryWrite, ScopePlatform, "Gérer la bibliothèque", "profils de collecte, artefacts, règles YARA et Sigma"},
	{PermLibraryTools, ScopePlatform, "Artefacts avec outils", "artefacts qui font télécharger des outils au serveur"},
	{PermGlobalWrite, ScopePlatform, "IOC et suppressions globaux", "valables pour tous les dossiers"},
	{PermDeletionsManage, ScopePlatform, "Suivre les suppressions", "relancer, lire le procès-verbal"},
	{PermCasesPurge, ScopePlatform, "Effacer les restes", "bases et répertoires sans dossier"},
	{PermSourcesManage, ScopePlatform, "Gérer les sources", "outils et règles mis à jour par la plateforme"},
	{PermKeysManage, ScopePlatform, "Gérer les clés de chiffrement", ""},
	{PermSettingsManage, ScopePlatform, "Gérer les réglages", ""},
	{PermUsersManage, ScopePlatform, "Gérer les comptes et les rôles", ""},
	{PermAuditRead, ScopePlatform, "Lire le journal de la plateforme", ""},
}

func ValidPermission(p string) bool {
	return slices.ContainsFunc(Permissions, func(x Permission) bool { return x.ID == p })
}

// AllPermissions lists every permission of the catalog.
func AllPermissions() []string {
	out := make([]string, len(Permissions))
	for i, p := range Permissions {
		out[i] = p.ID
	}
	return out
}

// Built-in roles are defined here and written to the database at startup:
// they cannot be edited, and a new version can extend them. Administrators
// copy them to make their own roles.
const (
	RoleAdmin   = "admin"
	RoleAnalyst = "analyst"
	RoleViewer  = "viewer"
)

type builtinRole struct {
	Name, Label, Description string
	All                      bool // every permission, present and future
	Perms                    []string
}

var viewerPerms = []string{PermCaseRead}

var analystPerms = append(slices.Clone(viewerPerms),
	PermCaseUpdate, PermCollectionsWrite, PermCollectorsWrite, PermEvidenceDownload, PermSecretsRead,
	PermFindingsTriage, PermIOCsWrite, PermCasesCreate, PermLibraryWrite, PermDeletionsManage)

var BuiltinRoles = []builtinRole{
	{RoleViewer, "Lecteur", "consulte les résultats", false, viewerPerms},
	{RoleAnalyst, "Analyste", "crée des collecteurs, importe et analyse des collectes", false, analystPerms},
	{RoleAdmin, "Administrateur", "toutes les permissions, présentes et à venir", true, nil},
}

// containsAll reports whether have covers every permission of want.
func containsAll(have, want []string) bool {
	for _, p := range want {
		if !slices.Contains(have, p) {
			return false
		}
	}
	return true
}
