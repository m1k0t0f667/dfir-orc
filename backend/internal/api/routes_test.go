package api

import (
	"slices"
	"testing"

	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/httpx"
)

// legacyRoutes is the minimum role of each route before roles became sets of
// permissions (V viewer, R analyst, A admin). The built-in roles must keep
// exactly these rights: on the platform, and in a case for a member with
// the same role.
var legacyRoutes = map[string]string{
	"GET /api/auth/me":                                     "V",
	"POST /api/auth/password":                              "V",
	"GET /api/users":                                       "A",
	"POST /api/users":                                      "A",
	"PATCH /api/users/{id}":                                "A",
	"DELETE /api/users/{id}":                               "A",
	"GET /api/audit":                                       "A",
	"GET /api/dashboard":                                   "V",
	"GET /api/cases":                                       "V",
	"POST /api/cases":                                      "R",
	"GET /api/cases/{id}":                                  "V",
	"PATCH /api/cases/{id}":                                "R",
	"DELETE /api/cases/{id}":                               "A",
	"GET /api/cases/{case}/timeline":                       "V",
	"GET /api/cases/{case}/artifacts":                      "V",
	"GET /api/cases/{case}/findings":                       "V",
	"GET /api/cases/{case}/findings/summary":               "V",
	"GET /api/cases/{case}/search":                         "V",
	"GET /api/cases/{case}/stack":                          "V",
	"GET /api/cases/{case}/stack/fields":                   "V",
	"GET /api/cases/{case}/report":                         "V",
	"GET /api/cases/{case}/export":                         "V",
	"GET /api/cases/{case}/audit":                          "A",
	"GET /api/deletions":                                   "R",
	"POST /api/deletions/{id}/retry":                       "R",
	"GET /api/deletions/{id}/report":                       "R",
	"POST /api/deletions-actions/erase-orphans":            "A",
	"POST /api/findings/triage":                            "R",
	"GET /api/suppressions":                                "V",
	"POST /api/suppressions":                               "R",
	"DELETE /api/suppressions/{id}":                        "R",
	"GET /api/users/directory":                             "V",
	"GET /api/iocs":                                        "V",
	"POST /api/iocs":                                       "R",
	"POST /api/iocs/import":                                "R",
	"POST /api/iocs/hunt":                                  "R",
	"PATCH /api/iocs/{id}":                                 "R",
	"DELETE /api/iocs/{id}":                                "R",
	"GET /api/velociraptor/catalog":                        "V",
	"POST /api/velociraptor/catalog/refresh":               "R",
	"GET /api/orc/profile":                                 "V",
	"GET /api/uac/profiles":                                "V",
	"GET /api/collectors":                                  "V",
	"POST /api/collectors":                                 "R",
	"GET /api/collectors/{id}":                             "V",
	"GET /api/collectors/{id}/download":                    "R",
	"POST /api/collectors/{id}/rebuild":                    "R",
	"GET /api/collectors/{id}/velociraptor-export":         "R",
	"DELETE /api/collectors/{id}":                          "R",
	"GET /api/collections":                                 "V",
	"POST /api/collections":                                "R",
	"GET /api/collections/{id}":                            "V",
	"PATCH /api/collections/{id}":                          "R",
	"DELETE /api/collections/{id}":                         "R",
	"POST /api/collections/{id}/analyze":                   "R",
	"POST /api/collections/{id}/unlock":                    "R",
	"GET /api/collections/{id}/runs/{run}":                 "V",
	"GET /api/collections/{id}/findings":                   "V",
	"GET /api/collections/{id}/findings/summary":           "V",
	"GET /api/collections/{id}/timeline":                   "V",
	"GET /api/collections/{id}/artifacts":                  "V",
	"GET /api/collections/{id}/http/requests":              "V",
	"GET /api/collections/{id}/http/stats":                 "V",
	"GET /api/collections/{id}/processes":                  "V",
	"GET /api/collections/{id}/processes/{proc}/tree":      "V",
	"GET /api/collections/{id}/report":                     "V",
	"GET /api/collections/{id}/files":                      "V",
	"GET /api/collections/{id}/files/download":             "R",
	"GET /api/collector-profiles":                          "V",
	"POST /api/collector-profiles":                         "R",
	"GET /api/collector-profiles/export":                   "R",
	"POST /api/collector-profiles/import":                  "R",
	"GET /api/collector-profiles/{id}/velociraptor-export": "R",
	"PUT /api/collector-profiles/{id}":                     "R",
	"DELETE /api/collector-profiles/{id}":                  "R",
	"GET /api/encryption-keys":                             "V",
	"POST /api/encryption-keys":                            "A",
	"PUT /api/encryption-keys/{id}/private-key":            "A",
	"DELETE /api/encryption-keys/{id}":                     "A",
	"GET /api/custom-artifacts":                            "V",
	"POST /api/custom-artifacts":                           "R",
	"PUT /api/custom-artifacts/{id}":                       "R",
	"DELETE /api/custom-artifacts/{id}":                    "R",
	"GET /api/sources":                                     "V",
	"POST /api/sources":                                    "A",
	"PATCH /api/sources/{id}":                              "A",
	"DELETE /api/sources/{id}":                             "A",
	"POST /api/sources/{id}/update":                        "A",
	"POST /api/sources/{id}/check":                         "A",
	"GET /api/sources/{id}/versions":                       "V",
	"POST /api/sources/{id}/activate":                      "A",
	"POST /api/sources-actions/update-all":                 "A",
	"POST /api/sources-actions/check-all":                  "A",
	"GET /api/settings":                                    "V",
	"PUT /api/settings":                                    "A",
	"GET /api/jobs":                                        "V",
	"GET /api/yara-rules":                                  "V",
	"POST /api/yara-rules":                                 "R",
	"PUT /api/yara-rules/{id}":                             "R",
	"DELETE /api/yara-rules/{id}":                          "R",
	"POST /api/yara-rules/validate":                        "R",
	"GET /api/yara-ruleset":                                "V",
	"GET /api/sigma-rules":                                 "V",
	"POST /api/sigma-rules":                                "R",
	"GET /api/sigma-rules/export":                          "R",
	"POST /api/sigma-rules/import":                         "R",
	"POST /api/sigma-rules/validate":                       "R",
	"PUT /api/sigma-rules/{id}":                            "R",
	"PATCH /api/sigma-rules/{id}":                          "R",
	"DELETE /api/sigma-rules/{id}":                         "R",
}

// newRoutes came with the permissions.
var newRoutes = map[string]string{
	"GET /api/permissions":                                         auth.PermUsersManage,
	"GET /api/cases/{case}/inventory":                              auth.PermCaseDelete,
	"GET /api/deletions/{id}":                                      "",
	"GET /api/roles":                                               auth.PermUsersManage,
	"POST /api/roles":                                              auth.PermUsersManage,
	"PATCH /api/roles/{name}":                                      auth.PermUsersManage,
	"DELETE /api/roles/{name}":                                     auth.PermUsersManage,
	"GET /api/cases/{case}/members":                                auth.PermCaseRead,
	"POST /api/cases/{case}/members":                               auth.PermCaseMembers,
	"PATCH /api/cases/{case}/members/{user}":                       auth.PermCaseMembers,
	"DELETE /api/cases/{case}/members/{user}":                      auth.PermCaseMembers,
	"GET /api/sso/groups":                                          auth.PermUsersManage,
	"POST /api/sso/groups":                                         auth.PermUsersManage,
	"PATCH /api/sso/groups/{id}":                                   auth.PermUsersManage,
	"DELETE /api/sso/groups/{id}":                                  auth.PermUsersManage,
	"POST /api/sso/groups-order":                                   auth.PermUsersManage,
	"GET /api/tokens":                                              "",
	"POST /api/tokens":                                             "",
	"DELETE /api/tokens/{id}":                                      "",
	"GET /api/tokens/all":                                          auth.PermUsersManage,
	"POST /api/cases/{case}/join":                                  auth.PermCasesAdmin,
	"GET /api/activity":                                            auth.PermCaseRead,
	"GET /api/cases/{case}/timeline/density":                       auth.PermCaseRead,
	"GET /api/collections/{id}/timeline/density":                   auth.PermCaseRead,
	"POST /api/findings/triage/undo":                               auth.PermFindingsTriage,
	"GET /api/collections/{id}/memory/extracts":                    auth.PermCaseRead,
	"POST /api/collections/{id}/memory/extracts":                   auth.PermCollectionsWrite,
	"GET /api/collections/{id}/memory/extracts/{extract}/download": auth.PermEvidenceDownload,
	"DELETE /api/collections/{id}/memory/extracts/{extract}":       auth.PermCollectionsWrite,
}

func builtinUser(name string) *auth.User {
	for _, r := range auth.BuiltinRoles {
		if r.Name == name {
			u := &auth.User{Role: name, Permissions: r.Perms}
			if r.All {
				u.Permissions = auth.AllPermissions()
			}
			return u
		}
	}
	panic(name)
}

func TestRoutesKeepLegacyRights(t *testing.T) {
	users := map[string]*auth.User{"V": builtinUser(auth.RoleViewer), "R": builtinUser(auth.RoleAnalyst), "A": builtinUser(auth.RoleAdmin)}
	allowed := map[string][]string{"V": {"V", "R", "A"}, "R": {"R", "A"}, "A": {"A"}}
	seen := map[string]bool{}
	(&Server{}).routes(func(pattern, perm string, _ httpx.HandlerFunc) {
		if seen[pattern] {
			t.Errorf("%s declared twice", pattern)
		}
		seen[pattern] = true
		if perm != "" && !auth.ValidPermission(perm) {
			t.Errorf("%s: unknown permission %q", pattern, perm)
		}
		if want, ok := newRoutes[pattern]; ok {
			if perm != want {
				t.Errorf("%s: permission %q, want %q", pattern, perm, want)
			}
			return
		}
		legacy, ok := legacyRoutes[pattern]
		if !ok {
			t.Errorf("%s: new route, add it to newRoutes", pattern)
			return
		}
		for role, u := range users {
			got := perm == "" || u.Can(perm) || (auth.CaseScoped(perm) && slices.Contains(u.Permissions, perm))
			if want := slices.Contains(allowed[legacy], role); got != want {
				t.Errorf("%s (%s): %s allowed=%v, was %v", pattern, perm, role, got, want)
			}
		}
	})
	for p := range legacyRoutes {
		if !seen[p] {
			t.Errorf("%s: route gone", p)
		}
	}
}
