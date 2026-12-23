// Package api exposes the REST API consumed by the React frontend.
package api

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hbriffaux/dfir-orc/backend/internal/analysis"
	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/cases"
	"github.com/hbriffaux/dfir-orc/backend/internal/config"
	"github.com/hbriffaux/dfir-orc/backend/internal/httpx"
	"github.com/hbriffaux/dfir-orc/backend/internal/jobs"
	"github.com/hbriffaux/dfir-orc/backend/internal/orc"
	"github.com/hbriffaux/dfir-orc/backend/internal/purge"
	"github.com/hbriffaux/dfir-orc/backend/internal/settings"
	"github.com/hbriffaux/dfir-orc/backend/internal/sources"
	"github.com/hbriffaux/dfir-orc/backend/internal/sso"
	"github.com/hbriffaux/dfir-orc/backend/internal/transfer"
	"github.com/hbriffaux/dfir-orc/backend/internal/uac"
	"github.com/hbriffaux/dfir-orc/backend/internal/velo"
)

type Server struct {
	Cfg      *config.Config
	DB       *pgxpool.Pool // control database: no evidence in it
	Auth     *auth.Service
	Q        *jobs.Queue
	Reg      *sources.Registry
	Velo     *velo.Service
	Orc      *orc.Service
	UAC      *uac.Service
	Analysis *analysis.Service
	Settings *settings.Store
	Purge    *purge.Service
	Cases    *cases.Manager
	Mover    *transfer.Mover
	SSO      *sso.Provider // nil without OIDC_ISSUER
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	s.routes(func(pattern, perm string, fn httpx.HandlerFunc) { mux.Handle(pattern, auth.Require(perm, fn)) })

	mux.Handle("POST /api/auth/login", httpx.HandlerFunc(s.login))
	mux.Handle("POST /api/auth/logout", httpx.HandlerFunc(s.logout))
	mux.Handle("GET /api/auth/config", httpx.HandlerFunc(s.authConfig))
	if s.SSO != nil {
		mux.HandleFunc("GET /api/auth/oidc/login", s.SSO.Login)
		mux.HandleFunc("GET /api/auth/oidc/callback", s.SSO.Callback)
	}

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if err := s.DB.Ping(r.Context()); err != nil {
			http.Error(w, "db down", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok"))
	})
	mux.Handle("/api/", httpx.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error { return httpx.ErrNotFound }))
	mux.Handle("/", s.spa())
	return securityHeaders(s.Auth.Middleware(mux))
}

// routes declares the API routes behind a session, each with the permission
// it requires ("" for any signed-in user). The permission is a first gate:
// handlers still check the case and the scope of what they touch.
func (s *Server) routes(h func(pattern, perm string, fn httpx.HandlerFunc)) {
	const signedIn = ""
	h("GET /api/auth/me", signedIn, s.me)
	h("POST /api/auth/password", signedIn, sessionOnly(s.changePassword))
	h("GET /api/tokens", signedIn, sessionOnly(s.listMyTokens))
	h("POST /api/tokens", signedIn, sessionOnly(s.createToken))
	h("DELETE /api/tokens/{id}", signedIn, sessionOnly(s.revokeToken))
	h("GET /api/tokens/all", auth.PermUsersManage, sessionOnly(s.listAllTokens))

	h("GET /api/users", auth.PermUsersManage, s.listUsers)
	h("POST /api/users", auth.PermUsersManage, sessionOnly(s.createUser))
	h("PATCH /api/users/{id}", auth.PermUsersManage, sessionOnly(s.updateUser))
	h("DELETE /api/users/{id}", auth.PermUsersManage, sessionOnly(s.deleteUser))
	h("GET /api/permissions", auth.PermUsersManage, s.listPermissions)
	h("GET /api/roles", auth.PermUsersManage, s.listRoles)
	h("POST /api/roles", auth.PermUsersManage, sessionOnly(s.createRole))
	h("PATCH /api/roles/{name}", auth.PermUsersManage, sessionOnly(s.updateRole))
	h("DELETE /api/roles/{name}", auth.PermUsersManage, sessionOnly(s.deleteRole))
	h("GET /api/sso/groups", auth.PermUsersManage, s.listGroupRoles)
	h("POST /api/sso/groups", auth.PermUsersManage, sessionOnly(s.createGroupRole))
	h("PATCH /api/sso/groups/{id}", auth.PermUsersManage, sessionOnly(s.updateGroupRole))
	h("DELETE /api/sso/groups/{id}", auth.PermUsersManage, sessionOnly(s.deleteGroupRole))
	h("POST /api/sso/groups-order", auth.PermUsersManage, sessionOnly(s.orderGroupRoles))
	h("GET /api/audit", auth.PermAuditRead, s.listAudit)

	h("GET /api/dashboard", auth.PermCaseRead, s.dashboard)
	h("GET /api/activity", auth.PermCaseRead, s.activity)

	h("GET /api/cases", auth.PermCaseRead, s.listCases)
	h("POST /api/cases", auth.PermCasesCreate, s.createCase)
	h("GET /api/cases/{id}", auth.PermCaseRead, s.getCase)
	h("PATCH /api/cases/{id}", auth.PermCaseUpdate, s.updateCase)
	h("DELETE /api/cases/{id}", auth.PermCaseDelete, s.deleteCase)
	h("GET /api/cases/{case}/timeline", auth.PermCaseRead, s.caseTimeline)
	h("GET /api/cases/{case}/timeline/density", auth.PermCaseRead, s.caseDensity)
	h("GET /api/cases/{case}/artifacts", auth.PermCaseRead, s.caseArtifacts)
	h("GET /api/cases/{case}/findings", auth.PermCaseRead, s.listFindings)
	h("GET /api/cases/{case}/findings/summary", auth.PermCaseRead, s.findingsSummary)
	h("GET /api/cases/{case}/search", auth.PermCaseRead, s.caseSearch)
	h("GET /api/cases/{case}/stack", auth.PermCaseRead, s.stack)
	h("GET /api/cases/{case}/stack/fields", auth.PermCaseRead, s.stackFields)
	h("GET /api/cases/{case}/report", auth.PermCaseRead, s.caseReport)
	h("GET /api/cases/{case}/export", auth.PermCaseRead, s.exportCase)
	h("GET /api/cases/{case}/audit", auth.PermCaseAudit, s.caseAudit)
	h("GET /api/cases/{case}/members", auth.PermCaseRead, s.listMembers)
	h("POST /api/cases/{case}/members", auth.PermCaseMembers, s.addMember)
	h("PATCH /api/cases/{case}/members/{user}", auth.PermCaseMembers, s.updateMember)
	h("DELETE /api/cases/{case}/members/{user}", auth.PermCaseMembers, s.removeMember)
	h("POST /api/cases/{case}/join", auth.PermCasesAdmin, s.joinCase)

	h("GET /api/cases/{case}/inventory", auth.PermCaseDelete, s.caseInventory)
	h("GET /api/deletions", auth.PermDeletionsManage, s.listDeletions)
	h("GET /api/deletions/{id}", signedIn, s.getDeletion)
	h("POST /api/deletions/{id}/retry", auth.PermDeletionsManage, s.retryDeletion)
	h("GET /api/deletions/{id}/report", auth.PermDeletionsManage, s.deletionReport)
	h("POST /api/deletions-actions/erase-orphans", auth.PermCasesPurge, s.eraseOrphans)

	h("POST /api/findings/triage", auth.PermFindingsTriage, s.triageFindings)
	h("POST /api/findings/triage/undo", auth.PermFindingsTriage, s.undoTriage)
	h("GET /api/suppressions", auth.PermCaseRead, s.listSuppressions)
	h("POST /api/suppressions", auth.PermFindingsTriage, s.createSuppression)
	h("DELETE /api/suppressions/{id}", auth.PermFindingsTriage, s.deleteSuppression)
	h("GET /api/users/directory", signedIn, s.userDirectory)

	h("GET /api/iocs", auth.PermCaseRead, s.listIOCs)
	h("POST /api/iocs", auth.PermIOCsWrite, s.createIOC)
	h("POST /api/iocs/import", auth.PermIOCsWrite, s.importIOCs)
	h("POST /api/iocs/hunt", auth.PermIOCsWrite, s.huntIOCs)
	h("PATCH /api/iocs/{id}", auth.PermIOCsWrite, s.updateIOC)
	h("DELETE /api/iocs/{id}", auth.PermIOCsWrite, s.deleteIOC)

	h("GET /api/velociraptor/catalog", signedIn, s.veloCatalog)
	h("POST /api/velociraptor/catalog/refresh", auth.PermLibraryWrite, s.veloCatalogRefresh)
	h("GET /api/orc/profile", signedIn, s.orcProfile)
	h("GET /api/uac/profiles", signedIn, s.uacProfiles)

	h("GET /api/collectors", auth.PermCaseRead, s.listCollectors)
	h("POST /api/collectors", auth.PermCollectorsWrite, s.createCollector)
	h("GET /api/collectors/{id}", auth.PermCaseRead, s.getCollector)
	h("GET /api/collectors/{id}/download", auth.PermCollectorsWrite, s.downloadCollector)
	h("POST /api/collectors/{id}/rebuild", auth.PermCollectorsWrite, s.rebuildCollector)
	h("GET /api/collectors/{id}/velociraptor-export", auth.PermCollectorsWrite, s.exportCollectorVelociraptor)
	h("DELETE /api/collectors/{id}", auth.PermCollectorsWrite, s.deleteCollector)

	h("GET /api/collections", auth.PermCaseRead, s.listCollections)
	h("POST /api/collections", auth.PermCollectionsWrite, s.uploadCollection)
	h("GET /api/collections/{id}", auth.PermCaseRead, s.getCollection)
	h("PATCH /api/collections/{id}", auth.PermCollectionsWrite, s.updateCollection)
	h("DELETE /api/collections/{id}", auth.PermCollectionsWrite, s.deleteCollection)
	h("POST /api/collections/{id}/analyze", auth.PermCollectionsWrite, s.analyzeCollection)
	h("POST /api/collections/{id}/unlock", auth.PermCollectionsWrite, s.unlockCollection)
	h("GET /api/collections/{id}/runs/{run}", auth.PermCaseRead, s.getRun)
	h("GET /api/collections/{id}/findings", auth.PermCaseRead, s.listFindings)
	h("GET /api/collections/{id}/findings/summary", auth.PermCaseRead, s.findingsSummary)
	h("GET /api/collections/{id}/timeline", auth.PermCaseRead, s.timeline)
	h("GET /api/collections/{id}/timeline/density", auth.PermCaseRead, s.collectionDensity)
	h("GET /api/collections/{id}/artifacts", auth.PermCaseRead, s.timelineArtifacts)
	h("GET /api/collections/{id}/http/requests", auth.PermCaseRead, s.listHTTPRequests)
	h("GET /api/collections/{id}/http/stats", auth.PermCaseRead, s.httpStats)
	h("GET /api/collections/{id}/processes", auth.PermCaseRead, s.listProcesses)
	h("GET /api/collections/{id}/processes/{proc}/tree", auth.PermCaseRead, s.processTree)
	h("GET /api/collections/{id}/report", auth.PermCaseRead, s.collectionReport)
	h("GET /api/collections/{id}/memory/extracts", auth.PermCaseRead, s.listMemExtracts)
	h("POST /api/collections/{id}/memory/extracts", auth.PermCollectionsWrite, s.createMemExtract)
	h("GET /api/collections/{id}/memory/extracts/{extract}/download", auth.PermEvidenceDownload, s.downloadMemExtract)
	h("DELETE /api/collections/{id}/memory/extracts/{extract}", auth.PermCollectionsWrite, s.deleteMemExtract)
	h("GET /api/collections/{id}/files", auth.PermCaseRead, s.listFiles)
	h("GET /api/collections/{id}/files/download", auth.PermEvidenceDownload, s.downloadFile)

	h("GET /api/collector-profiles", signedIn, s.listProfiles)
	h("POST /api/collector-profiles", auth.PermLibraryWrite, s.createProfile)
	h("GET /api/collector-profiles/export", auth.PermLibraryWrite, s.exportProfiles)
	h("POST /api/collector-profiles/import", auth.PermLibraryWrite, s.importProfiles)
	h("GET /api/collector-profiles/{id}/velociraptor-export", auth.PermLibraryWrite, s.exportProfileVelociraptor)
	h("PUT /api/collector-profiles/{id}", auth.PermLibraryWrite, s.updateProfile)
	h("DELETE /api/collector-profiles/{id}", auth.PermLibraryWrite, s.deleteProfile)

	h("GET /api/encryption-keys", signedIn, s.listKeys)
	h("POST /api/encryption-keys", auth.PermKeysManage, s.createKey)
	h("PUT /api/encryption-keys/{id}/private-key", auth.PermKeysManage, s.setKeyPrivate)
	h("DELETE /api/encryption-keys/{id}", auth.PermKeysManage, s.deleteKey)

	h("GET /api/custom-artifacts", signedIn, s.listArtifacts)
	h("POST /api/custom-artifacts", auth.PermLibraryWrite, s.saveArtifact)
	h("PUT /api/custom-artifacts/{id}", auth.PermLibraryWrite, s.saveArtifact)
	h("DELETE /api/custom-artifacts/{id}", auth.PermLibraryWrite, s.deleteArtifact)

	h("GET /api/sources", signedIn, s.listSources)
	h("POST /api/sources", auth.PermSourcesManage, s.createSource)
	h("PATCH /api/sources/{id}", auth.PermSourcesManage, s.patchSource)
	h("DELETE /api/sources/{id}", auth.PermSourcesManage, s.deleteSource)
	h("POST /api/sources/{id}/update", auth.PermSourcesManage, s.updateSource)
	h("POST /api/sources/{id}/check", auth.PermSourcesManage, s.checkSource)
	h("GET /api/sources/{id}/versions", signedIn, s.sourceVersions)
	h("POST /api/sources/{id}/activate", auth.PermSourcesManage, s.activateSource)
	h("POST /api/sources-actions/update-all", auth.PermSourcesManage, s.updateAllSources)
	h("POST /api/sources-actions/check-all", auth.PermSourcesManage, s.checkAllSources)

	h("GET /api/settings", signedIn, s.getSettings)
	h("PUT /api/settings", auth.PermSettingsManage, s.putSettings)
	h("GET /api/jobs", signedIn, s.listJobs)

	h("GET /api/yara-rules", signedIn, s.listYara)
	h("POST /api/yara-rules", auth.PermLibraryWrite, s.createYara)
	h("PUT /api/yara-rules/{id}", auth.PermLibraryWrite, s.updateYara)
	h("DELETE /api/yara-rules/{id}", auth.PermLibraryWrite, s.deleteYara)
	h("POST /api/yara-rules/validate", auth.PermLibraryWrite, s.validateYara)
	h("GET /api/yara-ruleset", signedIn, s.yaraRuleset)
	h("GET /api/sigma-rules", signedIn, s.listSigma)
	h("POST /api/sigma-rules", auth.PermLibraryWrite, s.createSigma)
	h("GET /api/sigma-rules/export", auth.PermLibraryWrite, s.exportSigma)
	h("POST /api/sigma-rules/import", auth.PermLibraryWrite, s.importSigma)
	h("POST /api/sigma-rules/validate", auth.PermLibraryWrite, s.validateSigma)
	h("PUT /api/sigma-rules/{id}", auth.PermLibraryWrite, s.updateSigma)
	h("PATCH /api/sigma-rules/{id}", auth.PermLibraryWrite, s.toggleSigma)
	h("DELETE /api/sigma-rules/{id}", auth.PermLibraryWrite, s.deleteSigma)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("X-Frame-Options", "DENY")
		hd.Set("Referrer-Policy", "same-origin")
		hd.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

// spa serves the built frontend, falling back to index.html for client routes.
func (s *Server) spa() http.Handler {
	dir := s.Cfg.StaticDir
	fsrv := http.FileServer(http.Dir(dir))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := filepath.Join(dir, filepath.FromSlash(filepath.Clean("/"+r.URL.Path)))
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			if strings.HasPrefix(r.URL.Path, "/assets/") {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			}
			fsrv.ServeHTTP(w, r)
			return
		}
		index := filepath.Join(dir, "index.html")
		if _, err := os.Stat(index); err != nil {
			http.Error(w, "frontend non construit", http.StatusNotFound)
			return
		}
		w.Header().Set("Cache-Control", "no-cache")
		http.ServeFile(w, r, index)
	})
}
