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
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	A, R, V := auth.RoleAdmin, auth.RoleAnalyst, auth.RoleViewer
	h := func(pattern, role string, fn httpx.HandlerFunc) { mux.Handle(pattern, auth.Require(role, fn)) }

	mux.Handle("POST /api/auth/login", httpx.HandlerFunc(s.login))
	mux.Handle("POST /api/auth/logout", httpx.HandlerFunc(s.logout))
	h("GET /api/auth/me", V, s.me)
	h("POST /api/auth/password", V, s.changePassword)

	h("GET /api/users", A, s.listUsers)
	h("POST /api/users", A, s.createUser)
	h("PATCH /api/users/{id}", A, s.updateUser)
	h("DELETE /api/users/{id}", A, s.deleteUser)
	h("GET /api/audit", A, s.listAudit)

	h("GET /api/dashboard", V, s.dashboard)

	h("GET /api/cases", V, s.listCases)
	h("POST /api/cases", R, s.createCase)
	h("GET /api/cases/{id}", V, s.getCase)
	h("PATCH /api/cases/{id}", R, s.updateCase)
	h("DELETE /api/cases/{id}", A, s.deleteCase)
	h("GET /api/cases/{case}/timeline", V, s.caseTimeline)
	h("GET /api/cases/{case}/artifacts", V, s.caseArtifacts)
	h("GET /api/cases/{case}/findings", V, s.listFindings)
	h("GET /api/cases/{case}/findings/summary", V, s.findingsSummary)
	h("GET /api/cases/{case}/search", V, s.caseSearch)
	h("GET /api/cases/{case}/stack", V, s.stack)
	h("GET /api/cases/{case}/stack/fields", V, s.stackFields)
	h("GET /api/cases/{case}/report", V, s.caseReport)
	h("GET /api/cases/{case}/export", V, s.exportCase)
	h("GET /api/cases/{case}/audit", A, s.caseAudit)

	h("GET /api/deletions", R, s.listDeletions)
	h("POST /api/deletions/{id}/retry", R, s.retryDeletion)
	h("GET /api/deletions/{id}/report", R, s.deletionReport)
	h("POST /api/deletions-actions/erase-orphans", A, s.eraseOrphans)

	h("POST /api/findings/triage", R, s.triageFindings)
	h("GET /api/suppressions", V, s.listSuppressions)
	h("POST /api/suppressions", R, s.createSuppression)
	h("DELETE /api/suppressions/{id}", R, s.deleteSuppression)
	h("GET /api/users/directory", V, s.userDirectory)

	h("GET /api/iocs", V, s.listIOCs)
	h("POST /api/iocs", R, s.createIOC)
	h("POST /api/iocs/import", R, s.importIOCs)
	h("POST /api/iocs/hunt", R, s.huntIOCs)
	h("PATCH /api/iocs/{id}", R, s.updateIOC)
	h("DELETE /api/iocs/{id}", R, s.deleteIOC)

	h("GET /api/velociraptor/catalog", V, s.veloCatalog)
	h("POST /api/velociraptor/catalog/refresh", R, s.veloCatalogRefresh)
	h("GET /api/orc/profile", V, s.orcProfile)
	h("GET /api/uac/profiles", V, s.uacProfiles)

	h("GET /api/collectors", V, s.listCollectors)
	h("POST /api/collectors", R, s.createCollector)
	h("GET /api/collectors/{id}", V, s.getCollector)
	h("GET /api/collectors/{id}/download", R, s.downloadCollector)
	h("POST /api/collectors/{id}/rebuild", R, s.rebuildCollector)
	h("GET /api/collectors/{id}/velociraptor-export", R, s.exportCollectorVelociraptor)
	h("DELETE /api/collectors/{id}", R, s.deleteCollector)

	h("GET /api/collections", V, s.listCollections)
	h("POST /api/collections", R, s.uploadCollection)
	h("GET /api/collections/{id}", V, s.getCollection)
	h("PATCH /api/collections/{id}", R, s.updateCollection)
	h("DELETE /api/collections/{id}", R, s.deleteCollection)
	h("POST /api/collections/{id}/analyze", R, s.analyzeCollection)
	h("POST /api/collections/{id}/unlock", R, s.unlockCollection)
	h("GET /api/collections/{id}/runs/{run}", V, s.getRun)
	h("GET /api/collections/{id}/findings", V, s.listFindings)
	h("GET /api/collections/{id}/findings/summary", V, s.findingsSummary)
	h("GET /api/collections/{id}/timeline", V, s.timeline)
	h("GET /api/collections/{id}/artifacts", V, s.timelineArtifacts)
	h("GET /api/collections/{id}/files", V, s.listFiles)
	h("GET /api/collections/{id}/files/download", R, s.downloadFile)

	h("GET /api/collector-profiles", V, s.listProfiles)
	h("POST /api/collector-profiles", R, s.createProfile)
	h("GET /api/collector-profiles/export", R, s.exportProfiles)
	h("POST /api/collector-profiles/import", R, s.importProfiles)
	h("GET /api/collector-profiles/{id}/velociraptor-export", R, s.exportProfileVelociraptor)
	h("PUT /api/collector-profiles/{id}", R, s.updateProfile)
	h("DELETE /api/collector-profiles/{id}", R, s.deleteProfile)

	h("GET /api/encryption-keys", V, s.listKeys)
	h("POST /api/encryption-keys", A, s.createKey)
	h("PUT /api/encryption-keys/{id}/private-key", A, s.setKeyPrivate)
	h("DELETE /api/encryption-keys/{id}", A, s.deleteKey)

	h("GET /api/custom-artifacts", V, s.listArtifacts)
	h("POST /api/custom-artifacts", R, s.saveArtifact)
	h("PUT /api/custom-artifacts/{id}", R, s.saveArtifact)
	h("DELETE /api/custom-artifacts/{id}", R, s.deleteArtifact)

	h("GET /api/sources", V, s.listSources)
	h("POST /api/sources", A, s.createSource)
	h("PATCH /api/sources/{id}", A, s.patchSource)
	h("DELETE /api/sources/{id}", A, s.deleteSource)
	h("POST /api/sources/{id}/update", A, s.updateSource)
	h("POST /api/sources/{id}/check", A, s.checkSource)
	h("GET /api/sources/{id}/versions", V, s.sourceVersions)
	h("POST /api/sources/{id}/activate", A, s.activateSource)
	h("POST /api/sources-actions/update-all", A, s.updateAllSources)
	h("POST /api/sources-actions/check-all", A, s.checkAllSources)

	h("GET /api/settings", V, s.getSettings)
	h("PUT /api/settings", A, s.putSettings)
	h("GET /api/jobs", V, s.listJobs)

	h("GET /api/yara-rules", V, s.listYara)
	h("POST /api/yara-rules", R, s.createYara)
	h("PUT /api/yara-rules/{id}", R, s.updateYara)
	h("DELETE /api/yara-rules/{id}", R, s.deleteYara)
	h("POST /api/yara-rules/validate", R, s.validateYara)
	h("GET /api/yara-ruleset", V, s.yaraRuleset)
	h("GET /api/sigma-rules", V, s.listSigma)
	h("POST /api/sigma-rules", R, s.createSigma)
	h("GET /api/sigma-rules/export", R, s.exportSigma)
	h("POST /api/sigma-rules/import", R, s.importSigma)
	h("POST /api/sigma-rules/validate", R, s.validateSigma)
	h("PUT /api/sigma-rules/{id}", R, s.updateSigma)
	h("PATCH /api/sigma-rules/{id}", R, s.toggleSigma)
	h("DELETE /api/sigma-rules/{id}", R, s.deleteSigma)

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
