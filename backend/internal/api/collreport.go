package api

import (
	"encoding/json"
	"net/http"

	"github.com/hbriffaux/dfir-orc/backend/internal/analysis"
	"github.com/hbriffaux/dfir-orc/backend/internal/cases"
	"github.com/hbriffaux/dfir-orc/backend/internal/collreport"
	"github.com/hbriffaux/dfir-orc/backend/internal/httpx"
)

// collectionReport tells, for each command or artifact the collector ran,
// whether it collected something, found nothing or failed (ADR 0029). It
// is read from the extracted files on each request, so it follows the
// unlocking of protected archives.
func (s *Server) collectionReport(w http.ResponseWriter, r *http.Request) error {
	c, id, err := s.pathItem(r, cases.Collection)
	if err != nil {
		return err
	}
	var status, format string
	var metaRaw []byte
	if err := c.DB.QueryRow(r.Context(), `SELECT status, format, meta FROM collections WHERE id=$1`, id).Scan(&status, &format, &metaRaw); err != nil {
		return err
	}
	if status != "ready" {
		return httpx.Errorf(http.StatusConflict, "la collecte n'est pas prête")
	}
	meta := map[string]any{}
	_ = json.Unmarshal(metaRaw, &meta)
	rep, err := collreport.Build(c.FilesDir(id), format, analysis.ProtectedArchives(meta))
	if err != nil {
		return err
	}
	if rep == nil {
		rep = &collreport.Report{Format: format, Totals: []collreport.Total{}, Groups: []collreport.Group{}, Notes: []string{}, Sources: []string{}}
	}
	if rep.Totals == nil {
		rep.Totals = []collreport.Total{}
	}
	if rep.Groups == nil {
		rep.Groups = []collreport.Group{}
	}
	httpx.JSON(w, http.StatusOK, rep)
	return nil
}
