package api

import (
	"net/http"
	"strings"
	"time"

	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/httpx"
)

type caseRow struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Status      string    `json:"status"`
	CreatedBy   string    `json:"created_by"`
	CreatedAt   time.Time `json:"created_at"`
	Collections int       `json:"collections"`
	Collectors  int       `json:"collectors"`
	Critical    int       `json:"critical"`
	High        int       `json:"high"`
}

const caseSelect = `SELECT c.id, c.name, c.description, c.status, COALESCE(u.username,''), c.created_at,
	(SELECT count(*) FROM collections x WHERE x.case_id=c.id),
	(SELECT count(*) FROM collectors x WHERE x.case_id=c.id),
	(SELECT count(*) FROM findings_triaged f WHERE f.case_id=c.id AND f.severity='critical' AND ` + openFindingsSQL + `),
	(SELECT count(*) FROM findings_triaged f WHERE f.case_id=c.id AND f.severity='high' AND ` + openFindingsSQL + `)
	FROM cases c LEFT JOIN users u ON u.id=c.created_by`

func scanCase(sc interface{ Scan(...any) error }) (caseRow, error) {
	var c caseRow
	err := sc.Scan(&c.ID, &c.Name, &c.Description, &c.Status, &c.CreatedBy, &c.CreatedAt, &c.Collections, &c.Collectors, &c.Critical, &c.High)
	return c, err
}

func (s *Server) listCases(w http.ResponseWriter, r *http.Request) error {
	rows, err := s.DB.Query(r.Context(), caseSelect+` ORDER BY c.status, c.created_at DESC`)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []caseRow{}
	for rows.Next() {
		c, err := scanCase(rows)
		if err != nil {
			return err
		}
		out = append(out, c)
	}
	httpx.JSON(w, http.StatusOK, out)
	return rows.Err()
}

func (s *Server) getCase(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		return err
	}
	c, err := scanCase(s.DB.QueryRow(r.Context(), caseSelect+` WHERE c.id=$1`, id))
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusOK, c)
	return nil
}

func (s *Server) createCase(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		return httpx.Errorf(http.StatusBadRequest, "nom requis")
	}
	var id int64
	if err := s.DB.QueryRow(r.Context(), `INSERT INTO cases (name, description, created_by) VALUES ($1,$2,$3) RETURNING id`,
		in.Name, in.Description, auth.FromContext(r.Context()).ID).Scan(&id); err != nil {
		return err
	}
	auth.Audit(r.Context(), s.DB, "case.create", in.Name, nil)
	c, err := scanCase(s.DB.QueryRow(r.Context(), caseSelect+` WHERE c.id=$1`, id))
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusCreated, c)
	return nil
}

func (s *Server) updateCase(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		Name        *string `json:"name"`
		Description *string `json:"description"`
		Status      *string `json:"status"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if in.Status != nil && *in.Status != "open" && *in.Status != "closed" {
		return httpx.Errorf(http.StatusBadRequest, "statut invalide")
	}
	if _, err := s.DB.Exec(r.Context(), `UPDATE cases SET name=COALESCE($2,name), description=COALESCE($3,description),
		status=COALESCE($4,status) WHERE id=$1`, id, in.Name, in.Description, in.Status); err != nil {
		return err
	}
	return s.getCase(w, r)
}

func (s *Server) deleteCase(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		return err
	}
	if _, err := s.DB.Exec(r.Context(), `DELETE FROM cases WHERE id=$1`, id); err != nil {
		return err
	}
	auth.Audit(r.Context(), s.DB, "case.delete", "", map[string]any{"id": id})
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	out := map[string]any{}
	var cases, collections, collectors, runningJobs int
	_ = s.DB.QueryRow(ctx, `SELECT (SELECT count(*) FROM cases WHERE status='open'), (SELECT count(*) FROM collections),
		(SELECT count(*) FROM collectors), (SELECT count(*) FROM jobs WHERE status IN ('queued','running'))`).
		Scan(&cases, &collections, &collectors, &runningJobs)
	out["open_cases"], out["collections"], out["collectors"], out["active_jobs"] = cases, collections, collectors, runningJobs

	sev := map[string]int{}
	rows, err := s.DB.Query(ctx, `SELECT severity, count(*) FROM findings_triaged WHERE `+openFindingsSQL+` GROUP BY severity`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var k string
		var n int
		if rows.Scan(&k, &n) == nil {
			sev[k] = n
		}
	}
	rows.Close()
	out["severities"] = sev

	type hit struct {
		CollectionID int64  `json:"collection_id"`
		Collection   string `json:"collection"`
		Hostname     string `json:"hostname"`
		Rule         string `json:"rule"`
		Engine       string `json:"engine"`
		Severity     string `json:"severity"`
		Count        int    `json:"count"`
	}
	top := []hit{}
	rows, err = s.DB.Query(ctx, `SELECT f.collection_id, c.name, c.hostname, f.rule_title, f.engine, f.severity, count(*)
		FROM findings_triaged f JOIN collections c ON c.id=f.collection_id WHERE f.severity IN ('critical','high') AND `+openFindingsSQL+`
		GROUP BY 1,2,3,4,5,6 ORDER BY CASE f.severity WHEN 'critical' THEN 0 ELSE 1 END, count(*) DESC LIMIT 12`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var h hit
		if rows.Scan(&h.CollectionID, &h.Collection, &h.Hostname, &h.Rule, &h.Engine, &h.Severity, &h.Count) == nil {
			top = append(top, h)
		}
	}
	rows.Close()
	out["top_findings"] = top

	srcs, err := s.Reg.List(ctx)
	if err != nil {
		return err
	}
	updates, errs, missing := 0, 0, 0
	for _, src := range srcs {
		if !src.Enabled {
			continue
		}
		if src.UpdateAvailable() {
			updates++
		}
		if src.LastError != "" {
			errs++
		}
		if src.CurrentVersion == "" {
			missing++
		}
	}
	out["sources"] = map[string]int{"total": len(srcs), "updates_available": updates, "errors": errs, "not_installed": missing}
	st, _ := s.Settings.Get(ctx)
	out["last_auto_update"] = st.LastAutoUpdate
	httpx.JSON(w, http.StatusOK, out)
	return nil
}
