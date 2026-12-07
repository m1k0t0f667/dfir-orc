package api

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/cti"
	"github.com/hbriffaux/dfir-orc/backend/internal/httpx"
)

// exportCase downloads the indicators of a case as a MISP event or a STIX 2.1
// bundle (ADR 0016):
//
//	GET /api/cases/{case}/export?format=misp|stix&tlp=amber&scope=all|seen&users=1
//
// scope=seen keeps the indicators that matched in the case; user accounts are
// left out unless users=1, since they often name employees.
func (s *Server) exportCase(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.PathID(r, "case")
	if err != nil {
		return err
	}
	q := r.URL.Query()
	format := q.Get("format")
	if format != "misp" && format != "stix" {
		return httpx.Errorf(http.StatusBadRequest, "format invalide (misp ou stix)")
	}
	tlp := strings.ToLower(q.Get("tlp"))
	if tlp == "" {
		tlp = "amber"
	}
	if tlp == "white" {
		tlp = "clear"
	}
	if !cti.ValidTLP(tlp) {
		return httpx.Errorf(http.StatusBadRequest, "TLP invalide (clear, green, amber, amber+strict, red)")
	}
	scope := q.Get("scope")
	if scope == "" {
		scope = "all"
	}
	if scope != "all" && scope != "seen" {
		return httpx.Errorf(http.StatusBadRequest, "scope invalide (all ou seen)")
	}
	ctx := r.Context()
	e, err := s.loadExport(ctx, id, scope == "seen", q.Get("users") == "1")
	if err != nil {
		return err
	}
	e.TLP = tlp

	var body []byte
	skipped := 0
	if format == "misp" {
		body, err = cti.MISP(e)
	} else {
		body, skipped, err = cti.STIX(e)
	}
	if err != nil {
		return err
	}
	auth.Audit(ctx, s.DB, "case.export", e.CaseName, map[string]any{
		"id": id, "format": format, "tlp": tlp, "scope": scope, "indicators": len(e.Indicators), "skipped": skipped,
	})
	name := fmt.Sprintf("ioc-%s-%s-%s.json", slug(e.CaseName), format, e.Generated.Format("20060102"))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename=%q`, name))
	w.Header().Set("X-Exported-Indicators", fmt.Sprint(len(e.Indicators)-skipped))
	w.Header().Set("X-Skipped-Indicators", fmt.Sprint(skipped))
	_, err = w.Write(body)
	return err
}

// loadExport reads the enabled IOCs of a case, plus the platform-wide ones
// that matched in it. Hits ignore findings triaged as false positive, benign
// or suppressed.
func (s *Server) loadExport(ctx context.Context, caseID int64, seenOnly, users bool) (*cti.Export, error) {
	e := &cti.Export{CaseID: caseID, Generated: time.Now().UTC()}
	if err := s.DB.QueryRow(ctx, `SELECT name, status, created_at FROM cases WHERE id=$1`, caseID).
		Scan(&e.CaseName, &e.CaseStatus, &e.Created); err != nil {
		return nil, err
	}
	rows, err := s.DB.Query(ctx, `SELECT i.type, i.value, i.description, i.severity, i.source, COALESCE(h.n, 0), i.created_at, i.updated_at
		FROM iocs i
		LEFT JOIN (SELECT rule_id, count(*) AS n FROM findings_triaged
			WHERE case_id=$1 AND engine='ioc' AND triage_status NOT IN ('false_positive','benign','suppressed')
			GROUP BY rule_id) h ON h.rule_id = 'ioc:' || i.id
		WHERE i.enabled AND (i.case_id=$1 OR (i.case_id IS NULL AND h.n > 0))
			AND ($2 = false OR h.n > 0) AND ($3 OR i.type <> 'user')
		ORDER BY i.type, i.value`, caseID, seenOnly, users)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var i cti.Indicator
		if err := rows.Scan(&i.Type, &i.Value, &i.Description, &i.Severity, &i.Source, &i.Hits, &i.Created, &i.Updated); err != nil {
			return nil, err
		}
		e.Indicators = append(e.Indicators, i)
	}
	return e, rows.Err()
}
