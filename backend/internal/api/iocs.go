package api

import (
	"context"
	"encoding/csv"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/hbriffaux/dfir-orc/backend/internal/analysis"
	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/cti"
	"github.com/hbriffaux/dfir-orc/backend/internal/httpx"
)

// IOC library (ADR 0011). Every change re-runs the IOC engine on the
// collections it applies to.

type iocRow struct {
	ID          int64      `json:"id"`
	CaseID      *int64     `json:"case_id"`
	CaseName    string     `json:"case_name"`
	Type        string     `json:"type"`
	Value       string     `json:"value"`
	Description string     `json:"description"`
	Severity    string     `json:"severity"`
	Source      string     `json:"source"`
	Enabled     bool       `json:"enabled"`
	CreatedBy   string     `json:"created_by"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	Matches     int        `json:"matches"`
	Hosts       int        `json:"hosts"`
	LastSeen    *time.Time `json:"last_seen"`
}

// maxIOCImport bounds the IOCs added by one import.
const maxIOCImport = 10000

var validSeverities = map[string]bool{"critical": true, "high": true, "medium": true, "low": true, "informational": true}

func validIOCType(t string) bool {
	for _, x := range analysis.IOCTypes {
		if x == t {
			return true
		}
	}
	return false
}

func (s *Server) listIOCs(w http.ResponseWriter, r *http.Request) error {
	q := `SELECT i.id, i.case_id, COALESCE(c.name,''), i.type, i.value, i.description, i.severity, i.source, i.enabled,
		COALESCE(u.username,''), i.created_at, i.updated_at, COALESCE(m.n,0), COALESCE(m.hosts,0), m.last
		FROM iocs i LEFT JOIN cases c ON c.id=i.case_id LEFT JOIN users u ON u.id=i.created_by
		LEFT JOIN (SELECT rule_id, count(*) n, count(DISTINCT collection_id) hosts, max(ts) last FROM findings
			WHERE engine='ioc' GROUP BY rule_id) m ON m.rule_id = 'ioc:' || i.id`
	args := []any{}
	switch v := r.URL.Query().Get("case_id"); v {
	case "":
	case "global":
		q += ` WHERE i.case_id IS NULL`
	default:
		// IOCs hunted in a case: its own and the global ones.
		q += ` WHERE i.case_id IS NULL OR i.case_id=$1`
		args = append(args, v)
	}
	rows, err := s.DB.Query(r.Context(), q+` ORDER BY COALESCE(m.n,0) > 0 DESC, i.id DESC`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []iocRow{}
	for rows.Next() {
		var x iocRow
		if err := rows.Scan(&x.ID, &x.CaseID, &x.CaseName, &x.Type, &x.Value, &x.Description, &x.Severity, &x.Source, &x.Enabled,
			&x.CreatedBy, &x.CreatedAt, &x.UpdatedAt, &x.Matches, &x.Hosts, &x.LastSeen); err != nil {
			return err
		}
		out = append(out, x)
	}
	httpx.JSON(w, http.StatusOK, out)
	return rows.Err()
}

type iocInput struct {
	CaseID      *int64 `json:"case_id"`
	Type        string `json:"type"`
	Value       string `json:"value"`
	Description string `json:"description"`
	Severity    string `json:"severity"`
	Source      string `json:"source"`
}

// prepare validates and normalizes an IOC; type "" or "auto" is guessed.
func (in *iocInput) prepare() error {
	in.Value = analysis.Refang(in.Value)
	if in.Type == "" || in.Type == "auto" {
		in.Type = analysis.GuessIOCType(in.Value)
	}
	if !validIOCType(in.Type) {
		return httpx.Errorf(http.StatusBadRequest, "type d'IOC inconnu")
	}
	v, err := analysis.NormalizeIOC(in.Type, in.Value)
	if err != nil {
		return httpx.Errorf(http.StatusBadRequest, err.Error())
	}
	in.Value = v
	if in.Severity == "" {
		in.Severity = "high"
	}
	if !validSeverities[in.Severity] {
		return httpx.Errorf(http.StatusBadRequest, "sévérité invalide")
	}
	in.Description, in.Source = strings.TrimSpace(in.Description), strings.TrimSpace(in.Source)
	if in.CaseID != nil && *in.CaseID <= 0 {
		in.CaseID = nil
	}
	return nil
}

// checkIOCScope: a global IOC hits every collection, admins only.
func checkIOCScope(r *http.Request, caseID *int64) error {
	if caseID == nil && !auth.FromContext(r.Context()).Can(auth.RoleAdmin) {
		return httpx.Errorf(http.StatusForbidden, "un IOC global (tous dossiers) est réservé aux administrateurs ; rattachez-le à un dossier")
	}
	return nil
}

func isUniqueViolation(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23505"
}

func (s *Server) createIOC(w http.ResponseWriter, r *http.Request) error {
	var in iocInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if err := in.prepare(); err != nil {
		return err
	}
	if err := checkIOCScope(r, in.CaseID); err != nil {
		return err
	}
	var id int64
	err := s.DB.QueryRow(r.Context(), `INSERT INTO iocs (case_id, type, value, description, severity, source, created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id`, in.CaseID, in.Type, in.Value, in.Description, in.Severity, in.Source,
		auth.FromContext(r.Context()).ID).Scan(&id)
	if isUniqueViolation(err) {
		return httpx.Errorf(http.StatusConflict, "cet IOC existe déjà dans ce périmètre")
	}
	if err != nil {
		return err
	}
	auth.Audit(r.Context(), s.DB, "ioc.create", in.Type+" "+in.Value, map[string]any{"id": id, "case_id": in.CaseID})
	s.huntAfterIOCChange(r.Context(), in.CaseID)
	httpx.JSON(w, http.StatusCreated, map[string]any{"id": id, "type": in.Type, "value": in.Value})
	return nil
}

// importIOCs adds many IOCs from pasted text or CSV. Accepted lines:
//
//	value
//	type,value[,description]
//
// Blank lines and lines starting with # are ignored; existing IOCs are skipped.
// A JSON text is read as a MISP event or a STIX bundle instead (ADR 0016).
func (s *Server) importIOCs(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		CaseID   *int64 `json:"case_id"`
		Text     string `json:"text"`
		Severity string `json:"severity"`
		Source   string `json:"source"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if in.CaseID != nil && *in.CaseID <= 0 {
		in.CaseID = nil
	}
	if err := checkIOCScope(r, in.CaseID); err != nil {
		return err
	}
	type lineErr struct {
		Line  int    `json:"line,omitempty"`
		Ref   string `json:"ref,omitempty"`
		Value string `json:"value"`
		Error string `json:"error"`
	}
	var added, existing int
	errs := []lineErr{}
	uid := auth.FromContext(r.Context()).ID
	// insert adds one IOC; false stops the import at the limit.
	insert := func(le lineErr, it iocInput) bool {
		if err := it.prepare(); err != nil {
			le.Value, le.Error = it.Value, err.Error()
			errs = append(errs, le)
			return true
		}
		tag, err := s.DB.Exec(r.Context(), `INSERT INTO iocs (case_id, type, value, description, severity, source, created_by)
			VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING`, it.CaseID, it.Type, it.Value, it.Description, it.Severity, it.Source, uid)
		if err != nil {
			le.Value, le.Error = it.Value, err.Error()
			errs = append(errs, le)
			return true
		}
		if tag.RowsAffected() == 0 {
			existing++
		} else {
			added++
		}
		if added+existing >= maxIOCImport {
			errs = append(errs, lineErr{Error: "import limité à 10 000 IOC"})
			return false
		}
		return true
	}

	format := "text"
	var skipped map[string]int
	if cti.LooksLikeJSON(in.Text) {
		// MISP event or STIX bundle (ADR 0016).
		p, err := cti.Parse([]byte(in.Text))
		if err != nil {
			return httpx.Errorf(http.StatusBadRequest, "document JSON non reconnu : "+err.Error())
		}
		format, skipped = p.Format, p.Skipped
		source := in.Source
		if source == "" {
			source = strings.ToUpper(p.Format)
			if p.Title != "" {
				source += " : " + p.Title
			}
		}
		for _, c := range p.Candidates {
			it := iocInput{CaseID: in.CaseID, Type: c.Type, Value: c.Value, Description: c.Description, Severity: in.Severity, Source: source}
			if !insert(lineErr{Ref: c.Ref}, it) {
				break
			}
		}
	} else {
		cr := csv.NewReader(strings.NewReader(in.Text))
		cr.FieldsPerRecord = -1
		cr.LazyQuotes = true
		cr.Comment = '#'
		cr.TrimLeadingSpace = true
		for line := 1; ; line++ {
			rec, err := cr.Read()
			if err == io.EOF {
				break
			}
			if err != nil {
				errs = append(errs, lineErr{Line: line, Error: err.Error()})
				continue
			}
			if len(rec) == 0 || strings.TrimSpace(strings.Join(rec, "")) == "" {
				continue
			}
			it := iocInput{CaseID: in.CaseID, Severity: in.Severity, Source: in.Source}
			if len(rec) >= 2 && (validIOCType(strings.ToLower(strings.TrimSpace(rec[0]))) || strings.EqualFold(strings.TrimSpace(rec[0]), "auto")) {
				it.Type, it.Value = strings.ToLower(strings.TrimSpace(rec[0])), rec[1]
				if len(rec) >= 3 {
					it.Description = rec[2]
				}
			} else if len(rec) >= 2 && strings.EqualFold(strings.TrimSpace(rec[0]), "type") {
				continue // header
			} else {
				it.Value = rec[0]
				if len(rec) >= 2 {
					it.Description = rec[1]
				}
			}
			if !insert(lineErr{Line: line}, it) {
				break
			}
		}
	}
	auth.Audit(r.Context(), s.DB, "ioc.import", "", map[string]any{"case_id": in.CaseID, "format": format, "added": added, "existing": existing, "errors": len(errs)})
	if added > 0 {
		s.huntAfterIOCChange(r.Context(), in.CaseID)
	}
	if skipped == nil {
		skipped = map[string]int{}
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"format": format, "added": added, "existing": existing, "errors": errs, "skipped": skipped})
	return nil
}

func (s *Server) updateIOC(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		Description *string `json:"description"`
		Severity    *string `json:"severity"`
		Source      *string `json:"source"`
		Enabled     *bool   `json:"enabled"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if in.Severity != nil && !validSeverities[*in.Severity] {
		return httpx.Errorf(http.StatusBadRequest, "sévérité invalide")
	}
	var caseID *int64
	if err := s.DB.QueryRow(r.Context(), `SELECT case_id FROM iocs WHERE id=$1`, id).Scan(&caseID); err != nil {
		return err
	}
	if err := checkIOCScope(r, caseID); err != nil {
		return err
	}
	if _, err := s.DB.Exec(r.Context(), `UPDATE iocs SET description=COALESCE($2,description), severity=COALESCE($3,severity),
		source=COALESCE($4,source), enabled=COALESCE($5,enabled), updated_at=now() WHERE id=$1`,
		id, in.Description, in.Severity, in.Source, in.Enabled); err != nil {
		return err
	}
	auth.Audit(r.Context(), s.DB, "ioc.update", "", map[string]any{"id": id, "enabled": in.Enabled, "severity": in.Severity})
	if in.Severity != nil || in.Enabled != nil {
		s.huntAfterIOCChange(r.Context(), caseID)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) deleteIOC(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		return err
	}
	var caseID *int64
	var label string
	if err := s.DB.QueryRow(r.Context(), `SELECT case_id, type || ' ' || value FROM iocs WHERE id=$1`, id).Scan(&caseID, &label); err != nil {
		return err
	}
	if err := checkIOCScope(r, caseID); err != nil {
		return err
	}
	if _, err := s.DB.Exec(r.Context(), `DELETE FROM iocs WHERE id=$1`, id); err != nil {
		return err
	}
	auth.Audit(r.Context(), s.DB, "ioc.delete", label, map[string]any{"id": id})
	s.huntAfterIOCChange(r.Context(), caseID)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// huntIOCs re-runs the IOC engine on demand (case_id empty = everywhere).
func (s *Server) huntIOCs(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		CaseID *int64 `json:"case_id"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if in.CaseID != nil && *in.CaseID <= 0 {
		in.CaseID = nil
	}
	if err := checkIOCScope(r, in.CaseID); err != nil {
		return err
	}
	n, err := s.Analysis.HuntIOCs(r.Context(), in.CaseID)
	if err != nil {
		return err
	}
	auth.Audit(r.Context(), s.DB, "ioc.hunt", "", map[string]any{"case_id": in.CaseID, "collections": n})
	httpx.JSON(w, http.StatusAccepted, map[string]any{"collections": n})
	return nil
}

func (s *Server) huntAfterIOCChange(ctx context.Context, caseID *int64) {
	if _, err := s.Analysis.HuntIOCs(context.WithoutCancel(ctx), caseID); err != nil {
		slog.Error("IOC hunt", "err", err)
	}
}
