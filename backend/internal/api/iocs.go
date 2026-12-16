package api

import (
	"context"
	"encoding/csv"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/hbriffaux/dfir-orc/backend/internal/analysis"
	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/cases"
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

// listIOCs returns the IOCs of the platform (case_id=global), those hunted in
// a case (its own and the platform ones), or everything. Matches are counted
// in the cases concerned.
func (s *Server) listIOCs(w http.ResponseWriter, r *http.Request) error {
	ctx, caseID := r.Context(), r.URL.Query().Get("case_id")
	globalOnly := caseID == "global"
	if globalOnly {
		caseID = ""
	}
	found, err := gather(ctx, s.Cases, caseID, func(ctx context.Context, c *cases.Case) ([]iocRow, error) {
		rows, err := c.DB.Query(ctx, `SELECT i.id, i.shared, i.type, i.value, i.description, i.severity, i.source, i.enabled,
			COALESCE(u.username,''), i.created_at, i.updated_at, COALESCE(m.n,0), COALESCE(m.hosts,0), m.last
			FROM iocs i LEFT JOIN people u ON u.id=i.created_by
			LEFT JOIN (SELECT rule_id, count(*) n, count(DISTINCT collection_id) hosts, max(ts) last FROM findings
				WHERE engine='ioc' GROUP BY rule_id) m ON m.rule_id = 'ioc:' || i.id
			WHERE NOT i.shared AND NOT $1 OR i.shared AND m.n > 0`, globalOnly)
		if err != nil {
			return nil, err
		}
		return pgx.CollectRows(rows, func(row pgx.CollectableRow) (iocRow, error) {
			var x iocRow
			var shared bool
			err := row.Scan(&x.ID, &shared, &x.Type, &x.Value, &x.Description, &x.Severity, &x.Source, &x.Enabled,
				&x.CreatedBy, &x.CreatedAt, &x.UpdatedAt, &x.Matches, &x.Hosts, &x.LastSeen)
			if !shared {
				x.CaseID, x.CaseName = &c.ID, c.Name
			}
			return x, err
		})
	})
	if err != nil {
		return err
	}
	// Platform IOCs come from the control database: each case has a copy.
	seen, out := map[int64]iocRow{}, []iocRow{}
	for _, x := range found {
		if x.CaseID != nil {
			out = append(out, x)
			continue
		}
		t := seen[x.ID]
		t.Matches, t.Hosts = t.Matches+x.Matches, t.Hosts+x.Hosts
		if x.LastSeen != nil && (t.LastSeen == nil || x.LastSeen.After(*t.LastSeen)) {
			t.LastSeen = x.LastSeen
		}
		seen[x.ID] = t
	}
	rows, err := s.DB.Query(ctx, `SELECT i.id, i.type, i.value, i.description, i.severity, i.source, i.enabled,
		COALESCE(u.username,''), i.created_at, i.updated_at FROM iocs i LEFT JOIN users u ON u.id=i.created_by`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var x iocRow
		if err := rows.Scan(&x.ID, &x.Type, &x.Value, &x.Description, &x.Severity, &x.Source, &x.Enabled,
			&x.CreatedBy, &x.CreatedAt, &x.UpdatedAt); err != nil {
			return err
		}
		t := seen[x.ID]
		x.Matches, x.Hosts, x.LastSeen = t.Matches, t.Hosts, t.LastSeen
		out = append(out, x)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	sort.Slice(out, func(i, j int) bool {
		if a, b := out[i].Matches > 0, out[j].Matches > 0; a != b {
			return a
		}
		return out[i].ID > out[j].ID
	})
	httpx.JSON(w, http.StatusOK, out)
	return nil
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
	} else if t := analysis.CanonicalIOCType(in.Type); t != "" {
		in.Type = t
	} else {
		return httpx.Errorf(http.StatusBadRequest, "type d'IOC inconnu")
	}
	v, err := analysis.NormalizeIOC(in.Type, in.Value)
	if err != nil {
		return httpx.Errorf(http.StatusBadRequest, err.Error())
	}
	// Checked here: one refused row would cancel a whole import.
	if utf8.RuneCountInString(v) < 3 || !utf8.ValidString(v+in.Description+in.Source) || strings.ContainsRune(v+in.Description+in.Source, 0) {
		return httpx.Errorf(http.StatusBadRequest, "valeur invalide (3 caractères minimum)")
	}
	in.Value = v
	if in.Severity == "" {
		in.Severity = "high"
	}
	if !validSeverities[in.Severity] {
		return httpx.Errorf(http.StatusBadRequest, "sévérité invalide")
	}
	in.Description, in.Source = strings.TrimSpace(in.Description), strings.TrimSpace(in.Source)
	return nil
}

// iocScope opens the case an IOC is added to; nil for a global IOC, which
// hits every collection: admins only.
func (s *Server) iocScope(r *http.Request, caseID *int64) (*cases.Case, error) {
	if caseID != nil && *caseID > 0 {
		return s.Cases.Open(r.Context(), *caseID)
	}
	return nil, checkIOCScope(r, nil)
}

func checkIOCScope(r *http.Request, c *cases.Case) error {
	if c == nil && !auth.FromContext(r.Context()).Can(auth.PermGlobalWrite) {
		return httpx.Errorf(http.StatusForbidden, "un IOC global (tous dossiers) est réservé aux administrateurs ; rattachez-le à un dossier")
	}
	return nil
}

// auditIOC records an action on the IOCs of a case, or of the platform.
func (s *Server) auditIOC(ctx context.Context, c *cases.Case, action, target string, details map[string]any) {
	if c != nil {
		s.Cases.Audit(ctx, c, action, target, details)
	} else {
		auth.Audit(ctx, s.DB, action, target, details)
	}
}

// addIOCs inserts prepared IOCs and returns their numbers. Nothing is written
// when one of them already exists.
func (s *Server) addIOCs(ctx context.Context, c *cases.Case, list []iocInput) ([]int64, error) {
	uid := auth.FromContext(ctx).ID
	db := s.DB
	var ids []int64
	var err error
	if c != nil {
		db = c.DB
		ids, err = s.Cases.NewItems(ctx, cases.IOC, c.ID, len(list))
	} else {
		var rows pgx.Rows
		if rows, err = db.Query(ctx, `SELECT nextval('iocs_id_seq') FROM generate_series(1, $1::int)`, len(list)); err == nil {
			ids, err = pgx.CollectRows(rows, pgx.RowTo[int64])
		}
	}
	if err != nil {
		return nil, err
	}
	_, err = db.CopyFrom(ctx, pgx.Identifier{"iocs"}, []string{"id", "type", "value", "description", "severity", "source", "created_by"},
		pgx.CopyFromSlice(len(list), func(i int) ([]any, error) {
			x := list[i]
			return []any{ids[i], x.Type, x.Value, x.Description, x.Severity, x.Source, uid}, nil
		}))
	if err != nil && c != nil {
		_ = s.Cases.DropItems(ctx, cases.IOC, ids...)
	}
	return ids, err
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
	c, err := s.iocScope(r, in.CaseID)
	if err != nil {
		return err
	}
	ids, err := s.addIOCs(r.Context(), c, []iocInput{in})
	if isUniqueViolation(err) {
		return httpx.Errorf(http.StatusConflict, "cet IOC existe déjà dans ce périmètre")
	}
	if err != nil {
		return err
	}
	s.auditIOC(r.Context(), c, "ioc.create", in.Type+" "+in.Value, map[string]any{"id": ids[0]})
	s.huntAfterIOCChange(r.Context(), c)
	httpx.JSON(w, http.StatusCreated, map[string]any{"id": ids[0], "type": in.Type, "value": in.Value})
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
	scope, err := s.iocScope(r, in.CaseID)
	if err != nil {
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
	known := map[string]bool{}
	var list []iocInput
	ctx, db, mine := r.Context(), s.DB, `SELECT type, value FROM iocs`
	if scope != nil {
		db, mine = scope.DB, mine+` WHERE NOT shared`
	}
	rows, err := db.Query(ctx, mine)
	if err != nil {
		return err
	}
	var typ, val string
	if _, err := pgx.ForEachRow(rows, []any{&typ, &val}, func() error { known[typ+" "+val] = true; return nil }); err != nil {
		return err
	}
	// insert keeps one IOC; false stops the import at the limit.
	insert := func(le lineErr, it iocInput) bool {
		if err := it.prepare(); err != nil {
			le.Value, le.Error = it.Value, err.Error()
			errs = append(errs, le)
			return true
		}
		if key := it.Type + " " + it.Value; known[key] {
			existing++
		} else {
			known[key] = true
			list = append(list, it)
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
			it := iocInput{Type: c.Type, Value: c.Value, Description: c.Description, Severity: in.Severity, Source: source}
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
			it := iocInput{Severity: in.Severity, Source: in.Source}
			if len(rec) >= 2 && (analysis.CanonicalIOCType(rec[0]) != "" || strings.EqualFold(strings.TrimSpace(rec[0]), "auto")) {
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
	if added > 0 {
		if _, err := s.addIOCs(ctx, scope, list); isUniqueViolation(err) {
			return httpx.Errorf(http.StatusConflict, "un autre import vient d'ajouter les mêmes IOC : recommencez")
		} else if err != nil {
			return err
		}
	}
	s.auditIOC(ctx, scope, "ioc.import", "", map[string]any{"format": format, "added": added, "existing": existing, "errors": len(errs)})
	if added > 0 {
		s.huntAfterIOCChange(ctx, scope)
	}
	if skipped == nil {
		skipped = map[string]int{}
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"format": format, "added": added, "existing": existing, "errors": errs, "skipped": skipped})
	return nil
}

func (s *Server) updateIOC(w http.ResponseWriter, r *http.Request) error {
	c, db, id, err := s.sharedItem(r, cases.IOC)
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
	if err := checkIOCScope(r, c); err != nil {
		return err
	}
	tag, err := db.Exec(r.Context(), `UPDATE iocs SET description=COALESCE($2,description), severity=COALESCE($3,severity),
		source=COALESCE($4,source), enabled=COALESCE($5,enabled), updated_at=now() WHERE id=$1`,
		id, in.Description, in.Severity, in.Source, in.Enabled)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return httpx.ErrNotFound
	}
	s.auditIOC(r.Context(), c, "ioc.update", "", map[string]any{"id": id, "enabled": in.Enabled, "severity": in.Severity})
	if in.Severity != nil || in.Enabled != nil {
		s.huntAfterIOCChange(r.Context(), c)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) deleteIOC(w http.ResponseWriter, r *http.Request) error {
	c, db, id, err := s.sharedItem(r, cases.IOC)
	if err != nil {
		return err
	}
	if err := checkIOCScope(r, c); err != nil {
		return err
	}
	var label string
	if err := db.QueryRow(r.Context(), `DELETE FROM iocs WHERE id=$1 RETURNING type || ' ' || value`, id).Scan(&label); err != nil {
		return err
	}
	if c != nil {
		if err := s.Cases.DropItems(r.Context(), cases.IOC, id); err != nil {
			return err
		}
	}
	s.auditIOC(r.Context(), c, "ioc.delete", label, map[string]any{"id": id})
	s.huntAfterIOCChange(r.Context(), c)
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
	c, err := s.iocScope(r, in.CaseID)
	if err != nil {
		return err
	}
	n, err := s.Analysis.HuntIOCs(r.Context(), c)
	if err != nil {
		return err
	}
	s.auditIOC(r.Context(), c, "ioc.hunt", "", map[string]any{"collections": n})
	httpx.JSON(w, http.StatusAccepted, map[string]any{"collections": n})
	return nil
}

func (s *Server) huntAfterIOCChange(ctx context.Context, c *cases.Case) {
	if _, err := s.Analysis.HuntIOCs(context.WithoutCancel(ctx), c); err != nil {
		slog.Error("IOC hunt", "err", err)
	}
}
