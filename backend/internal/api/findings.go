package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/hbriffaux/dfir-orc/backend/internal/analysis"
	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/httpx"
)

// Triage statuses (ADR 0010). "suppressed" is only ever computed.
var (
	triageStatuses = map[string]bool{"new": true, "in_progress": true, "true_positive": true, "false_positive": true, "benign": true}
	openStatuses   = []string{"new", "in_progress", "true_positive"}
)

// openFindingsSQL restricts a findings_triaged query to findings still open.
const openFindingsSQL = `triage_status IN ('new','in_progress','true_positive')`

type findingRow struct {
	ID              int64           `json:"id"`
	CollectionID    int64           `json:"collection_id"`
	CollectionName  string          `json:"collection_name"`
	CollectionHost  string          `json:"collection_host"`
	Engine          string          `json:"engine"`
	TS              *time.Time      `json:"ts"`
	Severity        string          `json:"severity"`
	RuleTitle       string          `json:"rule_title"`
	RuleID          string          `json:"rule_id"`
	Host            string          `json:"host"`
	Target          string          `json:"target"`
	Data            json.RawMessage `json:"data"`
	Fingerprint     string          `json:"fingerprint"`
	TriageStatus    string          `json:"triage_status"`
	TriageNote      string          `json:"triage_note"`
	AssigneeID      *int64          `json:"assignee_id"`
	Assignee        string          `json:"assignee"`
	TriageUpdatedAt *time.Time      `json:"triage_updated_at"`
	TriageUpdatedBy string          `json:"triage_updated_by"`
}

const findingCols = `id, collection_id, collection_name, collection_host, engine, ts, severity, rule_title, rule_id, host, target,
	data, fingerprint, triage_status, triage_note, assignee_id, assignee, triage_updated_at, triage_updated_by`

func scanFinding(sc interface{ Scan(...any) error }) (findingRow, error) {
	var x findingRow
	err := sc.Scan(&x.ID, &x.CollectionID, &x.CollectionName, &x.CollectionHost, &x.Engine, &x.TS, &x.Severity, &x.RuleTitle,
		&x.RuleID, &x.Host, &x.Target, &x.Data, &x.Fingerprint, &x.TriageStatus, &x.TriageNote, &x.AssigneeID, &x.Assignee,
		&x.TriageUpdatedAt, &x.TriageUpdatedBy)
	return x, err
}

// findingScope returns the scope condition of a collection or case route.
func findingScope(r *http.Request, f *filterBuilder) error {
	if r.PathValue("case") != "" {
		id, err := httpx.PathID(r, "case")
		if err != nil {
			return err
		}
		f.add("case_id=?", id)
		if v := int64List(r.URL.Query()["collection_id"]); len(v) > 0 {
			f.add("collection_id = ANY(?)", v)
		}
		return nil
	}
	id, err := httpx.PathID(r, "id")
	if err != nil {
		return err
	}
	f.add("collection_id=?", id)
	return nil
}

func int64List(vs []string) []int64 {
	var out []int64
	for _, v := range vs {
		for _, p := range strings.Split(v, ",") {
			if n, err := strconv.ParseInt(strings.TrimSpace(p), 10, 64); err == nil && n > 0 {
				out = append(out, n)
			}
		}
	}
	return out
}

// addStatusFilter applies the triage status filter: open findings by
// default, "all" for everything, or an explicit list.
func addStatusFilter(r *http.Request, f *filterBuilder) {
	v := r.URL.Query()["status"]
	switch {
	case len(v) == 0:
		f.add("triage_status = ANY(?)", openStatuses)
	case len(v) == 1 && v[0] == "all":
	default:
		f.add("triage_status = ANY(?)", v)
	}
}

func findingFilters(r *http.Request) (*filterBuilder, error) {
	q := r.URL.Query()
	f := &filterBuilder{}
	if err := findingScope(r, f); err != nil {
		return nil, err
	}
	if v := q["severity"]; len(v) > 0 {
		f.add("severity = ANY(?)", v)
	}
	if v := q.Get("engine"); v != "" {
		f.add("engine=?", v)
	}
	if v := strings.TrimSpace(q.Get("q")); v != "" {
		f.add("(rule_title ILIKE ? OR target ILIKE ? OR host ILIKE ? OR data::text ILIKE ?)", like(v), like(v), like(v), like(v))
	}
	if v := q.Get("rule"); v != "" {
		f.add("rule_title=?", v)
	}
	if t, ok := parseTimeParam(q.Get("from")); ok {
		f.add("ts >= ?", t)
	}
	if t, ok := parseTimeParam(q.Get("to")); ok {
		f.add("ts <= ?", t)
	}
	switch v := q.Get("assignee"); v {
	case "":
	case "me":
		f.add("assignee_id=?", auth.FromContext(r.Context()).ID)
	case "none":
		f.add("assignee_id IS NULL")
	default:
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			f.add("assignee_id=?", n)
		}
	}
	addStatusFilter(r, f)
	return f, nil
}

// listFindings serves /collections/{id}/findings and /cases/{case}/findings.
func (s *Server) listFindings(w http.ResponseWriter, r *http.Request) error {
	f, err := findingFilters(r)
	if err != nil {
		return err
	}
	order := `CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, ts DESC NULLS LAST, id`
	if r.URL.Query().Get("sort") == "time" {
		order = "ts ASC NULLS LAST, id"
	}
	limit, offset := httpx.QueryInt(r, "limit", 100, 1000), httpx.QueryInt(r, "offset", 0, 0)
	var total int64
	if err := s.DB.QueryRow(r.Context(), `SELECT count(*) FROM findings_triaged`+f.where(), f.args...).Scan(&total); err != nil {
		return err
	}
	args := append(f.args, limit, offset)
	rows, err := s.DB.Query(r.Context(), fmt.Sprintf(`SELECT %s FROM findings_triaged %s ORDER BY %s LIMIT $%d OFFSET $%d`,
		findingCols, f.where(), order, len(args)-1, len(args)), args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	items := []findingRow{}
	for rows.Next() {
		x, err := scanFinding(rows)
		if err != nil {
			return err
		}
		items = append(items, x)
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"total": total, "items": items})
	return rows.Err()
}

// findingsSummary groups findings by rule, with the triage breakdown and the
// number of machines involved (case view).
func (s *Server) findingsSummary(w http.ResponseWriter, r *http.Request) error {
	f, err := findingFilters(r)
	if err != nil {
		return err
	}
	type ruleHit struct {
		Rule     string     `json:"rule"`
		Engine   string     `json:"engine"`
		Severity string     `json:"severity"`
		Count    int        `json:"count"`
		Open     int        `json:"open"`
		Hosts    int        `json:"hosts"`
		First    *time.Time `json:"first"`
		Last     *time.Time `json:"last"`
	}
	rows, err := s.DB.Query(r.Context(), `SELECT rule_title, engine, severity, count(*), count(*) FILTER (WHERE `+openFindingsSQL+`),
		count(DISTINCT collection_id), min(ts), max(ts) FROM findings_triaged`+f.where()+` GROUP BY 1,2,3
		ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, count(*) DESC
		LIMIT 500`, f.args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []ruleHit{}
	for rows.Next() {
		var h ruleHit
		if err := rows.Scan(&h.Rule, &h.Engine, &h.Severity, &h.Count, &h.Open, &h.Hosts, &h.First, &h.Last); err != nil {
			return err
		}
		out = append(out, h)
	}
	httpx.JSON(w, http.StatusOK, out)
	return rows.Err()
}

// triageFindings sets status, note and/or assignee on a selection of
// findings, or on every finding of a rule in a collection or a case.
func (s *Server) triageFindings(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		FindingIDs []int64 `json:"finding_ids"`
		Rule       *struct {
			Engine       string `json:"engine"`
			RuleTitle    string `json:"rule_title"`
			CollectionID int64  `json:"collection_id"`
			CaseID       int64  `json:"case_id"`
		} `json:"rule"`
		Status     *string `json:"status"`
		Note       *string `json:"note"`
		AssigneeID *int64  `json:"assignee_id"` // 0 clears the assignee
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if in.Status != nil && !triageStatuses[*in.Status] {
		return httpx.Errorf(http.StatusBadRequest, "statut invalide")
	}
	if in.Status == nil && in.Note == nil && in.AssigneeID == nil {
		return httpx.Errorf(http.StatusBadRequest, "rien à modifier")
	}
	if in.Note != nil && len(*in.Note) > 20000 {
		return httpx.Errorf(http.StatusBadRequest, "commentaire trop long")
	}
	var assignee any
	setAssignee := in.AssigneeID != nil
	if setAssignee && *in.AssigneeID > 0 {
		var ok bool
		if err := s.DB.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM users WHERE id=$1 AND NOT disabled)`, *in.AssigneeID).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return httpx.Errorf(http.StatusBadRequest, "analyste inconnu")
		}
		assignee = *in.AssigneeID
	}

	// Selection of (collection, fingerprint) pairs.
	var sel string
	var args []any
	switch {
	case len(in.FindingIDs) > 0:
		if len(in.FindingIDs) > 10000 {
			return httpx.Errorf(http.StatusBadRequest, "sélection trop grande")
		}
		sel, args = `SELECT DISTINCT collection_id, fingerprint FROM findings WHERE id = ANY($1)`, []any{in.FindingIDs}
	case in.Rule != nil && in.Rule.RuleTitle != "" && in.Rule.Engine != "" && in.Rule.CollectionID > 0:
		sel, args = `SELECT DISTINCT collection_id, fingerprint FROM findings WHERE engine=$1 AND rule_title=$2 AND collection_id=$3`,
			[]any{in.Rule.Engine, in.Rule.RuleTitle, in.Rule.CollectionID}
	case in.Rule != nil && in.Rule.RuleTitle != "" && in.Rule.Engine != "" && in.Rule.CaseID > 0:
		sel, args = `SELECT DISTINCT f.collection_id, f.fingerprint FROM findings f JOIN collections x ON x.id=f.collection_id
			WHERE f.engine=$1 AND f.rule_title=$2 AND x.case_id=$3`, []any{in.Rule.Engine, in.Rule.RuleTitle, in.Rule.CaseID}
	default:
		return httpx.Errorf(http.StatusBadRequest, "sélection vide")
	}
	n := len(args)
	args = append(args, in.Status, in.Note, setAssignee, assignee, auth.FromContext(r.Context()).ID)
	tag, err := s.DB.Exec(r.Context(), fmt.Sprintf(`INSERT INTO finding_triage (collection_id, fingerprint, status, note, assignee_id, updated_by)
		SELECT sel.collection_id, sel.fingerprint, $%[1]d::text, COALESCE($%[2]d::text, ''), CASE WHEN $%[3]d THEN $%[4]d::bigint END, $%[5]d
		FROM (%[6]s) sel
		ON CONFLICT (collection_id, fingerprint) DO UPDATE SET
			status = CASE WHEN $%[1]d::text IS NULL THEN finding_triage.status ELSE EXCLUDED.status END,
			note = CASE WHEN $%[2]d::text IS NULL THEN finding_triage.note ELSE EXCLUDED.note END,
			assignee_id = CASE WHEN $%[3]d THEN EXCLUDED.assignee_id ELSE finding_triage.assignee_id END,
			updated_by = EXCLUDED.updated_by, updated_at = now()`, n+1, n+2, n+3, n+4, n+5, sel), args...)
	if err != nil {
		return err
	}
	details := map[string]any{"count": tag.RowsAffected()}
	if in.Status != nil {
		details["status"] = *in.Status
	}
	if setAssignee {
		details["assignee_id"] = assignee
	}
	if in.Note != nil {
		details["note"] = true
	}
	if in.Rule != nil {
		details["rule"] = in.Rule.RuleTitle
		details["collection_id"], details["case_id"] = in.Rule.CollectionID, in.Rule.CaseID
	} else {
		details["finding_ids"] = in.FindingIDs
	}
	auth.Audit(r.Context(), s.DB, "finding.triage", "", details)
	httpx.JSON(w, http.StatusOK, map[string]any{"updated": tag.RowsAffected()})
	return nil
}

// ---------------------------------------------------------------- suppressions

type suppressionRow struct {
	ID             int64     `json:"id"`
	CaseID         *int64    `json:"case_id"`
	CaseName       string    `json:"case_name"`
	Engine         string    `json:"engine"`
	RuleTitle      string    `json:"rule_title"`
	Host           string    `json:"host"`
	TargetContains string    `json:"target_contains"`
	Reason         string    `json:"reason"`
	CreatedBy      string    `json:"created_by"`
	CreatedAt      time.Time `json:"created_at"`
	Matches        int       `json:"matches"`
}

func (s *Server) listSuppressions(w http.ResponseWriter, r *http.Request) error {
	q := `SELECT s.id, s.case_id, COALESCE(c.name,''), s.engine, s.rule_title, s.host, s.target_contains, s.reason,
		COALESCE(u.username,''), s.created_at,
		(SELECT count(*) FROM findings f JOIN collections x ON x.id=f.collection_id
		 WHERE f.engine=s.engine AND f.rule_title=s.rule_title AND (s.case_id IS NULL OR x.case_id=s.case_id)
		   AND (s.host='' OR f.host=s.host) AND (s.target_contains='' OR strpos(lower(f.target), lower(s.target_contains))>0))
		FROM finding_suppressions s LEFT JOIN cases c ON c.id=s.case_id LEFT JOIN users u ON u.id=s.created_by`
	args := []any{}
	if v := r.URL.Query().Get("case_id"); v != "" {
		// Suppressions that apply to a case: its own and the global ones.
		q += ` WHERE s.case_id IS NULL OR s.case_id=$1`
		args = append(args, v)
	}
	rows, err := s.DB.Query(r.Context(), q+` ORDER BY s.id DESC`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []suppressionRow{}
	for rows.Next() {
		var x suppressionRow
		if err := rows.Scan(&x.ID, &x.CaseID, &x.CaseName, &x.Engine, &x.RuleTitle, &x.Host, &x.TargetContains, &x.Reason,
			&x.CreatedBy, &x.CreatedAt, &x.Matches); err != nil {
			return err
		}
		out = append(out, x)
	}
	httpx.JSON(w, http.StatusOK, out)
	return rows.Err()
}

func (s *Server) createSuppression(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		CaseID         *int64 `json:"case_id"`
		Engine         string `json:"engine"`
		RuleTitle      string `json:"rule_title"`
		Host           string `json:"host"`
		TargetContains string `json:"target_contains"`
		Reason         string `json:"reason"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	in.RuleTitle, in.Reason = strings.TrimSpace(in.RuleTitle), strings.TrimSpace(in.Reason)
	if !analysis.ValidEngine(in.Engine) || in.RuleTitle == "" {
		return httpx.Errorf(http.StatusBadRequest, "moteur et règle requis")
	}
	if in.Reason == "" {
		return httpx.Errorf(http.StatusBadRequest, "indiquez la raison de la suppression")
	}
	var caseID any
	if in.CaseID != nil && *in.CaseID > 0 {
		caseID = *in.CaseID
	} else if !auth.FromContext(r.Context()).Can(auth.RoleAdmin) {
		return httpx.Errorf(http.StatusForbidden, "seul un administrateur peut supprimer une règle sur toute la plateforme")
	}
	var id int64
	if err := s.DB.QueryRow(r.Context(), `INSERT INTO finding_suppressions (case_id, engine, rule_title, host, target_contains, reason, created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id`, caseID, in.Engine, in.RuleTitle, strings.TrimSpace(in.Host),
		strings.TrimSpace(in.TargetContains), in.Reason, auth.FromContext(r.Context()).ID).Scan(&id); err != nil {
		return err
	}
	auth.Audit(r.Context(), s.DB, "finding.suppress", in.RuleTitle, map[string]any{"id": id, "case_id": caseID, "engine": in.Engine,
		"host": in.Host, "target_contains": in.TargetContains, "reason": in.Reason})
	httpx.JSON(w, http.StatusCreated, map[string]any{"id": id})
	return nil
}

func (s *Server) deleteSuppression(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		return err
	}
	var caseID *int64
	var rule string
	if err := s.DB.QueryRow(r.Context(), `SELECT case_id, rule_title FROM finding_suppressions WHERE id=$1`, id).Scan(&caseID, &rule); err != nil {
		return err
	}
	if caseID == nil && !auth.FromContext(r.Context()).Can(auth.RoleAdmin) {
		return httpx.Errorf(http.StatusForbidden, "suppression globale : réservé aux administrateurs")
	}
	if _, err := s.DB.Exec(r.Context(), `DELETE FROM finding_suppressions WHERE id=$1`, id); err != nil {
		return err
	}
	auth.Audit(r.Context(), s.DB, "finding.unsuppress", rule, map[string]any{"id": id})
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// userDirectory lists active accounts (id, name) for assignment, to every role.
func (s *Server) userDirectory(w http.ResponseWriter, r *http.Request) error {
	rows, err := s.DB.Query(r.Context(), `SELECT id, username FROM users WHERE NOT disabled ORDER BY username`)
	if err != nil {
		return err
	}
	defer rows.Close()
	type u struct {
		ID       int64  `json:"id"`
		Username string `json:"username"`
	}
	out := []u{}
	for rows.Next() {
		var x u
		if err := rows.Scan(&x.ID, &x.Username); err != nil {
			return err
		}
		out = append(out, x)
	}
	httpx.JSON(w, http.StatusOK, out)
	return rows.Err()
}
