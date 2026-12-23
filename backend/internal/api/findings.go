package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/hbriffaux/dfir-orc/backend/internal/analysis"
	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/cases"
	"github.com/hbriffaux/dfir-orc/backend/internal/httpx"
)

// Triage statuses (ADR 0010). "suppressed" is only ever computed.
var (
	triageStatuses = map[string]bool{"new": true, "in_progress": true, "true_positive": true, "false_positive": true, "benign": true}
	openStatuses   = []string{"new", "in_progress", "true_positive"}
)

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

// findingScope opens the case of a collection or case route and adds the
// condition on the collection.
func (s *Server) findingScope(r *http.Request, f *filterBuilder) (*cases.Case, error) {
	if r.PathValue("case") != "" {
		c, err := s.pathCase(r)
		if err != nil {
			return nil, err
		}
		if v := int64List(r.URL.Query()["collection_id"]); len(v) > 0 {
			f.add("collection_id = ANY(?)", v)
		}
		return c, nil
	}
	c, id, err := s.pathItem(r, cases.Collection)
	if err != nil {
		return nil, err
	}
	f.add("collection_id=?", id)
	return c, nil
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

func (s *Server) findingFilters(r *http.Request) (*cases.Case, *filterBuilder, error) {
	q := r.URL.Query()
	f := &filterBuilder{}
	c, err := s.findingScope(r, f)
	if err != nil {
		return nil, nil, err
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
	addAssigneeFilter(f, q.Get("assignee"), auth.FromContext(r.Context()).ID)
	addStatusFilter(r, f)
	return c, f, nil
}

// addAssigneeFilter keeps the findings of an analyst: "me", "none", or a number.
func addAssigneeFilter(f *filterBuilder, v string, me int64) {
	switch v {
	case "":
	case "me":
		f.add("assignee_id=?", me)
	case "none":
		f.add("assignee_id IS NULL")
	default:
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			f.add("assignee_id=?", n)
		}
	}
}

// listFindings serves /collections/{id}/findings and /cases/{case}/findings.
func (s *Server) listFindings(w http.ResponseWriter, r *http.Request) error {
	c, f, err := s.findingFilters(r)
	if err != nil {
		return err
	}
	order := `CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, ts DESC NULLS LAST, id`
	if r.URL.Query().Get("sort") == "time" {
		order = "ts ASC NULLS LAST, id"
	}
	limit, offset := httpx.QueryInt(r, "limit", 100, 1000), httpx.QueryInt(r, "offset", 0, 0)
	var total int64
	if err := c.DB.QueryRow(r.Context(), `SELECT count(*) FROM findings_triaged`+f.where(), f.args...).Scan(&total); err != nil {
		return err
	}
	args := append(f.args, limit, offset)
	rows, err := c.DB.Query(r.Context(), fmt.Sprintf(`SELECT %s FROM findings_triaged %s ORDER BY %s LIMIT $%d OFFSET $%d`,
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
	c, f, err := s.findingFilters(r)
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
	rows, err := c.DB.Query(r.Context(), `SELECT rule_title, engine, severity, count(*), count(*) FILTER (WHERE `+cases.OpenFindings+`),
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

// undoKept is how many of their own changes an analyst can take back in a case.
const undoKept = 20

// triageFilter narrows a rule-wide change to the findings a list shows. The
// fields mean what they mean in the query of the lists.
type triageFilter struct {
	Status        []string `json:"status"` // none or "all": every status
	Assignee      string   `json:"assignee"`
	CollectionIDs []int64  `json:"collection_ids"`
	Q             string   `json:"q"`
}

// triageFindings sets status, note and/or assignee on a selection of
// findings, or on the findings of a rule in a collection or a case: all of
// them, or those a filter keeps. Finding numbers are only unique within a
// case: a selection names its case, or one of its collections. What the triage
// was before is kept, and the answer carries the number to undo the change.
func (s *Server) triageFindings(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		FindingIDs   []int64 `json:"finding_ids"`
		CollectionID int64   `json:"collection_id"`
		CaseID       int64   `json:"case_id"`
		Rule         *struct {
			Engine       string        `json:"engine"`
			RuleTitle    string        `json:"rule_title"`
			Severity     string        `json:"severity"`
			CollectionID int64         `json:"collection_id"`
			CaseID       int64         `json:"case_id"`
			Filter       *triageFilter `json:"filter"`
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
	ctx, uid := r.Context(), auth.FromContext(r.Context()).ID
	var assignee any
	setAssignee := in.AssigneeID != nil
	if setAssignee && *in.AssigneeID > 0 {
		var ok bool
		if err := s.DB.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE id=$1 AND NOT disabled)`, *in.AssigneeID).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return httpx.Errorf(http.StatusBadRequest, "analyste inconnu")
		}
		assignee = *in.AssigneeID
	}

	// Selection of (collection, fingerprint) pairs.
	collID, caseID := in.CollectionID, in.CaseID
	if in.Rule != nil && len(in.FindingIDs) == 0 {
		collID, caseID = in.Rule.CollectionID, in.Rule.CaseID
	}
	c, err := s.triageCase(ctx, collID, caseID)
	if err != nil {
		return err
	}
	f := &filterBuilder{}
	if collID > 0 {
		f.add("collection_id=?", collID)
	}
	switch {
	case len(in.FindingIDs) > 0:
		if len(in.FindingIDs) > 10000 {
			return httpx.Errorf(http.StatusBadRequest, "sélection trop grande")
		}
		f.add("id = ANY(?)", in.FindingIDs)
	case in.Rule != nil && in.Rule.RuleTitle != "" && in.Rule.Engine != "":
		f.add("engine=?", in.Rule.Engine)
		f.add("rule_title=?", in.Rule.RuleTitle)
		if in.Rule.Severity != "" {
			f.add("severity=?", in.Rule.Severity)
		}
		if lf := in.Rule.Filter; lf != nil {
			if len(lf.Status) > 0 && !(len(lf.Status) == 1 && lf.Status[0] == "all") {
				f.add("triage_status = ANY(?)", lf.Status)
			}
			if len(lf.CollectionIDs) > 0 {
				f.add("collection_id = ANY(?)", lf.CollectionIDs)
			}
			if v := strings.TrimSpace(lf.Q); v != "" {
				f.add("(rule_title ILIKE ? OR target ILIKE ? OR host ILIKE ? OR data::text ILIKE ?)", like(v), like(v), like(v), like(v))
			}
			addAssigneeFilter(f, lf.Assignee, uid)
		}
	default:
		return httpx.Errorf(http.StatusBadRequest, "sélection vide")
	}

	tx, err := c.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	// now() is the time of the transaction: the same in triage_undo and in
	// finding_triage, which is how undoing recognises the rows it may restore.
	var undoID int64
	if err := tx.QueryRow(ctx, `INSERT INTO triage_undo (user_id) VALUES ($1) RETURNING id`, uid).Scan(&undoID); err != nil {
		return err
	}
	n := len(f.args)
	args := append(f.args, in.Status, in.Note, setAssignee, assignee, uid, undoID)
	// One statement: the state kept and the rows changed come from one reading.
	tag, err := tx.Exec(ctx, fmt.Sprintf(`WITH sel AS MATERIALIZED (SELECT DISTINCT collection_id, fingerprint FROM findings_triaged%[7]s),
		kept AS (
			INSERT INTO triage_undo_rows (undo_id, collection_id, fingerprint, had_row, status, note, assignee_id, updated_by, updated_at)
			SELECT $%[6]d, sel.collection_id, sel.fingerprint, t.collection_id IS NOT NULL, t.status, COALESCE(t.note, ''), t.assignee_id, t.updated_by, t.updated_at
			FROM sel LEFT JOIN finding_triage t ON t.collection_id=sel.collection_id AND t.fingerprint=sel.fingerprint)
		INSERT INTO finding_triage (collection_id, fingerprint, status, note, assignee_id, updated_by, updated_at)
		SELECT sel.collection_id, sel.fingerprint, $%[1]d::text, COALESCE($%[2]d::text, ''), CASE WHEN $%[3]d THEN $%[4]d::bigint END, $%[5]d, now()
		FROM sel
		ON CONFLICT (collection_id, fingerprint) DO UPDATE SET
			status = CASE WHEN $%[1]d::text IS NULL THEN finding_triage.status ELSE EXCLUDED.status END,
			note = CASE WHEN $%[2]d::text IS NULL THEN finding_triage.note ELSE EXCLUDED.note END,
			assignee_id = CASE WHEN $%[3]d THEN EXCLUDED.assignee_id ELSE finding_triage.assignee_id END,
			updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at`, n+1, n+2, n+3, n+4, n+5, n+6, f.where()), args...)
	if err != nil {
		return err
	}
	out := map[string]any{"updated": tag.RowsAffected()}
	if tag.RowsAffected() == 0 {
		// Nothing changed, nothing to take back.
		if _, err := tx.Exec(ctx, `DELETE FROM triage_undo WHERE id=$1`, undoID); err != nil {
			return err
		}
	} else {
		out["undo_id"] = undoID
		if _, err := tx.Exec(ctx, `DELETE FROM triage_undo WHERE user_id=$1 AND id <= (
			SELECT id FROM triage_undo WHERE user_id=$1 ORDER BY id DESC OFFSET $2 LIMIT 1)`, uid, undoKept); err != nil {
			return err
		}
	}
	if err := tx.Commit(ctx); err != nil {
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
	if in.Rule != nil && len(in.FindingIDs) == 0 {
		details["rule"] = in.Rule.RuleTitle
		if lf := in.Rule.Filter; lf != nil {
			// Not the text searched: it may quote evidence, and this entry is not
			// tied to one collection that would take it away when deleted.
			details["filter"] = map[string]any{"status": lf.Status, "assignee": lf.Assignee, "collection_ids": lf.CollectionIDs, "text": strings.TrimSpace(lf.Q) != ""}
		}
	} else {
		details["finding_ids"] = in.FindingIDs
	}
	if collID > 0 {
		details["collection_id"] = collID
	}
	s.Cases.Touch(c.ID)
	s.Cases.Audit(ctx, c, "finding.triage", "", details)
	httpx.JSON(w, http.StatusOK, out)
	return nil
}

// triageCase opens the case a triage request names, by itself or by one of
// its collections.
func (s *Server) triageCase(ctx context.Context, collID, caseID int64) (*cases.Case, error) {
	switch {
	case collID > 0:
		return s.Cases.ForItem(ctx, cases.Collection, collID)
	case caseID > 0:
		return s.Cases.Open(ctx, caseID)
	}
	return nil, httpx.Errorf(http.StatusBadRequest, "précisez le dossier ou la collecte")
}

// undoTriage gives back to the findings of one change the triage they had
// before it. Only its author can, once, and a finding triaged again since
// keeps its newer triage.
func (s *Server) undoTriage(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		UndoID       int64 `json:"undo_id"`
		CollectionID int64 `json:"collection_id"`
		CaseID       int64 `json:"case_id"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	ctx, uid := r.Context(), auth.FromContext(r.Context()).ID
	c, err := s.triageCase(ctx, in.CollectionID, in.CaseID)
	if err != nil {
		return err
	}
	tx, err := c.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	var at time.Time
	err = tx.QueryRow(ctx, `SELECT created_at FROM triage_undo WHERE id=$1 AND user_id=$2 FOR UPDATE`, in.UndoID, uid).Scan(&at)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.Errorf(http.StatusNotFound, "ce tri ne peut plus être annulé")
	} else if err != nil {
		return err
	}
	// A collection being deleted or moved refuses any change: its rows stay.
	const mine = `t.collection_id=k.collection_id AND t.fingerprint=k.fingerprint AND k.undo_id=$1 AND t.updated_at=$2 AND t.updated_by=$3
		AND EXISTS (SELECT 1 FROM collections x WHERE x.id=t.collection_id AND x.deleting_at IS NULL AND x.status <> 'moving')`
	var restored, total int64
	if err := tx.QueryRow(ctx, `WITH gone AS (
			DELETE FROM finding_triage t USING triage_undo_rows k WHERE NOT k.had_row AND `+mine+` RETURNING 1),
		back AS (
			UPDATE finding_triage t SET status=k.status, note=k.note, assignee_id=k.assignee_id, updated_by=k.updated_by, updated_at=k.updated_at
			FROM triage_undo_rows k WHERE k.had_row AND `+mine+` RETURNING 1)
		SELECT (SELECT count(*) FROM gone) + (SELECT count(*) FROM back), (SELECT count(*) FROM triage_undo_rows WHERE undo_id=$1)`,
		in.UndoID, at, uid).Scan(&restored, &total); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM triage_undo WHERE id=$1`, in.UndoID); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	s.Cases.Touch(c.ID)
	s.Cases.Audit(ctx, c, "finding.triage.undo", "", map[string]any{"count": restored, "skipped": total - restored})
	httpx.JSON(w, http.StatusOK, map[string]any{"restored": restored, "skipped": total - restored})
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

// listSuppressions returns the suppressions of the platform and those of one
// case, or of every case, with the findings they match there.
func (s *Server) listSuppressions(w http.ResponseWriter, r *http.Request) error {
	ctx, caseID := r.Context(), r.URL.Query().Get("case_id")
	found, err := gather(ctx, s.Cases, caseID, func(ctx context.Context, c *cases.Case) ([]suppressionRow, error) {
		rows, err := c.DB.Query(ctx, `SELECT s.id, s.shared, s.engine, s.rule_title, s.host, s.target_contains, s.reason,
			COALESCE(u.username,''), s.created_at,
			(SELECT count(*) FROM findings f WHERE f.engine=s.engine AND f.rule_title=s.rule_title
			   AND (s.host='' OR f.host=s.host) AND (s.target_contains='' OR strpos(lower(f.target), lower(s.target_contains))>0))
			FROM finding_suppressions s LEFT JOIN people u ON u.id=s.created_by`)
		if err != nil {
			return nil, err
		}
		return pgx.CollectRows(rows, func(row pgx.CollectableRow) (suppressionRow, error) {
			var x suppressionRow
			var shared bool
			err := row.Scan(&x.ID, &shared, &x.Engine, &x.RuleTitle, &x.Host, &x.TargetContains, &x.Reason, &x.CreatedBy, &x.CreatedAt, &x.Matches)
			if !shared {
				x.CaseID, x.CaseName = &c.ID, c.Name
			}
			return x, err
		})
	})
	if err != nil {
		return err
	}
	// Platform rows come from the control database: each case has a copy.
	matches, out := map[int64]int{}, []suppressionRow{}
	for _, x := range found {
		if x.CaseID == nil {
			matches[x.ID] += x.Matches
		} else {
			out = append(out, x)
		}
	}
	rows, err := s.DB.Query(ctx, `SELECT s.id, s.engine, s.rule_title, s.host, s.target_contains, s.reason, COALESCE(u.username,''), s.created_at
		FROM finding_suppressions s LEFT JOIN users u ON u.id=s.created_by`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var x suppressionRow
		if err := rows.Scan(&x.ID, &x.Engine, &x.RuleTitle, &x.Host, &x.TargetContains, &x.Reason, &x.CreatedBy, &x.CreatedAt); err != nil {
			return err
		}
		x.Matches = matches[x.ID]
		out = append(out, x)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	httpx.JSON(w, http.StatusOK, out)
	return nil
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
	ctx := r.Context()
	in.Host, in.TargetContains = strings.TrimSpace(in.Host), strings.TrimSpace(in.TargetContains)
	uid := auth.FromContext(ctx).ID
	details := map[string]any{"engine": in.Engine, "host": in.Host, "target_contains": in.TargetContains, "reason": in.Reason}
	var id int64
	if in.CaseID != nil && *in.CaseID > 0 {
		c, err := s.Cases.Open(ctx, *in.CaseID)
		if err != nil {
			return err
		}
		if id, err = s.Cases.NewItem(ctx, cases.Suppression, c.ID); err != nil {
			return err
		}
		if _, err := c.DB.Exec(ctx, `INSERT INTO finding_suppressions (id, engine, rule_title, host, target_contains, reason, created_by)
			VALUES ($1,$2,$3,$4,$5,$6,$7)`, id, in.Engine, in.RuleTitle, in.Host, in.TargetContains, in.Reason, uid); err != nil {
			_ = s.Cases.DropItems(ctx, cases.Suppression, id)
			return err
		}
		details["id"] = id
		s.Cases.Touch(c.ID)
		s.Cases.Audit(ctx, c, "finding.suppress", in.RuleTitle, details)
	} else {
		if !auth.FromContext(ctx).Can(auth.PermGlobalWrite) {
			return httpx.Errorf(http.StatusForbidden, "seul un administrateur peut supprimer une règle sur toute la plateforme")
		}
		if err := s.DB.QueryRow(ctx, `INSERT INTO finding_suppressions (engine, rule_title, host, target_contains, reason, created_by)
			VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`, in.Engine, in.RuleTitle, in.Host, in.TargetContains, in.Reason, uid).Scan(&id); err != nil {
			return err
		}
		details["id"] = id
		s.Cases.TouchAll()
		auth.Audit(ctx, s.DB, "finding.suppress", in.RuleTitle, details)
	}
	httpx.JSON(w, http.StatusCreated, map[string]any{"id": id})
	return nil
}

func (s *Server) deleteSuppression(w http.ResponseWriter, r *http.Request) error {
	c, db, id, err := s.sharedItem(r, cases.Suppression)
	if err != nil {
		return err
	}
	ctx := r.Context()
	if c == nil && !auth.FromContext(ctx).Can(auth.PermGlobalWrite) {
		return httpx.Errorf(http.StatusForbidden, "suppression globale : réservé aux administrateurs")
	}
	var rule string
	if err := db.QueryRow(ctx, `DELETE FROM finding_suppressions WHERE id=$1 RETURNING rule_title`, id).Scan(&rule); err != nil {
		return err
	}
	if c != nil {
		if err := s.Cases.DropItems(ctx, cases.Suppression, id); err != nil {
			return err
		}
		s.Cases.Touch(c.ID)
		s.Cases.Audit(ctx, c, "finding.unsuppress", rule, map[string]any{"id": id})
	} else {
		s.Cases.TouchAll()
		auth.Audit(ctx, s.DB, "finding.unsuppress", rule, map[string]any{"id": id})
	}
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
