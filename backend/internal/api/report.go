package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/hbriffaux/dfir-orc/backend/internal/analysis"
	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/httpx"
	"github.com/hbriffaux/dfir-orc/backend/internal/report"
)

// maxReportFindings bounds the confirmed findings loaded for a report.
const maxReportFindings = 20000

// caseReport renders the incident report of a case (ADR 0013), as a
// printable HTML page (default) or a Markdown download (format=md).
func (s *Server) caseReport(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.PathID(r, "case")
	if err != nil {
		return err
	}
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "html"
	}
	if format != "html" && format != "md" {
		return httpx.Errorf(http.StatusBadRequest, "format invalide (html ou md)")
	}
	ctx := r.Context()
	rep, err := s.loadReport(ctx, id)
	if err != nil {
		return err
	}
	if u := auth.FromContext(ctx); u != nil {
		rep.GeneratedBy = u.Username
	}
	auth.Audit(ctx, s.DB, "case.report", rep.Case.Name, map[string]any{"id": id, "format": format})

	w.Header().Set("Cache-Control", "no-store")
	if format == "md" {
		name := fmt.Sprintf("rapport-%s-%s.md", slug(rep.Case.Name), rep.GeneratedAt.Format("20060102"))
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename=%q`, name))
		_, err = w.Write([]byte(report.Markdown(rep)))
		return err
	}
	page, err := report.HTML(rep)
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, err = w.Write([]byte(page))
	return err
}

// slug keeps letters and digits of a case name for a file name.
func slug(s string) string {
	var b strings.Builder
	dash := false
	for _, c := range strings.ToLower(s) {
		if c < 128 && (unicode.IsLetter(c) || unicode.IsDigit(c)) {
			b.WriteRune(c)
			dash = false
		} else if !dash && b.Len() > 0 {
			b.WriteByte('-')
			dash = true
		}
	}
	out := strings.TrimSuffix(b.String(), "-")
	if len(out) > 60 {
		out = strings.TrimSuffix(out[:60], "-")
	}
	if out == "" {
		return "dossier"
	}
	return out
}

func (s *Server) loadReport(ctx context.Context, caseID int64) (*report.Report, error) {
	rep := &report.Report{GeneratedAt: time.Now().UTC(), Pending: map[string]int{}}
	c := &rep.Case
	c.ID = caseID
	if err := s.DB.QueryRow(ctx, `SELECT c.name, c.description, c.status, COALESCE(u.username,''), c.created_at
		FROM cases c LEFT JOIN users u ON u.id=c.created_by WHERE c.id=$1`, caseID).
		Scan(&c.Name, &c.Description, &c.Status, &c.CreatedBy, &c.CreatedAt); err != nil {
		return nil, err
	}

	// Machines and the latest run of each engine.
	rows, err := s.DB.Query(ctx, `SELECT id, name, hostname, os, format, sha256, size, created_at
		FROM collections WHERE case_id=$1 ORDER BY hostname, created_at`, caseID)
	if err != nil {
		return nil, err
	}
	byID := map[int64]int{}
	var ids []int64
	for rows.Next() {
		var id int64
		var m report.Machine
		if err := rows.Scan(&id, &m.Collection, &m.Hostname, &m.OS, &m.Format, &m.SHA256, &m.Size, &m.ImportedAt); err != nil {
			rows.Close()
			return nil, err
		}
		byID[id] = len(rep.Machines)
		ids = append(ids, id)
		rep.Machines = append(rep.Machines, m)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(ids) > 0 {
		rows, err = s.DB.Query(ctx, `SELECT DISTINCT ON (collection_id, engine) collection_id, engine, status, finished_at, source_versions
			FROM analysis_runs WHERE collection_id = ANY($1) ORDER BY collection_id, engine, id DESC`, ids)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var cid int64
			var run report.Run
			var raw json.RawMessage
			if err := rows.Scan(&cid, &run.Engine, &run.Status, &run.FinishedAt, &raw); err != nil {
				rows.Close()
				return nil, err
			}
			run.Versions = stringMap(raw)
			m := &rep.Machines[byID[cid]]
			m.Runs = append(m.Runs, run)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
		order := map[string]int{}
		for i, e := range analysis.Engines {
			order[e] = i
		}
		for i := range rep.Machines {
			runs := rep.Machines[i].Runs
			sort.Slice(runs, func(a, b int) bool { return order[runs[a].Engine] < order[runs[b].Engine] })
		}
	}

	// Confirmed findings.
	rows, err = s.DB.Query(ctx, `SELECT collection_name, host, engine, ts, severity, rule_title, rule_id, target, triage_note, triage_updated_by
		FROM findings_triaged WHERE case_id=$1 AND triage_status='true_positive'
		ORDER BY ts NULLS LAST, id LIMIT $2`, caseID, maxReportFindings)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var f report.Finding
		if err := rows.Scan(&f.Collection, &f.Host, &f.Engine, &f.TS, &f.Severity, &f.Rule, &f.RuleID, &f.Target, &f.Note, &f.TriagedBy); err != nil {
			rows.Close()
			return nil, err
		}
		rep.Findings = append(rep.Findings, f)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Triage counters.
	rows, err = s.DB.Query(ctx, `SELECT triage_status, severity, count(*) FROM findings_triaged
		WHERE case_id=$1 AND triage_status <> 'true_positive' GROUP BY 1, 2`, caseID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var st, sev string
		var n int
		if err := rows.Scan(&st, &sev, &n); err != nil {
			rows.Close()
			return nil, err
		}
		switch st {
		case "new", "in_progress":
			rep.Pending[sev] += n
		case "false_positive":
			rep.FalsePositive += n
		case "benign":
			rep.Benign += n
		case "suppressed":
			rep.Suppressed += n
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Indicators of the case, plus platform-wide ones that matched in it.
	rows, err = s.DB.Query(ctx, `SELECT i.type, i.value, i.description, i.severity, i.source, i.case_id IS NULL, COALESCE(h.n, 0)
		FROM iocs i
		LEFT JOIN (SELECT rule_id, count(*) AS n FROM findings_triaged
			WHERE case_id=$1 AND engine='ioc' AND triage_status NOT IN ('false_positive','benign','suppressed')
			GROUP BY rule_id) h ON h.rule_id = 'ioc:' || i.id
		WHERE i.case_id=$1 OR (i.case_id IS NULL AND h.n > 0)
		ORDER BY CASE i.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,
			i.type, i.value`, caseID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var i report.IOC
		if err := rows.Scan(&i.Type, &i.Value, &i.Description, &i.Severity, &i.Source, &i.Global, &i.Hits); err != nil {
			rows.Close()
			return nil, err
		}
		rep.IOCs = append(rep.IOCs, i)
	}
	rows.Close()
	return rep, rows.Err()
}

// stringMap flattens a JSON object of versions into strings.
func stringMap(raw json.RawMessage) map[string]string {
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		switch t := v.(type) {
		case string:
			out[k] = t
		case nil:
		default:
			b, _ := json.Marshal(t)
			out[k] = string(b)
		}
	}
	return out
}
