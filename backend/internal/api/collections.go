package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/hbriffaux/dfir-orc/backend/internal/analysis"
	"github.com/hbriffaux/dfir-orc/backend/internal/archive"
	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/httpx"
	"github.com/hbriffaux/dfir-orc/backend/internal/jobs"
)

type collectionRow struct {
	ID               int64           `json:"id"`
	CaseID           *int64          `json:"case_id"`
	CaseName         string          `json:"case_name"`
	Name             string          `json:"name"`
	OriginalFilename string          `json:"original_filename"`
	Format           string          `json:"format"`
	Hostname         string          `json:"hostname"`
	OS               string          `json:"os"`
	Status           string          `json:"status"`
	Error            string          `json:"error"`
	Size             int64           `json:"size"`
	SHA256           string          `json:"sha256"`
	Meta             map[string]any  `json:"meta,omitempty"`
	UploadedBy       string          `json:"uploaded_by"`
	CreatedAt        time.Time       `json:"created_at"`
	Findings         map[string]int  `json:"findings"`
	Events           int64           `json:"events"`
	Runs             []runRow        `json:"runs,omitempty"`
	Outdated         map[string]bool `json:"outdated,omitempty"`
	ActiveRuns       int             `json:"active_runs"`
}

type runRow struct {
	ID             int64             `json:"id"`
	Engine         string            `json:"engine"`
	Status         string            `json:"status"`
	SourceVersions map[string]string `json:"source_versions"`
	Stats          map[string]any    `json:"stats"`
	Error          string            `json:"error"`
	Log            string            `json:"log,omitempty"`
	CreatedAt      time.Time         `json:"created_at"`
	StartedAt      *time.Time        `json:"started_at"`
	FinishedAt     *time.Time        `json:"finished_at"`
}

const collectionSelect = `SELECT x.id, x.case_id, COALESCE(c.name,''), x.name, x.original_filename, x.format, x.hostname, x.os,
	x.status, x.error, x.size, x.sha256, x.meta, COALESCE(u.username,''), x.created_at,
	(SELECT COALESCE(jsonb_object_agg(severity, n), '{}') FROM (SELECT severity, count(*) n FROM findings f WHERE f.collection_id=x.id GROUP BY severity) s),
	(SELECT count(*) FROM analysis_runs r WHERE r.collection_id=x.id AND r.status IN ('queued','running'))
	FROM collections x LEFT JOIN cases c ON c.id=x.case_id LEFT JOIN users u ON u.id=x.uploaded_by`

func scanCollection(sc interface{ Scan(...any) error }) (collectionRow, error) {
	var x collectionRow
	err := sc.Scan(&x.ID, &x.CaseID, &x.CaseName, &x.Name, &x.OriginalFilename, &x.Format, &x.Hostname, &x.OS,
		&x.Status, &x.Error, &x.Size, &x.SHA256, &x.Meta, &x.UploadedBy, &x.CreatedAt, &x.Findings, &x.ActiveRuns)
	return x, err
}

func (s *Server) listCollections(w http.ResponseWriter, r *http.Request) error {
	q := collectionSelect
	args := []any{}
	if c := r.URL.Query().Get("case_id"); c != "" {
		q += ` WHERE x.case_id=$1`
		args = append(args, c)
	}
	rows, err := s.DB.Query(r.Context(), q+` ORDER BY x.id DESC`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []collectionRow{}
	for rows.Next() {
		x, err := scanCollection(rows)
		if err != nil {
			return err
		}
		x.Meta = nil
		out = append(out, x)
	}
	httpx.JSON(w, http.StatusOK, out)
	return rows.Err()
}

func (s *Server) getCollection(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	x, err := scanCollection(s.DB.QueryRow(ctx, collectionSelect+` WHERE x.id=$1`, id))
	if err != nil {
		return err
	}
	_ = s.DB.QueryRow(ctx, `SELECT count(*) FROM events WHERE collection_id=$1`, id).Scan(&x.Events)
	rows, err := s.DB.Query(ctx, `SELECT DISTINCT ON (engine) id, engine, status, source_versions, stats, error, created_at, started_at, finished_at
		FROM analysis_runs WHERE collection_id=$1 ORDER BY engine, id DESC`, id)
	if err != nil {
		return err
	}
	for rows.Next() {
		var rr runRow
		if err := rows.Scan(&rr.ID, &rr.Engine, &rr.Status, &rr.SourceVersions, &rr.Stats, &rr.Error, &rr.CreatedAt, &rr.StartedAt, &rr.FinishedAt); err != nil {
			rows.Close()
			return err
		}
		x.Runs = append(x.Runs, rr)
	}
	rows.Close()
	order := map[string]int{}
	for i, e := range analysis.Engines {
		order[e] = i
	}
	sort.Slice(x.Runs, func(i, j int) bool { return order[x.Runs[i].Engine] < order[x.Runs[j].Engine] })
	if x.Outdated, err = s.Analysis.Outdated(ctx, id); err != nil {
		return err
	}
	httpx.JSON(w, http.StatusOK, x)
	return nil
}

func (s *Server) getRun(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		return err
	}
	run, err := httpx.PathID(r, "run")
	if err != nil {
		return err
	}
	var rr runRow
	err = s.DB.QueryRow(r.Context(), `SELECT id, engine, status, source_versions, stats, error, log, created_at, started_at, finished_at
		FROM analysis_runs WHERE collection_id=$1 AND id=$2`, id, run).
		Scan(&rr.ID, &rr.Engine, &rr.Status, &rr.SourceVersions, &rr.Stats, &rr.Error, &rr.Log, &rr.CreatedAt, &rr.StartedAt, &rr.FinishedAt)
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusOK, rr)
	return nil
}

// uploadCollection streams a multipart upload to disk (no buffering in
// memory) and queues its ingestion.
func (s *Server) uploadCollection(w http.ResponseWriter, r *http.Request) error {
	r.Body = http.MaxBytesReader(w, r.Body, s.Cfg.MaxUploadBytes)
	mr, err := r.MultipartReader()
	if err != nil {
		return httpx.Errorf(http.StatusBadRequest, "requête multipart attendue")
	}
	ctx := r.Context()
	fields := map[string]string{}
	var (
		id       int64
		filename string
		size     int64
		sum      string
	)
	cleanup := func() {
		if id != 0 {
			_, _ = s.DB.Exec(ctx, `DELETE FROM collections WHERE id=$1`, id)
			_ = os.RemoveAll(s.Analysis.CollectionDir(id))
		}
	}
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			cleanup()
			return httpx.Errorf(http.StatusBadRequest, "upload interrompu : "+err.Error())
		}
		if part.FormName() != "file" {
			b, _ := io.ReadAll(io.LimitReader(part, 4096))
			fields[part.FormName()] = strings.TrimSpace(string(b))
			continue
		}
		if id != 0 {
			continue // one file per upload
		}
		filename = filepath.Base(strings.ReplaceAll(part.FileName(), "\\", "/"))
		if filename == "" || filename == "." || filename == "/" {
			return httpx.Errorf(http.StatusBadRequest, "nom de fichier manquant")
		}
		var caseID *int64
		if v, err := strconv.ParseInt(fields["case_id"], 10, 64); err == nil && v > 0 {
			caseID = &v
		}
		name := fields["name"]
		if name == "" {
			name = strings.TrimSuffix(filename, filepath.Ext(filename))
		}
		if err := s.DB.QueryRow(ctx, `INSERT INTO collections (case_id, name, original_filename, hostname, status, uploaded_by)
			VALUES ($1,$2,$3,$4,'uploading',$5) RETURNING id`, caseID, name, filename, fields["hostname"],
			auth.FromContext(ctx).ID).Scan(&id); err != nil {
			return err
		}
		dir := s.Analysis.UploadDir(id)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			cleanup()
			return err
		}
		f, err := os.Create(filepath.Join(dir, filename))
		if err != nil {
			cleanup()
			return err
		}
		h := sha256.New()
		size, err = io.Copy(io.MultiWriter(f, h), part)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			cleanup()
			return httpx.Errorf(http.StatusBadRequest, "upload interrompu : "+err.Error())
		}
		sum = hex.EncodeToString(h.Sum(nil))
	}
	if id == 0 {
		return httpx.Errorf(http.StatusBadRequest, "fichier manquant")
	}
	if pw := fields["password"]; pw != "" {
		if err := os.WriteFile(filepath.Join(s.Analysis.UploadDir(id), ".password"), []byte(pw), 0o600); err != nil {
			cleanup()
			return err
		}
	}
	if _, err := s.DB.Exec(ctx, `UPDATE collections SET status='uploaded', size=$2, sha256=$3 WHERE id=$1`, id, size, sum); err != nil {
		return err
	}
	if _, err := s.Q.Enqueue(ctx, jobs.KindCollectionIngest, analysis.IngestPayload{CollectionID: id}); err != nil {
		return err
	}
	auth.Audit(ctx, s.DB, "collection.upload", filename, map[string]any{"id": id, "size": size, "sha256": sum})
	x, err := scanCollection(s.DB.QueryRow(ctx, collectionSelect+` WHERE x.id=$1`, id))
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusCreated, x)
	return nil
}

func (s *Server) updateCollection(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		Name     *string `json:"name"`
		Hostname *string `json:"hostname"`
		CaseID   *int64  `json:"case_id"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	var caseID any = nil
	setCase := false
	if in.CaseID != nil {
		setCase = true
		if *in.CaseID > 0 {
			caseID = *in.CaseID
		}
	}
	if _, err := s.DB.Exec(r.Context(), `UPDATE collections SET name=COALESCE($2,name), hostname=COALESCE($3,hostname),
		case_id=CASE WHEN $4 THEN $5::bigint ELSE case_id END WHERE id=$1`, id, in.Name, in.Hostname, setCase, caseID); err != nil {
		return err
	}
	return s.getCollection(w, r)
}

func (s *Server) deleteCollection(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		return err
	}
	if _, err := s.DB.Exec(r.Context(), `DELETE FROM collections WHERE id=$1`, id); err != nil {
		return err
	}
	_ = os.RemoveAll(s.Analysis.CollectionDir(id))
	auth.Audit(r.Context(), s.DB, "collection.delete", "", map[string]any{"id": id})
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) analyzeCollection(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		Engines  []string `json:"engines"`
		Reingest bool     `json:"reingest"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	var status string
	if err := s.DB.QueryRow(r.Context(), `SELECT status FROM collections WHERE id=$1`, id).Scan(&status); err != nil {
		return err
	}
	if in.Reingest {
		if status == "extracting" || status == "uploading" {
			return httpx.Errorf(http.StatusConflict, "extraction en cours")
		}
		if _, err := s.Q.Enqueue(r.Context(), jobs.KindCollectionIngest, analysis.IngestPayload{CollectionID: id}); err != nil {
			return err
		}
		w.WriteHeader(http.StatusAccepted)
		return nil
	}
	if status != "ready" {
		return httpx.Errorf(http.StatusConflict, "la collecte n'est pas prête")
	}
	if len(in.Engines) == 0 {
		in.Engines = analysis.Engines
	}
	uid := auth.FromContext(r.Context()).ID
	ids, err := s.Analysis.Start(r.Context(), id, in.Engines, &uid)
	if err != nil {
		return httpx.Errorf(http.StatusBadRequest, err.Error())
	}
	auth.Audit(r.Context(), s.DB, "collection.analyze", "", map[string]any{"id": id, "engines": in.Engines})
	httpx.JSON(w, http.StatusAccepted, map[string]any{"runs": ids})
	return nil
}

type findingRow struct {
	ID        int64           `json:"id"`
	Engine    string          `json:"engine"`
	TS        *time.Time      `json:"ts"`
	Severity  string          `json:"severity"`
	RuleTitle string          `json:"rule_title"`
	RuleID    string          `json:"rule_id"`
	Host      string          `json:"host"`
	Target    string          `json:"target"`
	Data      json.RawMessage `json:"data"`
}

// filterBuilder accumulates SQL conditions with positional arguments.
type filterBuilder struct {
	conds []string
	args  []any
}

func (f *filterBuilder) add(cond string, v ...any) {
	for _, a := range v {
		f.args = append(f.args, a)
		cond = strings.Replace(cond, "?", "$"+strconv.Itoa(len(f.args)), 1)
	}
	f.conds = append(f.conds, cond)
}

func (f *filterBuilder) where() string { return " WHERE " + strings.Join(f.conds, " AND ") }

func parseTimeParam(v string) (time.Time, bool) {
	for _, l := range []string{time.RFC3339, "2006-01-02T15:04", "2006-01-02 15:04:05", "2006-01-02"} {
		if t, err := time.Parse(l, v); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

func (s *Server) listFindings(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		return err
	}
	q := r.URL.Query()
	f := &filterBuilder{}
	f.add("collection_id=?", id)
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
	order := `CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, ts DESC NULLS LAST, id`
	if q.Get("sort") == "time" {
		order = "ts ASC NULLS LAST, id"
	}
	limit, offset := httpx.QueryInt(r, "limit", 100, 1000), httpx.QueryInt(r, "offset", 0, 0)
	var total int64
	if err := s.DB.QueryRow(r.Context(), `SELECT count(*) FROM findings`+f.where(), f.args...).Scan(&total); err != nil {
		return err
	}
	args := append(f.args, limit, offset)
	rows, err := s.DB.Query(r.Context(), fmt.Sprintf(`SELECT id, engine, ts, severity, rule_title, rule_id, host, target, data
		FROM findings %s ORDER BY %s LIMIT $%d OFFSET $%d`, f.where(), order, len(args)-1, len(args)), args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	items := []findingRow{}
	for rows.Next() {
		var x findingRow
		if err := rows.Scan(&x.ID, &x.Engine, &x.TS, &x.Severity, &x.RuleTitle, &x.RuleID, &x.Host, &x.Target, &x.Data); err != nil {
			return err
		}
		items = append(items, x)
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"total": total, "items": items})
	return rows.Err()
}

func like(v string) string {
	v = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(v)
	return "%" + v + "%"
}

func (s *Server) findingsSummary(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		return err
	}
	type ruleHit struct {
		Rule     string     `json:"rule"`
		Engine   string     `json:"engine"`
		Severity string     `json:"severity"`
		Count    int        `json:"count"`
		First    *time.Time `json:"first"`
		Last     *time.Time `json:"last"`
	}
	rows, err := s.DB.Query(r.Context(), `SELECT rule_title, engine, severity, count(*), min(ts), max(ts) FROM findings
		WHERE collection_id=$1 GROUP BY 1,2,3
		ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, count(*) DESC
		LIMIT 500`, id)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []ruleHit{}
	for rows.Next() {
		var h ruleHit
		if err := rows.Scan(&h.Rule, &h.Engine, &h.Severity, &h.Count, &h.First, &h.Last); err != nil {
			return err
		}
		out = append(out, h)
	}
	httpx.JSON(w, http.StatusOK, out)
	return rows.Err()
}

type eventRow struct {
	ID       int64           `json:"id"`
	TS       *time.Time      `json:"ts"`
	Artifact string          `json:"artifact"`
	Message  string          `json:"message"`
	Data     json.RawMessage `json:"data,omitempty"`
}

func (s *Server) timeline(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		return err
	}
	q := r.URL.Query()
	f := &filterBuilder{}
	f.add("collection_id=?", id)
	if v := q["artifact"]; len(v) > 0 {
		f.add("artifact = ANY(?)", v)
	}
	if v := strings.TrimSpace(q.Get("q")); v != "" {
		f.add("message ILIKE ?", like(v))
	}
	if t, ok := parseTimeParam(q.Get("from")); ok {
		f.add("ts >= ?", t)
	}
	if t, ok := parseTimeParam(q.Get("to")); ok {
		f.add("ts <= ?", t)
	}
	if q.Get("dated") == "1" {
		f.add("ts IS NOT NULL")
	}
	order := "ts ASC NULLS LAST, id"
	if q.Get("order") == "desc" {
		order = "ts DESC NULLS LAST, id DESC"
	}
	limit, offset := httpx.QueryInt(r, "limit", 200, 2000), httpx.QueryInt(r, "offset", 0, 0)
	var total int64
	// Cap the count to keep it fast on very large timelines.
	if err := s.DB.QueryRow(r.Context(), `SELECT count(*) FROM (SELECT 1 FROM events`+f.where()+` LIMIT 100001) t`, f.args...).Scan(&total); err != nil {
		return err
	}
	args := append(f.args, limit, offset)
	rows, err := s.DB.Query(r.Context(), fmt.Sprintf(`SELECT id, ts, artifact, message, data FROM events %s ORDER BY %s LIMIT $%d OFFSET $%d`,
		f.where(), order, len(args)-1, len(args)), args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	items := []eventRow{}
	for rows.Next() {
		var e eventRow
		if err := rows.Scan(&e.ID, &e.TS, &e.Artifact, &e.Message, &e.Data); err != nil {
			return err
		}
		items = append(items, e)
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"total": total, "total_capped": total > 100000, "items": items})
	return rows.Err()
}

func (s *Server) timelineArtifacts(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		return err
	}
	rows, err := s.DB.Query(r.Context(), `SELECT artifact, count(*), count(ts), min(ts), max(ts) FROM events WHERE collection_id=$1
		GROUP BY artifact ORDER BY artifact`, id)
	if err != nil {
		return err
	}
	defer rows.Close()
	type art struct {
		Artifact string     `json:"artifact"`
		Count    int        `json:"count"`
		Dated    int        `json:"dated"`
		First    *time.Time `json:"first"`
		Last     *time.Time `json:"last"`
	}
	out := []art{}
	for rows.Next() {
		var a art
		if err := rows.Scan(&a.Artifact, &a.Count, &a.Dated, &a.First, &a.Last); err != nil {
			return err
		}
		out = append(out, a)
	}
	httpx.JSON(w, http.StatusOK, out)
	return rows.Err()
}

func (s *Server) safeCollectionPath(id int64, rel string) (string, error) {
	root := s.Analysis.FilesDir(id)
	if rel == "" || rel == "/" || rel == "." {
		return root, nil
	}
	p, err := archive.SafeJoin(root, rel)
	if err != nil {
		return "", httpx.Errorf(http.StatusBadRequest, "chemin invalide")
	}
	return p, nil
}

func (s *Server) listFiles(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		return err
	}
	rel := r.URL.Query().Get("path")
	p, err := s.safeCollectionPath(id, rel)
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(p)
	if err != nil {
		return httpx.ErrNotFound
	}
	type entry struct {
		Name    string    `json:"name"`
		Path    string    `json:"path"`
		Dir     bool      `json:"dir"`
		Size    int64     `json:"size"`
		ModTime time.Time `json:"mod_time"`
	}
	out := []entry{}
	root := s.Analysis.FilesDir(id)
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || (!e.IsDir() && !info.Mode().IsRegular()) {
			continue
		}
		full := filepath.Join(p, e.Name())
		relp, _ := filepath.Rel(root, full)
		out = append(out, entry{Name: e.Name(), Path: filepath.ToSlash(relp), Dir: e.IsDir(), Size: info.Size(), ModTime: info.ModTime()})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Dir != out[j].Dir {
			return out[i].Dir
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	httpx.JSON(w, http.StatusOK, out)
	return nil
}

func (s *Server) downloadFile(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		return err
	}
	p, err := s.safeCollectionPath(id, r.URL.Query().Get("path"))
	if err != nil {
		return err
	}
	f, err := os.Open(p)
	if err != nil {
		return httpx.ErrNotFound
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return httpx.ErrNotFound
	}
	auth.Audit(r.Context(), s.DB, "collection.file_download", r.URL.Query().Get("path"), map[string]any{"id": id})
	// Evidence is always served as an opaque download, never rendered.
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename=%q`, st.Name()))
	http.ServeContent(w, r, st.Name(), st.ModTime(), f)
	return nil
}
