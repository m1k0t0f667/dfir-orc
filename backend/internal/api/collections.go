package api

import (
	"context"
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

	"github.com/jackc/pgx/v5"

	"github.com/hbriffaux/dfir-orc/backend/internal/active"
	"github.com/hbriffaux/dfir-orc/backend/internal/analysis"
	"github.com/hbriffaux/dfir-orc/backend/internal/archive"
	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/cases"
	"github.com/hbriffaux/dfir-orc/backend/internal/httpx"
	"github.com/hbriffaux/dfir-orc/backend/internal/jobs"
)

type collectionRow struct {
	ID               int64           `json:"id"`
	CaseID           int64           `json:"case_id"`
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

const collectionSelect = `SELECT x.id, x.name, x.original_filename, x.format, x.hostname, x.os,
	x.status, x.error, x.size, x.sha256, x.meta, COALESCE(u.username,''), x.created_at,
	(SELECT COALESCE(jsonb_object_agg(severity, n), '{}') FROM (SELECT severity, count(*) n FROM findings_triaged f WHERE f.collection_id=x.id AND ` + cases.OpenFindings + ` GROUP BY severity) s),
	(SELECT count(*) FROM analysis_runs r WHERE r.collection_id=x.id AND r.status IN ('queued','running'))
	FROM collections x LEFT JOIN people u ON u.id=x.uploaded_by WHERE x.deleting_at IS NULL`

func scanCollection(c *cases.Case, sc interface{ Scan(...any) error }) (collectionRow, error) {
	x := collectionRow{CaseID: c.ID, CaseName: c.Name}
	err := sc.Scan(&x.ID, &x.Name, &x.OriginalFilename, &x.Format, &x.Hostname, &x.OS,
		&x.Status, &x.Error, &x.Size, &x.SHA256, &x.Meta, &x.UploadedBy, &x.CreatedAt, &x.Findings, &x.ActiveRuns)
	return x, err
}

func (s *Server) listCollections(w http.ResponseWriter, r *http.Request) error {
	out, err := gather(r.Context(), s.Cases, r.URL.Query().Get("case_id"), func(ctx context.Context, c *cases.Case) ([]collectionRow, error) {
		rows, err := c.DB.Query(ctx, collectionSelect)
		if err != nil {
			return nil, err
		}
		return pgx.CollectRows(rows, func(row pgx.CollectableRow) (collectionRow, error) {
			x, err := scanCollection(c, row)
			x.Meta = nil
			return x, err
		})
	})
	if err != nil {
		return err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	httpx.JSON(w, http.StatusOK, out)
	return nil
}

func (s *Server) getCollection(w http.ResponseWriter, r *http.Request) error {
	c, id, err := s.pathItem(r, cases.Collection)
	if err != nil {
		return err
	}
	ctx := r.Context()
	x, err := scanCollection(c, c.DB.QueryRow(ctx, collectionSelect+` AND x.id=$1`, id))
	if err != nil {
		return err
	}
	_ = c.DB.QueryRow(ctx, `SELECT count(*) FROM events WHERE collection_id=$1`, id).Scan(&x.Events)
	rows, err := c.DB.Query(ctx, `SELECT DISTINCT ON (engine) id, engine, status, source_versions, stats, error, created_at, started_at, finished_at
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
	if x.Outdated, err = s.Analysis.Outdated(ctx, c, id); err != nil {
		return err
	}
	httpx.JSON(w, http.StatusOK, x)
	return nil
}

func (s *Server) getRun(w http.ResponseWriter, r *http.Request) error {
	c, id, err := s.pathItem(r, cases.Collection)
	if err != nil {
		return err
	}
	run, err := httpx.PathID(r, "run")
	if err != nil {
		return err
	}
	var rr runRow
	err = c.DB.QueryRow(r.Context(), `SELECT id, engine, status, source_versions, stats, error, log, created_at, started_at, finished_at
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
		c        *cases.Case
		id       int64
		filename string
		size     int64
		sum      string
	)
	cleanup := func() {
		if id != 0 {
			_ = os.RemoveAll(c.CollectionDir(id))
			_, _ = c.DB.Exec(context.WithoutCancel(ctx), `DELETE FROM collections WHERE id=$1`, id)
			_ = s.Cases.DropItems(ctx, cases.Collection, id)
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
		caseID, _ := strconv.ParseInt(fields["case_id"], 10, 64)
		if c, err = s.requiredCase(ctx, caseID); err != nil {
			return err
		}
		name := fields["name"]
		if name == "" {
			name = strings.TrimSuffix(filename, filepath.Ext(filename))
		}
		if id, err = s.Cases.NewItem(ctx, cases.Collection, c.ID); err != nil {
			return err
		}
		// From here on a deletion of the collection stops the upload.
		var end func()
		ctx, end = s.Analysis.Active.Begin(ctx, active.Collection(id))
		defer end()
		if gone, err := s.Cases.Deleting(ctx, cases.Collection, id); err != nil || gone {
			return httpx.Errorf(http.StatusConflict, "collecte supprimée pendant l'envoi")
		}
		if _, err := c.DB.Exec(ctx, `INSERT INTO collections (id, name, original_filename, hostname, status, uploaded_by)
			VALUES ($1,$2,$3,$4,'uploading',$5)`, id, name, filename, fields["hostname"], auth.FromContext(ctx).ID); err != nil {
			cleanup()
			return err
		}
		dir := c.UploadDir(id)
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
		size, err = io.Copy(io.MultiWriter(f, h), active.Reader(ctx, part))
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
		if err := os.WriteFile(filepath.Join(c.UploadDir(id), ".password"), []byte(pw), 0o600); err != nil {
			cleanup()
			return err
		}
	}
	if _, err := c.DB.Exec(ctx, `UPDATE collections SET status='uploaded', size=$2, sha256=$3 WHERE id=$1`, id, size, sum); err != nil {
		return err
	}
	if _, err := s.Q.Enqueue(ctx, jobs.KindCollectionIngest, analysis.IngestPayload{CollectionID: id}); err != nil {
		return err
	}
	s.Cases.Touch(c.ID)
	s.Cases.Audit(ctx, c, "collection.upload", filename, map[string]any{"id": id, "size": size, "sha256": sum})
	x, err := scanCollection(c, c.DB.QueryRow(ctx, collectionSelect+` AND x.id=$1`, id))
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusCreated, x)
	return nil
}

func (s *Server) updateCollection(w http.ResponseWriter, r *http.Request) error {
	c, id, err := s.pathItem(r, cases.Collection)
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
	ctx := r.Context()
	if in.Name != nil || in.Hostname != nil {
		tag, err := c.DB.Exec(ctx, `UPDATE collections SET name=COALESCE($2,name), hostname=COALESCE($3,hostname)
			WHERE id=$1 AND status <> 'moving'`, id, in.Name, in.Hostname)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return httpx.Errorf(http.StatusConflict, "collecte en cours de déplacement")
		}
		s.Cases.Touch(c.ID)
	}
	if in.CaseID != nil && *in.CaseID != c.ID {
		if *in.CaseID <= 0 {
			return httpx.Errorf(http.StatusBadRequest, "une collecte appartient toujours à un dossier")
		}
		if err := s.Mover.Request(ctx, c, id, *in.CaseID); err != nil {
			return err
		}
		s.Cases.Audit(ctx, c, "collection.move", "", map[string]any{"id": id, "from_case_id": c.ID, "to_case_id": *in.CaseID})
	}
	return s.getCollection(w, r)
}

func (s *Server) analyzeCollection(w http.ResponseWriter, r *http.Request) error {
	c, id, err := s.pathItem(r, cases.Collection)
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
	if err := c.DB.QueryRow(r.Context(), `SELECT status FROM collections WHERE id=$1`, id).Scan(&status); err != nil {
		return err
	}
	if in.Reingest {
		tag, err := c.DB.Exec(r.Context(), `UPDATE collections SET status='uploaded', error='' WHERE id=$1 AND status NOT IN ('extracting','uploading','moving')`, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return httpx.Errorf(http.StatusConflict, "extraction ou déplacement en cours")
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
		in.Engines = analysis.PrimaryEngines
	}
	uid := auth.FromContext(r.Context()).ID
	ids, err := s.Analysis.Start(r.Context(), c, id, in.Engines, &uid)
	if err != nil {
		return httpx.Errorf(http.StatusBadRequest, err.Error())
	}
	s.Cases.Audit(r.Context(), c, "collection.analyze", "", map[string]any{"id": id, "engines": in.Engines})
	httpx.JSON(w, http.StatusAccepted, map[string]any{"runs": ids})
	return nil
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

func (f *filterBuilder) where() string {
	if len(f.conds) == 0 {
		return ""
	}
	return " WHERE " + strings.Join(f.conds, " AND ")
}

func parseTimeParam(v string) (time.Time, bool) {
	for _, l := range []string{time.RFC3339, "2006-01-02T15:04", "2006-01-02 15:04:05", "2006-01-02"} {
		if t, err := time.Parse(l, v); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

func like(v string) string {
	v = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(v)
	return "%" + v + "%"
}

type eventRow struct {
	ID       int64           `json:"id"`
	TS       *time.Time      `json:"ts"`
	Artifact string          `json:"artifact"`
	Message  string          `json:"message"`
	Data     json.RawMessage `json:"data,omitempty"`
}

func (s *Server) timeline(w http.ResponseWriter, r *http.Request) error {
	c, id, err := s.pathItem(r, cases.Collection)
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
	if err := c.DB.QueryRow(r.Context(), `SELECT count(*) FROM (SELECT 1 FROM events`+f.where()+` LIMIT 100001) t`, f.args...).Scan(&total); err != nil {
		return err
	}
	args := append(f.args, limit, offset)
	rows, err := c.DB.Query(r.Context(), fmt.Sprintf(`SELECT id, ts, artifact, message, data FROM events %s ORDER BY %s LIMIT $%d OFFSET $%d`,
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
	c, id, err := s.pathItem(r, cases.Collection)
	if err != nil {
		return err
	}
	rows, err := c.DB.Query(r.Context(), `SELECT artifact, count(*), count(ts), min(ts), max(ts) FROM events WHERE collection_id=$1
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

func safeCollectionPath(c *cases.Case, id int64, rel string) (string, error) {
	root := c.FilesDir(id)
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
	c, id, err := s.pathItem(r, cases.Collection)
	if err != nil {
		return err
	}
	rel := r.URL.Query().Get("path")
	p, err := safeCollectionPath(c, id, rel)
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
	root := c.FilesDir(id)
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
	c, id, err := s.pathItem(r, cases.Collection)
	if err != nil {
		return err
	}
	p, err := safeCollectionPath(c, id, r.URL.Query().Get("path"))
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
	s.Cases.Audit(r.Context(), c, "collection.file_download", r.URL.Query().Get("path"), map[string]any{"id": id})
	// Evidence is always served as an opaque download, never rendered.
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename=%q`, st.Name()))
	http.ServeContent(w, r, st.Name(), st.ModTime(), f)
	return nil
}

// unlockCollection extracts the password-protected archives that ingestion
// left aside (GetThis_Protected.7z, GetSamples.7z...), then reruns the analyses (ADR 0014).
// The password only transits through a 0600 file read and removed by the
// job; it is never stored nor written to the audit log.
func (s *Server) unlockCollection(w http.ResponseWriter, r *http.Request) error {
	c, id, err := s.pathItem(r, cases.Collection)
	if err != nil {
		return err
	}
	var in struct {
		Password string `json:"password"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if in.Password == "" {
		return httpx.Errorf(http.StatusBadRequest, "mot de passe requis")
	}
	ctx := r.Context()
	var status string
	var metaRaw []byte
	if err := c.DB.QueryRow(ctx, `SELECT status, meta FROM collections WHERE id=$1`, id).Scan(&status, &metaRaw); err != nil {
		return err
	}
	meta := map[string]any{}
	_ = json.Unmarshal(metaRaw, &meta)
	archives := analysis.ProtectedArchives(meta)
	if len(archives) == 0 {
		return httpx.Errorf(http.StatusConflict, "aucune archive protégée dans cette collecte")
	}
	if status != "ready" {
		return httpx.Errorf(http.StatusConflict, "la collecte n'est pas prête")
	}
	dir := c.UploadDir(id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	pwFile := filepath.Join(dir, analysis.UnlockPasswordFile)
	if err := os.WriteFile(pwFile, []byte(in.Password), 0o600); err != nil {
		return err
	}
	tag, err := c.DB.Exec(ctx, `UPDATE collections SET status='extracting' WHERE id=$1 AND status='ready'`, id)
	if err != nil || tag.RowsAffected() == 0 {
		_ = os.Remove(pwFile)
		if err != nil {
			return err
		}
		return httpx.Errorf(http.StatusConflict, "la collecte n'est pas prête")
	}
	uid := auth.FromContext(ctx).ID
	if _, err := s.Q.Enqueue(ctx, jobs.KindCollectionUnlock, analysis.UnlockPayload{CollectionID: id, UserID: &uid}); err != nil {
		_ = os.Remove(pwFile)
		_, _ = c.DB.Exec(context.WithoutCancel(ctx), `UPDATE collections SET status='ready' WHERE id=$1`, id)
		return err
	}
	s.Cases.Audit(ctx, c, "collection.unlock", "", map[string]any{"id": id, "archives": archives})
	x, err := scanCollection(c, c.DB.QueryRow(ctx, collectionSelect+` AND x.id=$1`, id))
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusAccepted, x)
	return nil
}
