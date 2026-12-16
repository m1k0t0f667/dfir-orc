package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/hbriffaux/dfir-orc/backend/internal/active"
	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/cases"
	"github.com/hbriffaux/dfir-orc/backend/internal/httpx"
	"github.com/hbriffaux/dfir-orc/backend/internal/jobs"
	"github.com/hbriffaux/dfir-orc/backend/internal/orc"
	"github.com/hbriffaux/dfir-orc/backend/internal/uac"
	"github.com/hbriffaux/dfir-orc/backend/internal/velo"
)

type orcOptions struct {
	orc.Selection
	// "default" keeps the configuration's ruleset, "library" embeds the
	// selected rules from the YARA library.
	YaraMode    string  `json:"yara_mode"`
	YaraRuleIDs []int64 `json:"yara_rule_ids"`
	// IISExtended adds the IIS / Exchange / SharePoint targets (web pages,
	// compiled ASP.NET files, configuration history, HTTPERR...).
	IISExtended bool `json:"iis_extended,omitempty"`
	// IISLogsUnlimited removes the size caps of the stock IIS_log sample
	// (1500 MB in GetThis_Default.xml).
	IISLogsUnlimited bool `json:"iis_logs_unlimited,omitempty"`
	// IISLogsFrom / IISLogsTo (YYYY-MM-DD, inclusive, either optional) only
	// collect the IIS logs of those days, selected by file name.
	IISLogsFrom string `json:"iis_logs_from,omitempty"`
	IISLogsTo   string `json:"iis_logs_to,omitempty"`
	// IISWebConfOff leaves out the archive that reads the IIS configuration
	// on the server and collects the directories it declares (on by
	// default, ADR 0026).
	IISWebConfOff bool `json:"iis_webconf_off,omitempty"`
}

// iisLogs converts and checks the IIS log options.
func (o *orcOptions) iisLogs() (orc.IISLogOptions, error) {
	r := orc.IISLogOptions{Unlimited: o.IISLogsUnlimited}
	for _, f := range []struct {
		in  *string
		out *time.Time
	}{{&o.IISLogsFrom, &r.From}, {&o.IISLogsTo, &r.To}} {
		*f.in = strings.TrimSpace(*f.in)
		if *f.in == "" {
			continue
		}
		t, err := time.Parse(time.DateOnly, *f.in)
		if err != nil {
			return r, fmt.Errorf("date des journaux IIS invalide (AAAA-MM-JJ attendu) : %q", *f.in)
		}
		*f.out = t
	}
	return r, r.Validate()
}

type collectorOptions struct {
	Velociraptor *velo.BuildRequest `json:"velociraptor,omitempty"`
	Orc          *orcOptions        `json:"orc,omitempty"`
	UAC          *uac.Options       `json:"uac,omitempty"`
}

type collectorRow struct {
	ID           int64             `json:"id"`
	CaseID       int64             `json:"case_id"`
	CaseName     string            `json:"case_name"`
	Name         string            `json:"name"`
	Tool         string            `json:"tool"`
	OS           string            `json:"os"`
	Arch         string            `json:"arch"`
	Options      collectorOptions  `json:"options"`
	Status       string            `json:"status"`
	Error        string            `json:"error"`
	Log          string            `json:"log,omitempty"`
	FileName     string            `json:"file_name"`
	FileSize     int64             `json:"file_size"`
	SHA256       string            `json:"sha256"`
	ToolVersions map[string]string `json:"tool_versions"`
	Outdated     bool              `json:"outdated"`
	CreatedBy    string            `json:"created_by"`
	CreatedAt    time.Time         `json:"created_at"`
	BuiltAt      *time.Time        `json:"built_at"`
}

const collectorSelect = `SELECT k.id, k.name, k.tool, k.os, k.arch, k.options, k.status, k.error,
	k.file_name, k.file_size, k.sha256, k.tool_versions, COALESCE(u.username,''), k.created_at, k.built_at
	FROM collectors k LEFT JOIN people u ON u.id=k.created_by WHERE k.deleting_at IS NULL`

func scanCollector(c *cases.Case, sc interface{ Scan(...any) error }) (collectorRow, error) {
	k := collectorRow{CaseID: c.ID, CaseName: c.Name}
	err := sc.Scan(&k.ID, &k.Name, &k.Tool, &k.OS, &k.Arch, &k.Options, &k.Status, &k.Error,
		&k.FileName, &k.FileSize, &k.SHA256, &k.ToolVersions, &k.CreatedBy, &k.CreatedAt, &k.BuiltAt)
	return k, err
}

// markOutdated flags collectors built with older tool/definition versions.
func (s *Server) markOutdated(ctx context.Context, rows []collectorRow) {
	cur := map[string]string{}
	if srcs, err := s.Reg.List(ctx); err == nil {
		for _, src := range srcs {
			if src.Enabled {
				cur[src.ID] = src.CurrentVersion
			}
		}
	}
	for i := range rows {
		if rows[i].Status != "ready" {
			continue
		}
		for id, v := range rows[i].ToolVersions {
			if c, ok := cur[id]; ok && c != "" && c != v {
				rows[i].Outdated = true
			}
		}
	}
}

func (s *Server) listCollectors(w http.ResponseWriter, r *http.Request) error {
	out, err := gather(r.Context(), s.Cases, r.URL.Query().Get("case_id"), func(ctx context.Context, c *cases.Case) ([]collectorRow, error) {
		rows, err := c.DB.Query(ctx, collectorSelect)
		if err != nil {
			return nil, err
		}
		return pgx.CollectRows(rows, func(row pgx.CollectableRow) (collectorRow, error) { return scanCollector(c, row) })
	})
	if err != nil {
		return err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	s.markOutdated(r.Context(), out)
	s.redactCollectors(r, out)
	httpx.JSON(w, http.StatusOK, out)
	return nil
}

func (s *Server) getCollector(w http.ResponseWriter, r *http.Request) error {
	c, id, err := s.pathItem(r, cases.Collector)
	if err != nil {
		return err
	}
	k, err := scanCollector(c, c.DB.QueryRow(r.Context(), collectorSelect+` AND k.id=$1`, id))
	if err != nil {
		return err
	}
	_ = c.DB.QueryRow(r.Context(), `SELECT log FROM collectors WHERE id=$1`, id).Scan(&k.Log)
	list := []collectorRow{k}
	s.markOutdated(r.Context(), list)
	s.redactCollectors(r, list)
	httpx.JSON(w, http.StatusOK, list[0])
	return nil
}

// redactCollectors hides the collection encryption password from those who
// cannot download the collector, which holds it anyway.
func (s *Server) redactCollectors(r *http.Request, rows []collectorRow) {
	for i := range rows {
		if s.Cases.Can(r.Context(), rows[i].CaseID, auth.PermCollectorsWrite) {
			continue
		}
		if v := rows[i].Options.Velociraptor; v != nil && v.Password != "" {
			v.Password = "********"
		}
		if u := rows[i].Options.UAC; u != nil && u.Password != "" {
			u.Password = "********"
		}
	}
}

var reSafeName = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func (s *Server) createCollector(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Name   string           `json:"name"`
		CaseID int64            `json:"case_id"`
		Tool   string           `json:"tool"`
		Opts   collectorOptions `json:"options"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		return httpx.Errorf(http.StatusBadRequest, "nom requis")
	}
	var osName, arch string
	switch in.Tool {
	case "velociraptor":
		if in.Opts.Velociraptor == nil {
			return httpx.Errorf(http.StatusBadRequest, "options Velociraptor manquantes")
		}
		in.Opts.Orc, in.Opts.UAC = nil, nil
		if err := in.Opts.Velociraptor.Normalize(); err != nil {
			return httpx.Errorf(http.StatusBadRequest, err.Error())
		}
		osName, arch = in.Opts.Velociraptor.OS, in.Opts.Velociraptor.Arch
	case "orc":
		if in.Opts.Orc == nil {
			in.Opts.Orc = &orcOptions{}
		}
		in.Opts.Velociraptor, in.Opts.UAC = nil, nil
		if _, err := in.Opts.Orc.iisLogs(); err != nil {
			return httpx.Errorf(http.StatusBadRequest, err.Error())
		}
		osName, arch = "windows", "x86+x64"
	case "uac":
		if in.Opts.UAC == nil {
			in.Opts.UAC = &uac.Options{}
		}
		in.Opts.Velociraptor, in.Opts.Orc = nil, nil
		if err := in.Opts.UAC.Normalize(); err != nil {
			return httpx.Errorf(http.StatusBadRequest, err.Error())
		}
		// A shell script: Linux, macOS, ESXi, AIX, Solaris, BSD, any architecture.
		osName, arch = "unix", "any"
	default:
		return httpx.Errorf(http.StatusBadRequest, "outil inconnu")
	}
	c, err := s.requiredCase(r.Context(), in.CaseID)
	if err != nil {
		return err
	}
	id, err := s.Cases.NewItem(r.Context(), cases.Collector, c.ID)
	if err != nil {
		return err
	}
	if _, err := c.DB.Exec(r.Context(), `INSERT INTO collectors (id, name, tool, os, arch, options, created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7)`, id, in.Name, in.Tool, osName, arch, in.Opts, auth.FromContext(r.Context()).ID); err != nil {
		_ = s.Cases.DropItems(r.Context(), cases.Collector, id)
		return err
	}
	s.Cases.Touch(c.ID)
	if _, err := s.Q.Enqueue(r.Context(), jobs.KindCollectorBuild, map[string]int64{"collector_id": id}); err != nil {
		return err
	}
	s.Cases.Audit(r.Context(), c, "collector.create", in.Name, map[string]any{"id": id, "tool": in.Tool, "os": osName, "arch": arch})
	k, err := scanCollector(c, c.DB.QueryRow(r.Context(), collectorSelect+` AND k.id=$1`, id))
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusCreated, k)
	return nil
}

func (s *Server) rebuildCollector(w http.ResponseWriter, r *http.Request) error {
	c, id, err := s.pathItem(r, cases.Collector)
	if err != nil {
		return err
	}
	tag, err := c.DB.Exec(r.Context(), `UPDATE collectors SET status='queued', error='' WHERE id=$1 AND status IN ('ready','failed') AND deleting_at IS NULL`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return httpx.Errorf(http.StatusConflict, "génération déjà en cours")
	}
	if _, err := s.Q.Enqueue(r.Context(), jobs.KindCollectorBuild, map[string]int64{"collector_id": id}); err != nil {
		return err
	}
	s.Cases.Audit(r.Context(), c, "collector.rebuild", "", map[string]any{"id": id})
	return s.getCollector(w, r)
}

func (s *Server) downloadCollector(w http.ResponseWriter, r *http.Request) error {
	c, id, err := s.pathItem(r, cases.Collector)
	if err != nil {
		return err
	}
	var name, status string
	if err := c.DB.QueryRow(r.Context(), `SELECT file_name, status FROM collectors WHERE id=$1`, id).Scan(&name, &status); err != nil {
		return err
	}
	if status != "ready" || name == "" {
		return httpx.Errorf(http.StatusConflict, "collecteur non disponible")
	}
	path := filepath.Join(c.CollectorDir(id), filepath.Base(name))
	f, err := os.Open(path)
	if err != nil {
		return httpx.ErrNotFound
	}
	defer f.Close()
	st, _ := f.Stat()
	s.Cases.Audit(r.Context(), c, "collector.download", name, map[string]any{"id": id})
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, name))
	http.ServeContent(w, r, name, st.ModTime(), f)
	return nil
}

// AbandonCollector marks a collector given up by the queue as failed.
func (s *Server) AbandonCollector(ctx context.Context, raw json.RawMessage, msg string) {
	var p struct {
		CollectorID int64 `json:"collector_id"`
	}
	if json.Unmarshal(raw, &p) != nil {
		return
	}
	if c, err := s.Cases.ForItem(ctx, cases.Collector, p.CollectorID); err == nil {
		_, _ = c.DB.Exec(ctx, `UPDATE collectors SET status='failed', error=$2 WHERE id=$1`, p.CollectorID, msg)
	}
}

// BuildCollector is the job handler generating a collector binary.
func (s *Server) BuildCollector(ctx context.Context, raw json.RawMessage) error {
	var p struct {
		CollectorID int64 `json:"collector_id"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return err
	}
	ctx, end := s.Analysis.Active.Begin(ctx, active.Collector(p.CollectorID))
	defer end()
	c, err := s.Cases.ForItem(ctx, cases.Collector, p.CollectorID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil // deleted meanwhile
	}
	if err != nil {
		return err
	}
	k, err := scanCollector(c, c.DB.QueryRow(ctx, collectorSelect+` AND k.id=$1`, p.CollectorID))
	if err != nil {
		return err
	}
	_, _ = c.DB.Exec(ctx, `UPDATE collectors SET status='building', error='', log='' WHERE id=$1`, k.ID)
	fail := func(err error) error {
		_, _ = c.DB.Exec(context.WithoutCancel(ctx), `UPDATE collectors SET status='failed', error=$2 WHERE id=$1`, k.ID, err.Error())
		return err
	}
	dir := c.CollectorDir(k.ID)
	_ = os.RemoveAll(dir)
	base := reSafeName.ReplaceAllString(k.Name, "_")
	var (
		path, fileName, log string
		versions            map[string]string
	)
	switch k.Tool {
	case "velociraptor":
		base = fmt.Sprintf("%s_%s_%s", base, k.OS, k.Arch)
		req := *k.Options.Velociraptor
		if req.EncryptionKeyID != 0 {
			cert, err := s.certificatePEM(ctx, req.EncryptionKeyID)
			if err != nil {
				return fail(fmt.Errorf("certificat de scellement introuvable (supprimé ?)"))
			}
			req.Certificate = cert
		}
		res, err := s.Velo.Build(ctx, req, dir, base)
		if err != nil {
			return fail(err)
		}
		path, fileName, log, versions = res.Path, res.FileName, res.Log, res.Versions
	case "orc":
		opts := k.Options.Orc
		iisLogs, err := opts.iisLogs()
		if err != nil {
			return fail(err)
		}
		req := orc.BuildRequest{Selection: opts.Selection, IISExtended: opts.IISExtended, IISLogs: iisLogs,
			WebConf: !opts.IISWebConfOff}
		if opts.YaraMode == "library" && len(opts.YaraRuleIDs) > 0 {
			rules, err := s.yaraContent(ctx, opts.YaraRuleIDs)
			if err != nil {
				return fail(err)
			}
			req.YaraRules = rules
		}
		res, err := s.Orc.Build(ctx, req, dir, "DFIR-ORC_"+base)
		if err != nil {
			return fail(err)
		}
		path, fileName, log, versions = res.Path, res.FileName, res.Log, res.Versions
	case "uac":
		if k.Options.UAC == nil {
			return fail(fmt.Errorf("options UAC manquantes"))
		}
		res, err := s.UAC.Build(ctx, *k.Options.UAC, dir, base+"_uac")
		if err != nil {
			return fail(err)
		}
		path, fileName, log, versions = res.Path, res.FileName, res.Log, res.Versions
	default:
		return fail(fmt.Errorf("outil inconnu %s", k.Tool))
	}
	sum, size, err := hashFile(path)
	if err != nil {
		return fail(err)
	}
	if len(log) > 64<<10 {
		log = log[len(log)-64<<10:]
	}
	_, err = c.DB.Exec(ctx, `UPDATE collectors SET status='ready', file_name=$2, file_size=$3, sha256=$4, tool_versions=$5,
		log=$6, built_at=now() WHERE id=$1`, k.ID, fileName, size, sum, versions, log)
	return err
}

func (s *Server) yaraContent(ctx context.Context, ids []int64) (string, error) {
	rows, err := s.DB.Query(ctx, `SELECT name, content FROM yara_rules WHERE id = ANY($1) ORDER BY id`, ids)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var b strings.Builder
	for rows.Next() {
		var name, content string
		if err := rows.Scan(&name, &content); err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "// ---- %s\n%s\n\n", name, content)
	}
	return b.String(), rows.Err()
}

func hashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), n, err
}

func (s *Server) veloCatalog(w http.ResponseWriter, r *http.Request) error {
	cat := s.Velo.Catalog()
	if cat == nil {
		return httpx.Errorf(http.StatusServiceUnavailable, "catalogue Velociraptor pas encore disponible (installation des sources en cours)")
	}
	type target struct{ OS, Arch, Label string }
	targets := []target{}
	for _, t := range velo.Targets {
		targets = append(targets, target{t.OS, t.Arch, t.Label})
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"catalog": cat, "targets": targets})
	return nil
}

func (s *Server) veloCatalogRefresh(w http.ResponseWriter, r *http.Request) error {
	if _, err := s.Q.EnqueueUnique(r.Context(), jobs.KindVeloCatalog, map[string]any{}); err != nil {
		return err
	}
	w.WriteHeader(http.StatusAccepted)
	return nil
}

func (s *Server) orcProfile(w http.ResponseWriter, r *http.Request) error {
	info, err := s.Orc.Info(r.Context())
	if err != nil {
		return httpx.Errorf(http.StatusServiceUnavailable, err.Error())
	}
	httpx.JSON(w, http.StatusOK, info)
	return nil
}

func (s *Server) uacProfiles(w http.ResponseWriter, r *http.Request) error {
	info, err := s.UAC.Info(r.Context())
	if err != nil {
		return httpx.Errorf(http.StatusServiceUnavailable, err.Error())
	}
	httpx.JSON(w, http.StatusOK, info)
	return nil
}
