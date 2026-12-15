// Package analysis ingests collections and runs the detection engines.
package analysis

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hbriffaux/dfir-orc/backend/internal/active"
	"github.com/hbriffaux/dfir-orc/backend/internal/jobs"
	"github.com/hbriffaux/dfir-orc/backend/internal/linuxlogs"
	"github.com/hbriffaux/dfir-orc/backend/internal/sealing"
	"github.com/hbriffaux/dfir-orc/backend/internal/sources"
	"github.com/hbriffaux/dfir-orc/backend/internal/weblogs"
)

const (
	EngineTimeline  = "timeline"
	EngineHayabusa  = "hayabusa"
	EngineChainsaw  = "chainsaw"
	EngineYara      = "yara"
	EngineWebLogs   = "weblogs"
	EngineLinuxLogs = "linuxlogs"
	EngineIOC       = "ioc"
	EngineMemory    = "memory"
)

var Engines = []string{EngineTimeline, EngineHayabusa, EngineChainsaw, EngineYara, EngineWebLogs, EngineLinuxLogs, EngineMemory, EngineIOC}

// PrimaryEngines run on the collection itself. The IOC engine reads their
// output and is chained after each of them (ADR 0011).
var PrimaryEngines = []string{EngineTimeline, EngineHayabusa, EngineChainsaw, EngineYara, EngineWebLogs, EngineLinuxLogs, EngineMemory}

// EngineRoles lists the sources an engine depends on: when one of them gets
// a new version, results produced by that engine are outdated.
var EngineRoles = map[string][]string{
	EngineHayabusa:  {sources.RoleHayabusaBin, sources.RoleHayabusaRules},
	EngineChainsaw:  {sources.RoleChainsawBin, sources.RoleChainsawRules, sources.RoleSigmaRules},
	EngineYara:      {sources.RoleYaraRules},
	EngineWebLogs:   {sources.RoleSigmaRules},
	EngineLinuxLogs: {sources.RoleSigmaRules},
	EngineMemory:    {sources.RoleVolatility, sources.RoleVolatilitySymbols},
}

// Version entries of the rules embedded in the binary.
const (
	platformRulesKey      = "platform-weblog-rules"
	platformLinuxRulesKey = "platform-linux-rules"
)

// platformVersions returns the version entries of the rules an engine
// embeds in the binary (none for most engines).
func platformVersions(engine string) map[string]string {
	switch engine {
	case EngineWebLogs:
		return map[string]string{platformRulesKey: weblogs.PlatformRulesVersion()}
	case EngineLinuxLogs:
		return map[string]string{platformLinuxRulesKey: linuxlogs.PlatformRulesVersion()}
	}
	return nil
}

func ValidEngine(e string) bool {
	for _, x := range Engines {
		if x == e {
			return true
		}
	}
	return false
}

type Service struct {
	DB   *pgxpool.Pool
	Reg  *sources.Registry
	Q    *jobs.Queue
	Yara *Yara
	Root string // collections root
	// MinFreeBytes: analyses and extractions stop below this free space on
	// the data disk (0 disables the check).
	MinFreeBytes uint64
	// Vol configures the memory engine (Volatility 3).
	Vol VolatilityConfig
	// Active lets a deletion stop the work in progress on a collection.
	Active *active.Registry
}

func (s *Service) CollectionDir(id int64) string { return filepath.Join(s.Root, fmt.Sprint(id)) }
func (s *Service) FilesDir(id int64) string      { return filepath.Join(s.CollectionDir(id), "files") }
func (s *Service) UploadDir(id int64) string     { return filepath.Join(s.CollectionDir(id), "upload") }

type IngestPayload struct {
	CollectionID int64 `json:"collection_id"`
}

type RunPayload struct {
	RunID int64 `json:"run_id"`
}

// AbandonIngest marks the collection of an ingestion job given up by the
// queue (see jobs.AbandonFunc) as failed.
func (s *Service) AbandonIngest(ctx context.Context, raw json.RawMessage, msg string) {
	var p IngestPayload
	if json.Unmarshal(raw, &p) == nil {
		_, _ = s.DB.Exec(ctx, `UPDATE collections SET status='failed', error=$2 WHERE id=$1`, p.CollectionID, msg)
	}
}

// AbandonRun marks an analysis run given up by the queue as failed.
func (s *Service) AbandonRun(ctx context.Context, raw json.RawMessage, msg string) {
	var p RunPayload
	if json.Unmarshal(raw, &p) == nil {
		_, _ = s.DB.Exec(ctx, `UPDATE analysis_runs SET status='failed', error=$2, finished_at=now() WHERE id=$1`, p.RunID, msg)
	}
}

// Ingest extracts and identifies an uploaded collection, then starts every
// analysis engine.
func (s *Service) Ingest(ctx context.Context, raw json.RawMessage) error {
	var p IngestPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return err
	}
	var name string
	var uploadedBy *int64
	ctx, end := s.Active.Begin(ctx, active.Collection(p.CollectionID))
	defer end()
	err := s.DB.QueryRow(ctx, `SELECT original_filename, uploaded_by FROM collections WHERE id=$1 AND deleting_at IS NULL`, p.CollectionID).Scan(&name, &uploadedBy)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil // deleted meanwhile
	}
	if err != nil {
		return err
	}
	if err := s.diskGuard(); err != nil {
		_, _ = s.DB.Exec(ctx, `UPDATE collections SET status='failed', error=$2 WHERE id=$1`, p.CollectionID, err.Error())
		return err
	}
	_, _ = s.DB.Exec(ctx, `UPDATE collections SET status='extracting', error='' WHERE id=$1`, p.CollectionID)
	pwFile := filepath.Join(s.UploadDir(p.CollectionID), ".password")
	pw, _ := os.ReadFile(pwFile)
	files := s.FilesDir(p.CollectionID)
	_ = os.RemoveAll(files)
	keys, err := LoadKeys(ctx, s.DB)
	if err != nil {
		return err
	}
	det, err := unpack(ctx, filepath.Join(s.UploadDir(p.CollectionID), filepath.Base(name)), files, strings.TrimSpace(string(pw)), keys)
	_ = os.Remove(pwFile)
	if err != nil {
		_, _ = s.DB.Exec(context.WithoutCancel(ctx), `UPDATE collections SET status='failed', error=$2 WHERE id=$1`, p.CollectionID, err.Error())
		return err
	}
	meta, _ := json.Marshal(det.Meta)
	_, err = s.DB.Exec(ctx, `UPDATE collections SET status='ready', format=$2,
		hostname=CASE WHEN $3 <> '' THEN $3 ELSE hostname END, os=CASE WHEN $4 <> '' THEN $4 ELSE os END, meta=$5
		WHERE id=$1`, p.CollectionID, det.Format, det.Hostname, det.OS, meta)
	if err != nil {
		return err
	}
	_, err = s.Start(ctx, p.CollectionID, PrimaryEngines, uploadedBy)
	return err
}

// LoadKeys returns the sealing certificates (with private keys when set).
func LoadKeys(ctx context.Context, db *pgxpool.Pool) ([]sealing.Key, error) {
	rows, err := db.Query(ctx, `SELECT id, name, certificate, private_key FROM encryption_keys ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []sealing.Key
	for rows.Next() {
		var k sealing.Key
		if err := rows.Scan(&k.ID, &k.Name, &k.Certificate, &k.PrivateKey); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// Start queues analysis runs for a collection.
func (s *Service) Start(ctx context.Context, collectionID int64, engines []string, userID *int64) ([]int64, error) {
	var ids []int64
	for _, e := range engines {
		if !ValidEngine(e) {
			return nil, fmt.Errorf("moteur inconnu %q", e)
		}
		// Skip if an identical run is already waiting.
		var pending int64
		err := s.DB.QueryRow(ctx, `SELECT id FROM analysis_runs WHERE collection_id=$1 AND engine=$2 AND status='queued' LIMIT 1`,
			collectionID, e).Scan(&pending)
		if err == nil {
			ids = append(ids, pending)
			continue
		}
		var id int64
		if err := s.DB.QueryRow(ctx, `INSERT INTO analysis_runs (collection_id, engine, created_by) VALUES ($1,$2,$3) RETURNING id`,
			collectionID, e, userID).Scan(&id); err != nil {
			return nil, err
		}
		if _, err := s.Q.Enqueue(ctx, jobs.KindAnalysisRun, RunPayload{RunID: id}); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, nil
}

// Run executes one analysis run.
func (s *Service) Run(ctx context.Context, raw json.RawMessage) error {
	var p RunPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return err
	}
	var (
		collID         int64
		engine, status string
		format, host   string
	)
	err := s.DB.QueryRow(ctx, `SELECT collection_id FROM analysis_runs WHERE id=$1`, p.RunID).Scan(&collID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil // collection deleted meanwhile
	}
	if err != nil {
		return err
	}
	ctx, end := s.Active.Begin(ctx, active.Collection(collID))
	defer end()
	err = s.DB.QueryRow(ctx, `SELECT r.engine, c.status, c.format, c.hostname
		FROM analysis_runs r JOIN collections c ON c.id=r.collection_id WHERE r.id=$1 AND c.deleting_at IS NULL`, p.RunID).
		Scan(&engine, &status, &format, &host)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil // collection deleted meanwhile
	}
	if err != nil {
		return err
	}
	if status != "ready" {
		_, _ = s.DB.Exec(ctx, `UPDATE analysis_runs SET status='failed', error='collection non prête', finished_at=now() WHERE id=$1`, p.RunID)
		return nil
	}
	_, _ = s.DB.Exec(ctx, `UPDATE analysis_runs SET status='running', started_at=now(), error='' WHERE id=$1`, p.RunID)
	if err := s.diskGuard(); err != nil {
		return s.finish(ctx, p.RunID, collID, engine, nil, nil, "", err)
	}

	var log strings.Builder
	dir := s.FilesDir(collID)
	work, err := os.MkdirTemp(s.CollectionDir(collID), "run-")
	if err != nil {
		return s.finish(ctx, p.RunID, collID, engine, nil, nil, "", err)
	}
	defer os.RemoveAll(work)

	versions := map[string]string{}
	if roles := EngineRoles[engine]; len(roles) > 0 {
		if versions, err = s.Reg.VersionsFor(ctx, roles...); err != nil {
			return s.finish(ctx, p.RunID, collID, engine, nil, nil, "", err)
		}
	}
	var stats map[string]any
	switch engine {
	case EngineTimeline:
		sink := s.newEventWriter(ctx, collID, p.RunID)
		var per map[string]int
		switch format {
		case FormatVelociraptor:
			per, err = timelineVelociraptor(ctx, dir, sink, &log)
		case FormatUAC:
			per, err = timelineUAC(ctx, dir, sink, &log)
		default:
			per, err = timelineFiles(ctx, dir, sink, &log)
		}
		if ferr := sink.flush(); err == nil {
			err = ferr
		}
		stats = map[string]any{"events": sink.total, "artifacts": per}
		versions["parser"] = "1"
	case EngineHayabusa, EngineChainsaw:
		if !hasEVTX(dir) {
			return s.finishSkipped(ctx, p.RunID, versions, "aucun journal EVTX dans la collecte")
		}
		evtxDir := filepath.Join(work, "evtx")
		evtxFiles, prepErr := prepareEVTXView(dir, evtxDir)
		if prepErr != nil {
			return s.finish(ctx, p.RunID, collID, engine, versions, nil, log.String(), prepErr)
		}
		sink := newFindingWriter(ctx, s.DB, collID, p.RunID, engine)
		if engine == EngineHayabusa {
			stats, err = runHayabusa(ctx, s.Reg, evtxDir, work, sink, &log)
		} else {
			var extra []sources.Installed
			var cv string
			if extra, cv, err = writeCustomSigma(ctx, s.DB, work, EngineChainsaw); err != nil {
				return s.finish(ctx, p.RunID, collID, engine, versions, nil, "", err)
			}
			if cv != "" {
				versions[customSigmaKey] = cv
			}
			stats, err = runChainsaw(ctx, s.Reg, extra, evtxDir, work, sink, &log)
		}
		if stats == nil {
			stats = map[string]any{}
		}
		stats["evtx_files"] = evtxFiles
		if ferr := sink.flush(); err == nil {
			err = ferr
		}
	case EngineYara:
		sink := newFindingWriter(ctx, s.DB, collID, p.RunID, engine)
		target := dir
		if format == FormatVelociraptor && dirExists(filepath.Join(dir, "uploads")) {
			target = filepath.Join(dir, "uploads")
		}
		var rsVersion string
		stats, rsVersion, err = runYara(ctx, s.Yara, target, host, sink, &log)
		if ferr := sink.flush(); err == nil {
			err = ferr
		}
		if yv, verr := s.Yara.Versions(ctx); verr == nil {
			versions = yv
		}
		versions["ruleset"] = rsVersion
	case EngineWebLogs, EngineLinuxLogs:
		events := s.newEventWriter(ctx, collID, p.RunID)
		findings := newFindingWriter(ctx, s.DB, collID, p.RunID, engine)
		run := runWebLogs
		if engine == EngineLinuxLogs {
			run = runLinuxLogs
		}
		var skip string
		extra, cv, cerr := writeCustomSigma(ctx, s.DB, work, engine)
		if cerr != nil {
			return s.finish(ctx, p.RunID, collID, engine, versions, nil, "", cerr)
		}
		if cv != "" {
			versions[customSigmaKey] = cv
		}
		stats, skip, err = run(ctx, s.Reg, extra, dir, host, events, findings, &log)
		if ferr := events.flush(); err == nil {
			err = ferr
		}
		if ferr := findings.flush(); err == nil {
			err = ferr
		}
		for k, v := range platformVersions(engine) {
			versions[k] = v
		}
		if err == nil && skip != "" {
			return s.finishSkipped(ctx, p.RunID, versions, skip)
		}
	case EngineMemory:
		images := findMemoryImages(dir)
		if len(images) == 0 {
			return s.finishSkipped(ctx, p.RunID, versions, "aucune image mémoire dans la collecte")
		}
		vol, verr := s.Reg.Primary(ctx, sources.RoleVolatility)
		if verr != nil {
			return s.finish(ctx, p.RunID, collID, engine, versions, nil, "", verr)
		}
		var symbolDirs []string
		if syms, _ := s.Reg.ByRole(ctx, sources.RoleVolatilitySymbols); len(syms) > 0 {
			for _, x := range syms {
				symbolDirs = append(symbolDirs, x.Dir)
			}
		}
		if s.Vol.CacheDir != "" {
			_ = os.MkdirAll(s.Vol.CacheDir, 0o755)
		}
		// Process memory is scanned with the same YARA rule set as files;
		// without it the rest of the analysis still runs.
		yaraRules := ""
		if s.Yara != nil {
			if rs, yerr := s.Yara.Ensure(ctx); yerr == nil {
				yaraRules = rs.Path
				versions["ruleset"] = rs.Version
				if yv, verr := s.Yara.Versions(ctx); verr == nil {
					for k, v := range yv {
						versions[k] = v
					}
				}
			} else {
				fmt.Fprintf(&log, "YARA en mémoire désactivé : %v\n", yerr)
			}
		}
		events := s.newEventWriter(ctx, collID, p.RunID)
		findings := newFindingWriter(ctx, s.DB, collID, p.RunID, engine)
		var results []imageResult
		stats, results, err = runMemory(ctx, newVolRunner(vol, symbolDirs, s.Vol, work), dir, host, images, yaraRules, events, findings, &log)
		if ferr := events.flush(); err == nil {
			err = ferr
		}
		if ferr := findings.flush(); err == nil {
			err = ferr
		}
		// A bare memory image has no OS until Volatility identifies it.
		if err == nil && len(results) > 0 {
			osName := results[0].OS
			if osName == "mac" {
				osName = "darwin"
			}
			_, _ = s.DB.Exec(ctx, `UPDATE collections SET os=$2 WHERE id=$1 AND os=''`, collID, osName)
			if h := results[0].Hostname; h != "" {
				_, _ = s.DB.Exec(ctx, `UPDATE collections SET hostname=$2 WHERE id=$1 AND hostname=''`, collID, h)
			}
		}
	case EngineIOC:
		var list []IOC
		if list, err = ApplicableIOCs(ctx, s.DB, collID); err != nil {
			return s.finish(ctx, p.RunID, collID, engine, nil, nil, "", err)
		}
		versions["iocs"] = iocSetVersion(list)
		sink := newFindingWriter(ctx, s.DB, collID, p.RunID, engine)
		stats, err = runIOC(ctx, s.DB, collID, host, list, sink, &log)
		if ferr := sink.flush(); err == nil {
			err = ferr
		}
	}
	return s.finish(ctx, p.RunID, collID, engine, versions, stats, log.String(), err)
}

func (s *Service) finishSkipped(ctx context.Context, runID int64, versions map[string]string, reason string) error {
	v, _ := json.Marshal(versions)
	st, _ := json.Marshal(map[string]any{"skipped": reason})
	_, err := s.DB.Exec(ctx, `UPDATE analysis_runs SET status='skipped', source_versions=$2, stats=$3, log=$4, finished_at=now() WHERE id=$1`,
		runID, v, st, reason)
	return err
}

func (s *Service) finish(ctx context.Context, runID, collID int64, engine string, versions map[string]string, stats map[string]any, log string, runErr error) error {
	ctx = context.WithoutCancel(ctx)
	if versions == nil {
		versions = map[string]string{}
	}
	v, _ := json.Marshal(versions)
	st, _ := json.Marshal(stats)
	if stats == nil {
		st = []byte("{}")
	}
	st = sanitizeJSON(st)
	log = pgText(log)
	if len(log) > 64<<10 {
		cut := len(log) - 64<<10
		for cut < len(log) && !utf8.RuneStart(log[cut]) {
			cut++
		}
		log = "…" + log[cut:]
	}
	if runErr != nil {
		// Drop partial output of the failed run; previous results stay.
		_, _ = s.DB.Exec(ctx, `DELETE FROM findings WHERE run_id=$1`, runID)
		_, _ = s.DB.Exec(ctx, `DELETE FROM events WHERE run_id=$1`, runID)
		_, err := s.DB.Exec(ctx, `UPDATE analysis_runs SET status='failed', error=$2, source_versions=$3, stats=$4, log=$5, finished_at=now() WHERE id=$1`,
			runID, pgText(runErr.Error()), v, st, log)
		if err != nil {
			return err
		}
		return runErr
	}
	_, err := s.DB.Exec(ctx, `UPDATE analysis_runs SET status='done', source_versions=$2, stats=$3, log=$4, finished_at=now() WHERE id=$1`,
		runID, v, st, log)
	if err != nil {
		return err
	}
	// The new run supersedes older results of the same engine.
	_, _ = s.DB.Exec(ctx, `DELETE FROM findings WHERE collection_id=$1 AND engine=$2 AND run_id<>$3`, collID, engine, runID)
	// Several engines write timeline events: only drop this engine's older ones.
	_, _ = s.DB.Exec(ctx, `DELETE FROM events WHERE collection_id=$1 AND run_id<>$2
		AND run_id IN (SELECT id FROM analysis_runs WHERE collection_id=$1 AND engine=$3)`, collID, runID, engine)
	// New events or findings: hunt the IOCs in them again.
	if engine != EngineIOC {
		s.ChainIOC(ctx, collID)
	}
	return nil
}

// ChainIOC queues the IOC engine on a collection when IOCs apply to it, or
// when an earlier IOC run left results that may now be stale.
func (s *Service) ChainIOC(ctx context.Context, collID int64) {
	var needed bool
	err := s.DB.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM iocs WHERE enabled AND (case_id IS NULL OR case_id=(SELECT case_id FROM collections WHERE id=$1)))
		OR EXISTS (SELECT 1 FROM analysis_runs WHERE collection_id=$1 AND engine=$2)`, collID, EngineIOC).Scan(&needed)
	if err != nil || !needed {
		return
	}
	if _, err := s.Start(ctx, collID, []string{EngineIOC}, nil); err != nil {
		slog.Error("chain IOC engine", "collection", collID, "err", err)
	}
}

// HuntIOCs re-runs the IOC engine after the IOC library changed: on the
// collections of a case, or on every collection for a global IOC (nil).
func (s *Service) HuntIOCs(ctx context.Context, caseID *int64) (int, error) {
	q := `SELECT id FROM collections WHERE status='ready' AND deleting_at IS NULL`
	args := []any{}
	if caseID != nil {
		q += ` AND case_id=$1`
		args = append(args, *caseID)
	}
	rows, err := s.DB.Query(ctx, q, args...)
	if err != nil {
		return 0, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	for _, id := range ids {
		if _, err := s.Start(ctx, id, []string{EngineIOC}, nil); err != nil {
			return 0, err
		}
	}
	return len(ids), nil
}

// Outdated reports, for each engine of a collection, whether its last
// successful run used older sources than the active ones.
func (s *Service) Outdated(ctx context.Context, collectionID int64) (map[string]bool, error) {
	out := map[string]bool{}
	rows, err := s.DB.Query(ctx, `SELECT DISTINCT ON (engine) engine, source_versions FROM analysis_runs
		WHERE collection_id=$1 AND status IN ('done','skipped') ORDER BY engine, id DESC`, collectionID)
	if err != nil {
		return nil, err
	}
	type last struct {
		engine string
		vers   map[string]string
	}
	var runs []last
	for rows.Next() {
		var l last
		var raw []byte
		if err := rows.Scan(&l.engine, &raw); err != nil {
			rows.Close()
			return nil, err
		}
		_ = json.Unmarshal(raw, &l.vers)
		runs = append(runs, l)
	}
	rows.Close()
	for _, l := range runs {
		var cur map[string]string
		switch l.engine {
		case EngineYara:
			cur, err = s.Yara.Versions(ctx)
		case EngineMemory:
			// Volatility sources plus the YARA rules scanned in memory.
			if cur, err = s.Reg.VersionsFor(ctx, EngineRoles[EngineMemory]...); err == nil && s.Yara != nil {
				var yv map[string]string
				if yv, err = s.Yara.Versions(ctx); err == nil {
					for k, v := range yv {
						cur[k] = v
					}
				}
			}
		case EngineIOC:
			var list []IOC
			if list, err = ApplicableIOCs(ctx, s.DB, collectionID); err == nil {
				cur = map[string]string{"iocs": iocSetVersion(list)}
			}
		default:
			roles := EngineRoles[l.engine]
			if len(roles) == 0 {
				continue
			}
			cur, err = s.Reg.VersionsFor(ctx, roles...)
			if err == nil {
				for k, v := range platformVersions(l.engine) {
					cur[k] = v
				}
			}
			if err == nil && usesCustomSigma(l.engine) {
				var cv map[string]string
				if cv, err = customSigmaVersions(ctx, s.DB); err == nil {
					for k, v := range cv {
						cur[k] = v
					}
				}
			}
		}
		if err != nil {
			return nil, err
		}
		for k, v := range cur {
			if l.vers[k] != v {
				out[l.engine] = true
			}
		}
		for k := range l.vers {
			if _, ok := cur[k]; !ok && k != "ruleset" && k != "parser" {
				out[l.engine] = true
			}
		}
	}
	return out, nil
}

// ReanalyzeAfterUpdate queues a new run of the impacted engines on every
// ready collection (used when the "auto re-analysis" setting is on).
func (s *Service) ReanalyzeAfterUpdate(ctx context.Context, changedRoles []string) error {
	engines := map[string]bool{}
	for _, r := range changedRoles {
		for e, roles := range EngineRoles {
			for _, er := range roles {
				if er == r {
					engines[e] = true
				}
			}
		}
	}
	if len(engines) == 0 {
		return nil
	}
	var list []string
	for e := range engines {
		list = append(list, e)
	}
	rows, err := s.DB.Query(ctx, `SELECT id FROM collections WHERE status='ready' AND deleting_at IS NULL`)
	if err != nil {
		return err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	for _, id := range ids {
		if _, err := s.Start(ctx, id, list, nil); err != nil {
			return err
		}
	}
	slog.Info("re-analysis queued after rules update", "collections", len(ids), "engines", list)
	return nil
}

// ------------------------------------------------------------- DB writers

type eventWriter struct {
	ctx       context.Context
	db        *pgxpool.Pool
	coll, run int64
	rows      [][]any
	total     int
	err       error
	guard     func() error // checked before each batch (free disk space)
}

func (s *Service) newEventWriter(ctx context.Context, coll, run int64) *eventWriter {
	return &eventWriter{ctx: ctx, db: s.DB, coll: coll, run: run, guard: s.diskGuard}
}

// diskGuard protects PostgreSQL (same disk as the data volume) from filling up.
func (s *Service) diskGuard() error { return checkDisk(s.Root, s.MinFreeBytes) }

func (w *eventWriter) add(ts *time.Time, artifact, message string, data []byte) error {
	if w.err != nil {
		return w.err
	}
	w.rows = append(w.rows, []any{w.coll, w.run, ts, pgText(artifact), pgText(message), json.RawMessage(sanitizeJSON(data))})
	w.total++
	if len(w.rows) >= 5000 {
		return w.flush()
	}
	return nil
}

func (w *eventWriter) full() bool { return w.total >= maxRowsTotal }

func (w *eventWriter) flush() error {
	if w.err != nil || len(w.rows) == 0 {
		return w.err
	}
	if w.guard != nil {
		if w.err = w.guard(); w.err != nil {
			return w.err
		}
	}
	_, w.err = w.db.CopyFrom(w.ctx, pgx.Identifier{"events"},
		[]string{"collection_id", "run_id", "ts", "artifact", "message", "data"}, pgx.CopyFromRows(w.rows))
	w.rows = w.rows[:0]
	return w.err
}

type findingWriter struct {
	ctx       context.Context
	db        *pgxpool.Pool
	coll, run int64
	engine    string
	rows      [][]any
	err       error
}

func newFindingWriter(ctx context.Context, db *pgxpool.Pool, coll, run int64, engine string) *findingWriter {
	return &findingWriter{ctx: ctx, db: db, coll: coll, run: run, engine: engine}
}

func (w *findingWriter) add(f Finding) error {
	if w.err != nil {
		return w.err
	}
	w.rows = append(w.rows, []any{w.coll, w.run, w.engine, f.TS, f.Severity, clip(f.RuleTitle, 500), clip(f.RuleID, 200),
		clip(f.Host, 255), clip(f.Target, 1000), json.RawMessage(sanitizeJSON(f.Data))})
	if len(w.rows) >= 2000 {
		return w.flush()
	}
	return nil
}

func (w *findingWriter) flush() error {
	if w.err != nil || len(w.rows) == 0 {
		return w.err
	}
	_, w.err = w.db.CopyFrom(w.ctx, pgx.Identifier{"findings"},
		[]string{"collection_id", "run_id", "engine", "ts", "severity", "rule_title", "rule_id", "host", "target", "data"},
		pgx.CopyFromRows(w.rows))
	w.rows = w.rows[:0]
	return w.err
}

// pgText makes s acceptable to a PostgreSQL text column: valid UTF-8 and
// no NUL byte (rejected with SQLSTATE 22021 whatever the encoding). NULs
// are common in Linux artefacts (/proc/*/cmdline, utmp, binary snippets).
func pgText(s string) string {
	if strings.IndexByte(s, 0) >= 0 {
		s = strings.ReplaceAll(s, "\x00", "")
	}
	return strings.ToValidUTF8(s, "?")
}

// clip returns valid UTF-8 of at most n bytes, never cutting a character
// in half (PostgreSQL rejects truncated multi-byte sequences).
func clip(s string, n int) string {
	s = pgText(s)
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// sanitizeJSON makes sure the payload is valid JSON PostgreSQL accepts
// (jsonb rejects \u0000, in values as in keys).
func sanitizeJSON(b []byte) []byte {
	if !json.Valid(b) {
		q, _ := json.Marshal(map[string]string{"raw": pgText(string(b))})
		return q
	}
	if !bytes.Contains(b, []byte(`\u0000`)) {
		return b
	}
	// Decode and re-encode rather than editing the text: a blind replace
	// would corrupt an escaped backslash followed by "u0000" (`\\u0000`).
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		q, _ := json.Marshal(map[string]string{"raw": pgText(string(b))})
		return q
	}
	q, err := json.Marshal(stripNUL(v))
	if err != nil {
		return []byte(`{}`)
	}
	return q
}

// stripNUL removes NUL characters from every string and key of a decoded
// JSON value.
func stripNUL(v any) any {
	switch t := v.(type) {
	case string:
		return strings.ReplaceAll(t, "\x00", "")
	case []any:
		for i := range t {
			t[i] = stripNUL(t[i])
		}
		return t
	case map[string]any:
		m := make(map[string]any, len(t))
		for k, x := range t {
			m[strings.ReplaceAll(k, "\x00", "")] = stripNUL(x)
		}
		return m
	}
	return v
}
