// Package purge deletes cases, collections and collectors for good: it stops
// the work in progress, erases files and rows, rewrites the tables and drops
// the old WAL segments, then checks that nothing is left (ADR 0021).
package purge

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hbriffaux/dfir-orc/backend/internal/active"
	"github.com/hbriffaux/dfir-orc/backend/internal/httpx"
)

const (
	KindCase       = "case"
	KindCollection = "collection"
	KindCollector  = "collector"
)

type Service struct {
	DB             *pgxpool.Pool
	Active         *active.Registry
	CollectionsDir string
	CollectorsDir  string
	// MinFreeBytes must stay free while the tables are rewritten.
	MinFreeBytes uint64
	// StopTimeout bounds the wait for running work to stop (default 10 min).
	StopTimeout time.Duration

	wake chan struct{}
}

func New(db *pgxpool.Pool, reg *active.Registry, collections, collectors string, minFree uint64) *Service {
	return &Service{DB: db, Active: reg, CollectionsDir: collections, CollectorsDir: collectors, MinFreeBytes: minFree,
		StopTimeout: 10 * time.Minute, wake: make(chan struct{}, 1)}
}

type Item struct {
	ID     int64  `json:"id"`
	SHA256 string `json:"sha256,omitempty"`
	Size   int64  `json:"size,omitempty"`
	Events int64  `json:"events,omitempty"`
}

// Report is the content of the deletion certificate. No name of case,
// machine or file may enter it.
type Report struct {
	Collections  []Item     `json:"collections,omitempty"`
	Collectors   []Item     `json:"collectors,omitempty"`
	Findings     int64      `json:"findings"`
	IOCs         int64      `json:"iocs"`
	InventoryAt  *time.Time `json:"inventory_at,omitempty"`
	Tables       []string   `json:"tables,omitempty"`
	WALRotations int        `json:"wal_rotations"`
	Checks       []string   `json:"checks,omitempty"`
}

type Deletion struct {
	ID            int64      `json:"id"`
	Kind          string     `json:"kind"`
	TargetID      int64      `json:"target_id"`
	CollectionIDs []int64    `json:"collection_ids"`
	CollectorIDs  []int64    `json:"collector_ids"`
	Status        string     `json:"status"`
	Step          string     `json:"step"`
	Error         string     `json:"error"`
	Report        Report     `json:"report"`
	RequestedBy   string     `json:"requested_by"`
	RequestedAt   time.Time  `json:"requested_at"`
	FinishedAt    *time.Time `json:"finished_at"`
}

const deletionSelect = `SELECT id, kind, target_id, collection_ids, collector_ids, status, step, error, report,
	requested_by_name, requested_at, finished_at FROM deletions`

func scan(row pgx.Row) (Deletion, error) {
	var d Deletion
	err := row.Scan(&d.ID, &d.Kind, &d.TargetID, &d.CollectionIDs, &d.CollectorIDs, &d.Status, &d.Step, &d.Error, &d.Report,
		&d.RequestedBy, &d.RequestedAt, &d.FinishedAt)
	return d, err
}

func (s *Service) Get(ctx context.Context, id int64) (Deletion, error) {
	return scan(s.DB.QueryRow(ctx, deletionSelect+` WHERE id=$1`, id))
}

func (s *Service) List(ctx context.Context, limit int) ([]Deletion, error) {
	return s.query(ctx, ` ORDER BY id DESC LIMIT $1`, limit)
}

func (s *Service) query(ctx context.Context, tail string, args ...any) ([]Deletion, error) {
	rows, err := s.DB.Query(ctx, deletionSelect+tail, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Deletion{}
	for rows.Next() {
		d, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (d *Deletion) keys() []string {
	var out []string
	for _, id := range d.CollectionIDs {
		out = append(out, active.Collection(id))
	}
	for _, id := range d.CollectorIDs {
		out = append(out, active.Collector(id))
	}
	return out
}

// ------------------------------------------------------------------ request

// Request locks the target and everything it contains, stops the work in
// progress and queues the deletion. For a case, confirm must be its name.
func (s *Service) Request(ctx context.Context, kind string, id int64, confirm string, userID int64, username string) (Deletion, error) {
	var d Deletion
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return d, err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()

	table := map[string]string{KindCase: "cases", KindCollection: "collections", KindCollector: "collectors"}[kind]
	if table == "" {
		return d, fmt.Errorf("unknown deletion kind %q", kind)
	}
	var name string
	var locked bool
	if err := tx.QueryRow(ctx, `SELECT name, deleting_at IS NOT NULL FROM `+table+` WHERE id=$1 FOR UPDATE`, id).Scan(&name, &locked); err != nil {
		return d, err
	}
	if locked {
		return d, httpx.Errorf(http.StatusConflict, "suppression déjà demandée")
	}
	if kind == KindCase && strings.TrimSpace(confirm) != strings.TrimSpace(name) {
		return d, httpx.Errorf(http.StatusBadRequest, "le nom saisi ne correspond pas au dossier")
	}
	if _, err := tx.Exec(ctx, `UPDATE `+table+` SET deleting_at=now() WHERE id=$1`, id); err != nil {
		return d, err
	}
	colls, builds := []int64{}, []int64{}
	switch kind {
	case KindCollection:
		colls = append(colls, id)
	case KindCollector:
		builds = append(builds, id)
	case KindCase:
		for _, x := range []struct {
			table string
			ids   *[]int64
		}{{"collections", &colls}, {"collectors", &builds}} {
			rows, err := tx.Query(ctx, `UPDATE `+x.table+` SET deleting_at=COALESCE(deleting_at, now()) WHERE case_id=$1 RETURNING id`, id)
			if err != nil {
				return d, err
			}
			if *x.ids, err = pgx.AppendRows(*x.ids, rows, pgx.RowTo[int64]); err != nil {
				return d, err
			}
		}
	}
	d, err = scan(tx.QueryRow(ctx, `INSERT INTO deletions (kind, target_id, collection_ids, collector_ids, requested_by, requested_by_name)
		VALUES ($1,$2,$3,$4,$5,$6) RETURNING id, kind, target_id, collection_ids, collector_ids, status, step, error, report,
		requested_by_name, requested_at, finished_at`, kind, id, colls, builds, userID, username))
	if err != nil {
		return d, err
	}
	if err := tx.Commit(ctx); err != nil {
		return d, err
	}
	s.Active.Cancel(d.keys()...)
	s.poke()
	return d, nil
}

// Retry queues an incomplete deletion again. Every step can be replayed.
func (s *Service) Retry(ctx context.Context, id int64) (Deletion, error) {
	tag, err := s.DB.Exec(ctx, `UPDATE deletions SET status='queued', step='', error='' WHERE id=$1 AND status='failed'`, id)
	if err != nil {
		return Deletion{}, err
	}
	if tag.RowsAffected() == 0 {
		return Deletion{}, httpx.Errorf(http.StatusConflict, "seule une suppression incomplète peut être relancée")
	}
	s.poke()
	return s.Get(ctx, id)
}

func (s *Service) poke() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// ---------------------------------------------------------------- execution

// Run executes the deletions, outside the job queue: a deletion must not
// wait behind hours of analysis.
func (s *Service) Run(ctx context.Context) {
	if _, err := s.DB.Exec(ctx, `UPDATE deletions SET status='queued' WHERE status='running'`); err != nil {
		slog.Error("deletions: resume", "err", err)
	}
	for {
		if err := s.Drain(ctx); err != nil && ctx.Err() == nil {
			slog.Error("deletions", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
		case <-time.After(time.Minute):
		}
	}
}

// Drain executes every queued deletion. The storage (shared tables, WAL) is
// cleaned once for all of them.
func (s *Service) Drain(ctx context.Context) error {
	for {
		batch, err := s.query(ctx, ` WHERE status='queued' ORDER BY id`)
		if err != nil || len(batch) == 0 {
			return err
		}
		var erased []*Deletion
		for i := range batch {
			d := &batch[i]
			if err := s.erase(ctx, d); err != nil {
				if err := s.fail(ctx, d, err); err != nil {
					return err
				}
				continue
			}
			erased = append(erased, d)
		}
		if len(erased) == 0 {
			continue
		}
		tables, rotations, cerr := s.cleanStorage(ctx, func(step string) {
			for _, d := range erased {
				s.step(ctx, d, step)
			}
		})
		for _, d := range erased {
			err := cerr
			if err == nil {
				d.Report.Tables, d.Report.WALRotations = tables, rotations
				d.Report.Checks, err = s.verify(ctx, d)
			}
			if err != nil {
				if err := s.fail(ctx, d, err); err != nil {
					return err
				}
				continue
			}
			d.Report.Checks = append(d.Report.Checks, "tables réécrites et anciens segments WAL supprimés")
			if _, err := s.DB.Exec(ctx, `UPDATE deletions SET status='done', step='', error='', report=$2, finished_at=now() WHERE id=$1`,
				d.ID, d.Report); err != nil {
				return err
			}
			slog.Info("deletion done", "id", d.ID, "kind", d.Kind, "target", d.TargetID)
		}
	}
}

func (s *Service) step(ctx context.Context, d *Deletion, step string) {
	_, _ = s.DB.Exec(ctx, `UPDATE deletions SET status='running', step=$2 WHERE id=$1`, d.ID, step)
}

func (s *Service) fail(ctx context.Context, d *Deletion, err error) error {
	if ctx.Err() != nil {
		return ctx.Err() // server stopping: resumed at the next start
	}
	slog.Error("deletion incomplete", "id", d.ID, "kind", d.Kind, "target", d.TargetID, "err", err)
	_, uerr := s.DB.Exec(ctx, `UPDATE deletions SET status='failed', error=$2 WHERE id=$1`, d.ID, err.Error())
	return uerr
}

// erase stops the work in progress, then removes files and rows.
func (s *Service) erase(ctx context.Context, d *Deletion) error {
	s.step(ctx, d, "arrêt des traitements")
	wctx, cancel := context.WithTimeout(ctx, s.StopTimeout)
	err := s.Active.Wait(wctx, d.keys()...)
	cancel()
	if err != nil {
		return fmt.Errorf("un traitement ne s'arrête pas : %w", err)
	}
	if d.Report.InventoryAt == nil {
		s.step(ctx, d, "inventaire")
		if err := s.inventory(ctx, d); err != nil {
			return fmt.Errorf("inventaire : %w", err)
		}
	}
	s.step(ctx, d, "effacement des fichiers")
	for _, dir := range s.dirs(d) {
		if err := removeTree(dir); err != nil {
			return fmt.Errorf("effacement des fichiers : %w", err)
		}
	}
	s.step(ctx, d, "effacement des données")
	if err := s.deleteRows(ctx, d); err != nil {
		return fmt.Errorf("effacement des données : %w", err)
	}
	return nil
}

func (s *Service) inventory(ctx context.Context, d *Deletion) error {
	rep := Report{}
	for _, x := range []struct {
		sql string
		ids []int64
		to  *[]Item
	}{
		{`SELECT x.id, x.sha256, x.size, (SELECT count(*) FROM events e WHERE e.collection_id=x.id) FROM collections x WHERE x.id=ANY($1) ORDER BY x.id`, d.CollectionIDs, &rep.Collections},
		{`SELECT id, sha256, file_size, 0::bigint FROM collectors WHERE id=ANY($1) ORDER BY id`, d.CollectorIDs, &rep.Collectors},
	} {
		rows, err := s.DB.Query(ctx, x.sql, x.ids)
		if err != nil {
			return err
		}
		if *x.to, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Item]); err != nil {
			return err
		}
	}
	if err := s.DB.QueryRow(ctx, `SELECT (SELECT count(*) FROM findings WHERE collection_id=ANY($1)),
		(SELECT count(*) FROM iocs WHERE $2 AND case_id=$3)`, d.CollectionIDs, d.Kind == KindCase, d.TargetID).
		Scan(&rep.Findings, &rep.IOCs); err != nil {
		return err
	}
	now := time.Now().UTC()
	rep.InventoryAt = &now
	d.Report = rep
	_, err := s.DB.Exec(ctx, `UPDATE deletions SET report=$2 WHERE id=$1`, d.ID, rep)
	return err
}

func (s *Service) dirs(d *Deletion) []string {
	var out []string
	for _, id := range d.CollectionIDs {
		out = append(out, filepath.Join(s.CollectionsDir, strconv.FormatInt(id, 10)))
	}
	for _, id := range d.CollectorIDs {
		out = append(out, filepath.Join(s.CollectorsDir, strconv.FormatInt(id, 10)))
	}
	return out
}

// removeTree deletes dir and makes sure it is gone. Read-only directories
// extracted from an archive are made writable first when needed.
func removeTree(dir string) error {
	if err := os.RemoveAll(dir); err != nil {
		_ = filepath.WalkDir(dir, func(p string, e os.DirEntry, _ error) error {
			if e != nil && e.IsDir() {
				_ = os.Chmod(p, 0o700)
			}
			return nil
		})
		if err := os.RemoveAll(dir); err != nil {
			return err
		}
	}
	return absent(dir)
}

func absent(dir string) error {
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%s existe encore", dir)
	}
	return nil
}

// Audit details kept after a deletion: nothing that describes the evidence.
var auditKept = []string{"id", "case_id", "collection_id", "size", "sha256", "engines", "format", "tool", "os", "arch", "count", "status"}

func (s *Service) deleteRows(ctx context.Context, d *Deletion) error {
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	caseID := int64(0)
	if d.Kind == KindCase {
		caseID = d.TargetID
	}
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`DELETE FROM jobs WHERE (payload->>'collection_id')::bigint = ANY($1) OR (payload->>'collector_id')::bigint = ANY($2)
			OR (payload->>'run_id')::bigint IN (SELECT id FROM analysis_runs WHERE collection_id = ANY($1))`, []any{d.CollectionIDs, d.CollectorIDs}},
		// The audit log keeps who did what and when, without names, paths or
		// indicators. Rows are matched by id. Names are not unique, so they
		// only serve for rows without an id, when an administrator deletes a
		// whole case: an analyst must not be able to blank the trace of
		// someone else's work by deleting an item of the same name.
		{`UPDATE audit_log a SET target='', details=(SELECT COALESCE(jsonb_object_agg(k, v), '{}') FROM jsonb_each(a.details) e(k, v) WHERE k = ANY($4))
			WHERE (a.action LIKE 'collection.%' AND a.details->>'id' IN (SELECT unnest($1::bigint[])::text))
			   OR (a.action LIKE 'collector.%' AND a.details->>'id' IN (SELECT unnest($2::bigint[])::text))
			   OR (a.action LIKE 'finding.%' AND a.details->>'collection_id' IN (SELECT unnest($1::bigint[])::text))
			   OR ($3 > 0 AND (a.details->>'case_id' = $3::text
			       OR (a.action LIKE 'collector.%' AND NOT a.details ? 'id' AND a.target IN (SELECT name FROM collectors WHERE id = ANY($2)))
			       OR (a.action LIKE 'case.%' AND (a.details->>'id' = $3::text
			           OR (NOT a.details ? 'id' AND EXISTS (SELECT 1 FROM cases c WHERE c.id = $3 AND c.name = a.target
			               AND a.created_at BETWEEN c.created_at AND c.created_at + interval '1 minute'))))
			       OR (a.action LIKE 'ioc.%' AND a.details->>'id' IN (SELECT id::text FROM iocs WHERE case_id = $3))
			       OR (a.action LIKE 'finding.%' AND a.details->>'id' IN (SELECT id::text FROM finding_suppressions WHERE case_id = $3))))`,
			[]any{d.CollectionIDs, d.CollectorIDs, caseID, auditKept}},
		// Runs, events, findings and triage follow (ON DELETE CASCADE).
		{`DELETE FROM collections WHERE id = ANY($1)`, []any{d.CollectionIDs}},
		{`DELETE FROM collectors WHERE id = ANY($1)`, []any{d.CollectorIDs}},
		// Indicators and suppressions of the case follow.
		{`DELETE FROM cases WHERE id = $1`, []any{caseID}},
	} {
		if _, err := tx.Exec(ctx, q.sql, q.args...); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// verify looks for anything left of the deleted items.
func (s *Service) verify(ctx context.Context, d *Deletion) ([]string, error) {
	s.step(ctx, d, "vérification")
	caseID := int64(0)
	if d.Kind == KindCase {
		caseID = d.TargetID
	}
	var left int64
	if err := s.DB.QueryRow(ctx, `SELECT (SELECT count(*) FROM collections WHERE id=ANY($1)) + (SELECT count(*) FROM collectors WHERE id=ANY($2))
		+ (SELECT count(*) FROM cases WHERE id=$3) + (SELECT count(*) FROM events WHERE collection_id=ANY($1))
		+ (SELECT count(*) FROM findings WHERE collection_id=ANY($1))
		+ (SELECT count(*) FROM jobs WHERE (payload->>'collection_id')::bigint=ANY($1) OR (payload->>'collector_id')::bigint=ANY($2))`,
		d.CollectionIDs, d.CollectorIDs, caseID).Scan(&left); err != nil {
		return nil, err
	}
	if left > 0 {
		return nil, fmt.Errorf("vérification : %d lignes restent en base", left)
	}
	for _, dir := range s.dirs(d) {
		if err := absent(dir); err != nil {
			return nil, fmt.Errorf("vérification : %w", err)
		}
	}
	return []string{"aucune ligne en base", "aucun répertoire sur le volume de données"}, nil
}

// ------------------------------------------------------------------ orphans

// Orphans lists the directories of collections and collectors that no longer
// have a row, left by an interrupted deletion or by an older version.
func (s *Service) Orphans(ctx context.Context) ([]string, error) {
	out := []string{}
	for _, x := range []struct{ root, table string }{{s.CollectionsDir, "collections"}, {s.CollectorsDir, "collectors"}} {
		// Directories first: an upload creates its row before its directory.
		entries, err := os.ReadDir(x.root)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		rows, err := s.DB.Query(ctx, `SELECT id FROM `+x.table)
		if err != nil {
			return nil, err
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
		if err != nil {
			return nil, err
		}
		known := map[string]bool{}
		for _, id := range ids {
			known[strconv.FormatInt(id, 10)] = true
		}
		for _, e := range entries {
			if _, err := strconv.ParseInt(e.Name(), 10, 64); err == nil && e.IsDir() && !known[e.Name()] {
				out = append(out, x.table+"/"+e.Name())
			}
		}
	}
	sort.Strings(out)
	return out, nil
}

// EraseOrphans removes the directories reported by Orphans.
func (s *Service) EraseOrphans(ctx context.Context) ([]string, error) {
	list, err := s.Orphans(ctx)
	if err != nil {
		return nil, err
	}
	roots := map[string]string{"collections": s.CollectionsDir, "collectors": s.CollectorsDir}
	var errs []error
	done := []string{}
	for _, o := range list {
		kind, id, _ := strings.Cut(o, "/")
		if err := removeTree(filepath.Join(roots[kind], id)); err != nil {
			errs = append(errs, err)
			continue
		}
		done = append(done, o)
	}
	return done, errors.Join(errs...)
}

// Startup reports orphans and closes the uploads cut by the last shutdown.
// It must run before the server accepts requests.
func (s *Service) Startup(ctx context.Context) {
	if _, err := s.DB.Exec(ctx, `UPDATE collections SET status='failed', error='envoi interrompu par un arrêt du serveur' WHERE status='uploading'`); err != nil {
		slog.Error("interrupted uploads", "err", err)
	}
	list, err := s.Orphans(ctx)
	if err != nil {
		slog.Error("orphan directories", "err", err)
	} else if len(list) > 0 {
		slog.Warn("directories without a collection or collector: erase them from the Cases page", "dirs", list)
	}
}
