// Package purge deletes cases, collections and collectors for good: it stops
// the work in progress, drops the database and the directory of the case (or,
// for a single item, erases its rows and rewrites the tables of its case),
// removes the old WAL segments, then checks that nothing is left (ADR 0021).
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
	"github.com/hbriffaux/dfir-orc/backend/internal/cases"
	"github.com/hbriffaux/dfir-orc/backend/internal/httpx"
	"github.com/hbriffaux/dfir-orc/backend/internal/jobs"
)

const (
	KindCase       = "case"
	KindCollection = "collection"
	KindCollector  = "collector"
)

type Service struct {
	DB     *pgxpool.Pool // control database
	Cases  *cases.Manager
	Active *active.Registry
	// MinFreeBytes must stay free while the tables are rewritten.
	MinFreeBytes uint64
	// StopTimeout bounds the wait for running work to stop (default 10 min).
	StopTimeout time.Duration

	wake chan struct{}
}

func New(cs *cases.Manager, reg *active.Registry, minFree uint64) *Service {
	return &Service{DB: cs.DB, Cases: cs, Active: reg, MinFreeBytes: minFree,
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

	caseID   int64
	caseUUID string
}

const deletionCols = `id, kind, target_id, collection_ids, collector_ids, status, step, error, report,
	requested_by_name, requested_at, finished_at, COALESCE(case_id, 0), COALESCE(case_uuid::text, '')`
const deletionSelect = `SELECT ` + deletionCols + ` FROM deletions`

func scan(row pgx.Row) (Deletion, error) {
	var d Deletion
	err := row.Scan(&d.ID, &d.Kind, &d.TargetID, &d.CollectionIDs, &d.CollectorIDs, &d.Status, &d.Step, &d.Error, &d.Report,
		&d.RequestedBy, &d.RequestedAt, &d.FinishedAt, &d.caseID, &d.caseUUID)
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

	// The control database is locked first: from then on the target cannot be
	// opened and nothing can be added to it.
	var name, uuid, state string
	var caseID int64
	var locked bool
	switch kind {
	case KindCase:
		err = tx.QueryRow(ctx, `SELECT id, uuid::text, state, name, deleting_at IS NOT NULL FROM cases WHERE id=$1 AND state <> 'creating' FOR UPDATE`, id).
			Scan(&caseID, &uuid, &state, &name, &locked)
	case KindCollection, KindCollector:
		err = tx.QueryRow(ctx, `SELECT c.id, c.uuid::text, c.state, c.deleting_at IS NOT NULL OR i.deleting_at IS NOT NULL
			FROM case_items i JOIN cases c ON c.id=i.case_id WHERE i.kind=$1 AND i.id=$2 FOR UPDATE OF i`, kind, id).
			Scan(&caseID, &uuid, &state, &locked)
	default:
		err = fmt.Errorf("unknown deletion kind %q", kind)
	}
	if err != nil {
		return d, err
	}
	if locked {
		return d, httpx.Errorf(http.StatusConflict, "suppression déjà demandée")
	}
	if state != cases.StateReady {
		return d, httpx.Errorf(http.StatusConflict, "le dossier n'est pas encore converti : la suppression sera possible ensuite")
	}
	if kind == KindCase && strings.TrimSpace(confirm) != strings.TrimSpace(name) {
		return d, httpx.Errorf(http.StatusBadRequest, "le nom saisi ne correspond pas au dossier")
	}
	// A move writes in two cases: it ends, or fails, before either can go.
	var moving bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM jobs WHERE kind=$1 AND status IN ('queued','running') AND CASE $2
		WHEN 'case' THEN $3::bigint IN ((payload->>'from_case_id')::bigint, (payload->>'to_case_id')::bigint)
		WHEN 'collection' THEN $3::bigint = (payload->>'collection_id')::bigint ELSE false END)`,
		jobs.KindCollectionMove, kind, id).Scan(&moving); err != nil {
		return d, err
	}
	if moving {
		return d, httpx.Errorf(http.StatusConflict, "une collecte est en cours de déplacement : réessayez ensuite")
	}
	colls, builds := []int64{}, []int64{}
	switch kind {
	case KindCollection:
		colls = append(colls, id)
	case KindCollector:
		builds = append(builds, id)
	case KindCase:
		if _, err := tx.Exec(ctx, `UPDATE cases SET deleting_at=now() WHERE id=$1`, id); err != nil {
			return d, err
		}
		for _, x := range []struct {
			kind string
			ids  *[]int64
		}{{KindCollection, &colls}, {KindCollector, &builds}} {
			rows, err := tx.Query(ctx, `SELECT id FROM case_items WHERE kind=$1 AND case_id=$2 ORDER BY id`, x.kind, id)
			if err != nil {
				return d, err
			}
			if *x.ids, err = pgx.AppendRows(*x.ids, rows, pgx.RowTo[int64]); err != nil {
				return d, err
			}
		}
	}
	if kind != KindCase {
		if _, err := tx.Exec(ctx, `UPDATE case_items SET deleting_at=now() WHERE kind=$1 AND id=$2`, kind, id); err != nil {
			return d, err
		}
	}
	d, err = scan(tx.QueryRow(ctx, `INSERT INTO deletions (kind, target_id, case_id, case_uuid, collection_ids, collector_ids, requested_by, requested_by_name)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING `+deletionCols, kind, id, caseID, uuid, colls, builds, userID, username))
	if err != nil {
		return d, err
	}
	if err := tx.Commit(ctx); err != nil {
		return d, err
	}
	s.Active.Cancel(d.keys()...)
	if kind != KindCase {
		// Hidden from the lists at once; erase does it again if this fails.
		if c, err := s.Cases.OpenAny(ctx, caseID); err == nil {
			_ = markItems(ctx, c, &d)
		}
	}
	s.Cases.Touch(caseID)
	s.poke()
	return d, nil
}

// markItems locks the items in the database of their case, where a trigger
// refuses any new analysis.
func markItems(ctx context.Context, c *cases.Case, d *Deletion) error {
	for table, ids := range map[string][]int64{"collections": d.CollectionIDs, "collectors": d.CollectorIDs} {
		if _, err := c.DB.Exec(ctx, `UPDATE `+table+` SET deleting_at=COALESCE(deleting_at, now()) WHERE id=ANY($1)`, ids); err != nil {
			return err
		}
	}
	return nil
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

// Drain executes every queued deletion. The WAL is rotated once for all of
// them.
func (s *Service) Drain(ctx context.Context) error {
	for {
		batch, err := s.query(ctx, ` WHERE status='queued' ORDER BY id`)
		if err != nil || len(batch) == 0 {
			return err
		}
		var erased []*Deletion
		for i := range batch {
			d := &batch[i]
			err := s.erase(ctx, d)
			if err == nil {
				err = s.rewriteAfter(ctx, d)
			}
			if err != nil {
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
		for _, d := range erased {
			s.step(ctx, d, "suppression des anciens journaux WAL")
		}
		rotations, werr := DropWAL(ctx, s.DB)
		for _, d := range erased {
			err := werr
			if err == nil {
				d.Report.WALRotations = rotations
				d.Report.Checks, err = s.verify(ctx, d)
			}
			if err != nil {
				if err := s.fail(ctx, d, err); err != nil {
					return err
				}
				continue
			}
			d.Report.Checks = append(d.Report.Checks, "anciens segments WAL supprimés")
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

// openCase returns the case of a deletion, nil once it has been erased.
func (s *Service) openCase(ctx context.Context, d *Deletion) (*cases.Case, error) {
	c, err := s.Cases.OpenAny(ctx, d.caseID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return c, err
}

// erase stops the work in progress, then removes files and rows.
func (s *Service) erase(ctx context.Context, d *Deletion) error {
	s.step(ctx, d, "arrêt des traitements")
	var legacy bool
	if err := s.DB.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM cases WHERE id=$1 AND state='legacy')`, d.caseID).Scan(&legacy); err != nil {
		return err
	}
	if legacy {
		return errors.New("le dossier n'a pas pu être converti : ses données sont encore dans les anciennes tables")
	}
	c, err := s.openCase(ctx, d)
	// A case whose database is already dropped, or damaged, can still be
	// erased: only its inventory is missing.
	if err != nil && d.Kind != KindCase {
		return err
	}
	if c != nil && d.Kind != KindCase {
		if err := markItems(ctx, c, d); err != nil {
			return err
		}
	}
	wctx, cancel := context.WithTimeout(ctx, s.StopTimeout)
	werr := s.Active.Wait(wctx, d.keys()...)
	cancel()
	if werr != nil {
		return fmt.Errorf("un traitement ne s'arrête pas : %w", werr)
	}
	if c != nil && d.Report.InventoryAt == nil {
		s.step(ctx, d, "inventaire")
		if err := s.inventory(ctx, c, d); err != nil {
			if d.Kind != KindCase {
				return fmt.Errorf("inventaire : %w", err)
			}
			slog.Error("deletion without inventory", "id", d.ID, "err", err)
		}
	}
	s.step(ctx, d, "effacement des données")
	if d.Kind == KindCase {
		err = s.eraseCase(ctx, d)
	} else if c != nil {
		err = s.eraseItems(ctx, c, d)
	}
	if err != nil {
		return fmt.Errorf("effacement des données : %w", err)
	}
	s.Cases.Touch(d.caseID)
	return nil
}

func (s *Service) inventory(ctx context.Context, c *cases.Case, d *Deletion) error {
	rep := Report{}
	for _, x := range []struct {
		sql string
		ids []int64
		to  *[]Item
	}{
		{`SELECT x.id, x.sha256, x.size, (SELECT count(*) FROM events e WHERE e.collection_id=x.id) FROM collections x WHERE x.id=ANY($1) ORDER BY x.id`, d.CollectionIDs, &rep.Collections},
		{`SELECT id, sha256, file_size, 0::bigint FROM collectors WHERE id=ANY($1) ORDER BY id`, d.CollectorIDs, &rep.Collectors},
	} {
		rows, err := c.DB.Query(ctx, x.sql, x.ids)
		if err != nil {
			return err
		}
		if *x.to, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Item]); err != nil {
			return err
		}
	}
	if err := c.DB.QueryRow(ctx, `SELECT (SELECT count(*) FROM findings WHERE collection_id=ANY($1)),
		(SELECT count(*) FROM iocs WHERE $2 AND NOT shared)`, d.CollectionIDs, d.Kind == KindCase).
		Scan(&rep.Findings, &rep.IOCs); err != nil {
		return err
	}
	now := time.Now().UTC()
	rep.InventoryAt = &now
	d.Report = rep
	_, err := s.DB.Exec(ctx, `UPDATE deletions SET report=$2 WHERE id=$1`, d.ID, rep)
	return err
}

// jobsOf selects the jobs about the items of a deletion.
const jobsOf = `(payload->>'collection_id')::bigint = ANY($1) OR (payload->>'collector_id')::bigint = ANY($2)`

// eraseCase drops the database and the directory of a case, then what the
// control database knows about it.
func (s *Service) eraseCase(ctx context.Context, d *Deletion) error {
	if err := s.Cases.DropStorage(ctx, d.caseID, d.caseUUID); err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, s.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM jobs WHERE `+jobsOf, d.CollectionIDs, d.CollectorIDs); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM cases WHERE id=$1`, d.caseID) // and its items
		return err
	})
}

// dirs are the directories of the items of a deletion.
func (s *Service) dirs(d *Deletion) []string {
	c := &cases.Case{Dir: s.Cases.Dir(d.caseUUID)}
	var out []string
	for _, id := range d.CollectionIDs {
		out = append(out, c.CollectionDir(id))
	}
	for _, id := range d.CollectorIDs {
		out = append(out, c.CollectorDir(id))
	}
	return out
}

// eraseItems removes a collection or a collector from its case.
func (s *Service) eraseItems(ctx context.Context, c *cases.Case, d *Deletion) error {
	for _, dir := range s.dirs(d) {
		if err := cases.RemoveTree(dir); err != nil {
			return err
		}
	}
	err := pgx.BeginFunc(ctx, c.DB, func(tx pgx.Tx) error {
		// The audit log of the case keeps who did what and when, without names,
		// paths or indicators.
		if _, err := tx.Exec(ctx, `UPDATE audit_log SET `+cases.Redact+` WHERE `+cases.AuditOf(d.CollectionIDs, d.CollectorIDs),
			cases.AuditKept()); err != nil {
			return err
		}
		// Runs, events, findings and triage follow (ON DELETE CASCADE).
		if _, err := tx.Exec(ctx, `DELETE FROM collections WHERE id = ANY($1)`, d.CollectionIDs); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM collectors WHERE id = ANY($1)`, d.CollectorIDs)
		return err
	})
	if err != nil {
		return err
	}
	if _, err := s.DB.Exec(ctx, `DELETE FROM jobs WHERE `+jobsOf, d.CollectionIDs, d.CollectorIDs); err != nil {
		return err
	}
	return s.Cases.DropItems(ctx, d.Kind, d.TargetID)
}

// rewriteAfter removes what the deleted rows left in the tables: those of
// the case for an item, the register of cases for a whole case.
func (s *Service) rewriteAfter(ctx context.Context, d *Deletion) error {
	s.step(ctx, d, "réécriture des tables")
	var err error
	if d.Kind == KindCase {
		d.Report.Tables, err = Rewrite(ctx, s.DB, controlTables, s.Cases.Root, s.MinFreeBytes)
		return err
	}
	c, err := s.openCase(ctx, d)
	if err != nil || c == nil {
		return err // c == nil: dropped with its case
	}
	d.Report.Tables, err = RewriteCase(ctx, c, s.MinFreeBytes)
	return err
}

// RewriteCase rewrites the evidence tables of a case, after rows were
// deleted from them. Only this case waits meanwhile.
func RewriteCase(ctx context.Context, c *cases.Case, minFree uint64) ([]string, error) {
	return Rewrite(ctx, c.DB, caseTables, c.Dir, minFree)
}

// verify looks for anything left of the deleted items.
func (s *Service) verify(ctx context.Context, d *Deletion) ([]string, error) {
	s.step(ctx, d, "vérification")
	var left int64
	if err := s.DB.QueryRow(ctx, `SELECT (SELECT count(*) FROM jobs WHERE `+jobsOf+`)
		+ (SELECT count(*) FROM cases WHERE $3 = 'case' AND id = $4)
		+ (SELECT count(*) FROM case_items WHERE ($3 = 'case' AND case_id = $4) OR (kind = $3 AND id = $4))`,
		d.CollectionIDs, d.CollectorIDs, d.Kind, d.TargetID).Scan(&left); err != nil {
		return nil, err
	}
	if d.Kind == KindCase {
		var db bool
		if err := s.DB.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname=$1)`, s.Cases.DatabaseName(d.caseUUID)).Scan(&db); err != nil {
			return nil, err
		}
		if db {
			return nil, errors.New("vérification : la base du dossier existe encore")
		}
		if err := cases.Absent(s.Cases.Dir(d.caseUUID)); err != nil {
			return nil, fmt.Errorf("vérification : %w", err)
		}
	} else if c, err := s.openCase(ctx, d); err != nil {
		return nil, err
	} else if c != nil {
		var n int64
		if err := c.DB.QueryRow(ctx, `SELECT (SELECT count(*) FROM collections WHERE id=ANY($1)) + (SELECT count(*) FROM collectors WHERE id=ANY($2))
			+ (SELECT count(*) FROM events WHERE collection_id=ANY($1)) + (SELECT count(*) FROM findings WHERE collection_id=ANY($1))`,
			d.CollectionIDs, d.CollectorIDs).Scan(&n); err != nil {
			return nil, err
		}
		left += n
	}
	if left > 0 {
		return nil, fmt.Errorf("vérification : %d lignes restent en base", left)
	}
	for _, dir := range s.dirs(d) {
		if err := cases.Absent(dir); err != nil {
			return nil, fmt.Errorf("vérification : %w", err)
		}
	}
	if d.Kind == KindCase {
		return []string{"base de données du dossier supprimée", "répertoire du dossier supprimé", "aucune ligne au registre ni dans la file de traitements"}, nil
	}
	return []string{"aucune ligne en base", "aucun répertoire sur le volume de données", "tables du dossier réécrites"}, nil
}

// ------------------------------------------------------------------ orphans

// Orphans lists the databases and directories that belong to no case, left
// by an interrupted operation or by an older version.
func (s *Service) Orphans(ctx context.Context) ([]string, error) {
	out := []string{}
	// What exists first, then the register: a case is registered before its
	// database and its directory are created.
	rows, err := s.DB.Query(ctx, `SELECT datname::text FROM pg_database WHERE starts_with(datname, $1)`, s.Cases.DatabaseName(""))
	if err != nil {
		return nil, err
	}
	dbs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	var dirs []string
	for _, x := range []struct{ kind, root string }{{"cases", s.Cases.Root},
		{"collections", s.legacyRoot("collections")}, {"collectors", s.legacyRoot("collectors")}} {
		entries, err := os.ReadDir(x.root)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		for _, e := range entries {
			if e.IsDir() && (x.kind == "cases" || isNumber(e.Name())) {
				dirs = append(dirs, x.kind+"/"+e.Name())
			}
		}
	}
	known := map[string]bool{}
	legacy := false
	rows, err = s.DB.Query(ctx, `SELECT uuid::text, state FROM cases`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var uuid, state string
		if err := rows.Scan(&uuid, &state); err != nil {
			rows.Close()
			return nil, err
		}
		known[s.Cases.DatabaseName(uuid)], known["cases/"+uuid] = true, true
		legacy = legacy || state == cases.StateLegacy
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, n := range dbs {
		if !known[n] && s.Cases.IsCaseDatabase(n) {
			out = append(out, "database/"+n)
		}
	}
	for _, n := range dirs {
		// The former directories are still in use until every case is converted.
		if !known[n] && (strings.HasPrefix(n, "cases/") || !legacy) {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out, nil
}

// legacyRoot is where older versions kept collections and collectors.
func (s *Service) legacyRoot(kind string) string {
	return filepath.Join(filepath.Dir(s.Cases.Root), kind)
}

func isNumber(s string) bool {
	_, err := strconv.ParseInt(s, 10, 64)
	return err == nil
}

// EraseOrphans removes what Orphans reports.
func (s *Service) EraseOrphans(ctx context.Context) ([]string, error) {
	list, err := s.Orphans(ctx)
	if err != nil {
		return nil, err
	}
	var errs []error
	done := []string{}
	for _, o := range list {
		kind, name, _ := strings.Cut(o, "/")
		if kind == "database" {
			_, err = s.DB.Exec(ctx, `DROP DATABASE IF EXISTS `+pgx.Identifier{name}.Sanitize()+` WITH (FORCE)`)
		} else {
			err = cases.RemoveTree(filepath.Join(s.legacyRoot(kind), name))
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		done = append(done, o)
	}
	return done, errors.Join(errs...)
}

// Startup reports the orphans.
func (s *Service) Startup(ctx context.Context) {
	list, err := s.Orphans(ctx)
	if err != nil {
		slog.Error("orphans", "err", err)
	} else if len(list) > 0 {
		slog.Warn("databases or directories without a case: erase them from the Cases page", "orphans", list)
	}
}
