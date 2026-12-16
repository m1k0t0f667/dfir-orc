package transfer

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hbriffaux/dfir-orc/backend/internal/cases"
	"github.com/hbriffaux/dfir-orc/backend/internal/jobs"
	"github.com/hbriffaux/dfir-orc/backend/internal/purge"
)

// Conversion gives its own database and directory to every case of an older
// version. The former tables wait in the schema "legacy" of the control
// database (migration 009); they are dropped once every case has been
// converted and checked.
type Conversion struct {
	Cases        *cases.Manager
	MinFreeBytes uint64
}

func (v *Conversion) pending(ctx context.Context) (bool, error) {
	var ok bool
	err := v.Cases.DB.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname='legacy')`).Scan(&ok)
	return ok, err
}

// Run converts what has to be. It is started again with the server: a case
// half converted starts over, one that failed is tried again. A failure is
// shown on the case and does not stop the others.
func (v *Conversion) Run(ctx context.Context) error {
	if ok, err := v.pending(ctx); err != nil || !ok {
		return err
	}
	rows, err := v.Cases.DB.Query(ctx, `SELECT id, uuid::text FROM cases WHERE state='legacy' ORDER BY id`)
	if err != nil {
		return err
	}
	type item struct {
		ID   int64
		UUID string
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[item])
	if err != nil {
		return err
	}
	failed := 0
	for _, i := range list {
		start := time.Now()
		slog.Info("case conversion", "case", i.ID)
		err := v.convert(ctx, i.ID, i.UUID)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		msg := ""
		if err != nil {
			failed++
			msg = err.Error()
			slog.Error("case conversion failed, tried again at the next start", "case", i.ID, "err", err)
		} else {
			slog.Info("case converted", "case", i.ID, "duration", time.Since(start).Round(time.Millisecond))
		}
		if _, err := v.Cases.DB.Exec(ctx, `UPDATE cases SET state_error=$2 WHERE id=$1`, i.ID, msg); err != nil {
			return err
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d dossier(s) non converti(s) : les anciennes tables sont conservées", failed)
	}
	return v.finish(ctx)
}

func (v *Conversion) convert(ctx context.Context, id int64, uuid string) error {
	control := v.Cases.DB
	var colls, builds []int64
	if err := control.QueryRow(ctx, `SELECT COALESCE((SELECT array_agg(id ORDER BY id) FROM legacy.collections WHERE case_id=$1), '{}'),
		COALESCE((SELECT array_agg(id ORDER BY id) FROM legacy.collectors WHERE case_id=$1), '{}')`, id).Scan(&colls, &builds); err != nil {
		return err
	}
	if err := v.room(ctx, colls); err != nil {
		return err
	}
	// Start from an empty database. The directory stays: an interrupted
	// conversion may already have moved files into it.
	if err := v.Cases.DropDatabase(ctx, uuid); err != nil {
		return err
	}
	if err := v.Cases.CreateStorage(ctx, uuid); err != nil {
		return err
	}
	pool, _, err := v.Cases.Connect(ctx, uuid)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := v.copy(ctx, pool, id, colls, builds); err != nil {
		return err
	}
	if _, err := pool.Exec(ctx, `ANALYZE`); err != nil {
		return err
	}
	c := &cases.Case{Dir: v.Cases.Dir(uuid)}
	data := filepath.Dir(v.Cases.Root)
	for _, x := range colls {
		if err := moveDir(filepath.Join(data, "collections", strconv.FormatInt(x, 10)), c.CollectionDir(x)); err != nil {
			return err
		}
	}
	for _, x := range builds {
		if err := moveDir(filepath.Join(data, "collectors", strconv.FormatInt(x, 10)), c.CollectorDir(x)); err != nil {
			return err
		}
	}
	_, err = control.Exec(ctx, `UPDATE cases SET state='ready' WHERE id=$1`, id)
	return err
}

// room checks that the copy of these collections fits on the disk: the
// former tables are only dropped at the end.
func (v *Conversion) room(ctx context.Context, colls []int64) error {
	free, ok := purge.FreeBytes(v.Cases.Root)
	if !ok || len(colls) == 0 {
		return nil
	}
	var need int64
	if err := v.Cases.DB.QueryRow(ctx, `SELECT (pg_total_relation_size('legacy.events')
			* ((SELECT count(*) FROM legacy.events WHERE collection_id = ANY($1))::float8 / GREATEST((SELECT count(*) FROM legacy.events), 1))
		+ pg_total_relation_size('legacy.findings')
			* ((SELECT count(*) FROM legacy.findings WHERE collection_id = ANY($1))::float8 / GREATEST((SELECT count(*) FROM legacy.findings), 1)))::bigint`,
		colls).Scan(&need); err != nil {
		return err
	}
	if free < uint64(need)+v.MinFreeBytes {
		return fmt.Errorf("espace disque insuffisant : %.1f Go nécessaires, %.1f Go libres",
			float64(uint64(need)+v.MinFreeBytes)/(1<<30), float64(free)/(1<<30))
	}
	return nil
}

// Indexes of these tables are built after the copy, which is much faster.
const copyIndexes = `SELECT indexname::text, indexdef FROM pg_indexes WHERE schemaname='public' AND tablename IN ('events','findings')
	AND indexname NOT IN (SELECT conname FROM pg_constraint)`

func (v *Conversion) copy(ctx context.Context, pool *pgxpool.Pool, id int64, colls, builds []int64) error {
	src, err := v.Cases.DB.Acquire(ctx)
	if err != nil {
		return err
	}
	defer src.Release()
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		type index struct{ Name, Def string }
		rows, err := tx.Query(ctx, copyIndexes)
		if err != nil {
			return err
		}
		indexes, err := pgx.CollectRows(rows, pgx.RowToStructByPos[index])
		if err != nil {
			return err
		}
		// The triggers refuse collections being deleted: here their deletion
		// resumes after the conversion.
		ddl := []string{`ALTER TABLE analysis_runs DISABLE TRIGGER analysis_runs_collection_open`,
			`ALTER TABLE finding_triage DISABLE TRIGGER finding_triage_collection_open`}
		for _, i := range indexes {
			ddl = append(ddl, `DROP INDEX `+pgx.Identifier{i.Name}.Sanitize())
		}
		if err := execAll(ctx, tx, ddl); err != nil {
			return err
		}
		if err := copyCollections(ctx, src.Conn(), "legacy", tx, colls, ""); err != nil {
			return err
		}
		if err := copyCollectors(ctx, src.Conn(), "legacy", tx, builds); err != nil {
			return err
		}
		cid := strconv.FormatInt(id, 10)
		for _, t := range []struct{ name, cols string }{
			{"iocs", "id, type, value, description, severity, source, enabled, created_by, created_at, updated_at"},
			{"finding_suppressions", "id, engine, rule_title, host, target_contains, reason, created_by, created_at"},
		} {
			if _, err := pipe(ctx, src.Conn().PgConn(), tx.Conn().PgConn(), `SELECT `+t.cols+` FROM legacy.`+t.name+` WHERE case_id=`+cid, t.name, t.cols); err != nil {
				return err
			}
		}
		if _, err := pipe(ctx, src.Conn().PgConn(), tx.Conn().PgConn(), `SELECT user_id, action, target, details, created_at FROM public.audit_log
			WHERE `+cases.AuditOf(colls, builds)+` OR (action LIKE 'case.%' AND details->>'id'='`+cid+`')
				OR ((action LIKE 'ioc.%' OR action LIKE 'finding.%') AND details->>'case_id'='`+cid+`') ORDER BY id`,
			"audit_log", "user_id, action, target, details, created_at"); err != nil {
			return err
		}

		// Work that no job will finish any more.
		var runs, busy, building []int64
		if err := src.QueryRow(ctx, `SELECT
			COALESCE(array_agg((payload->>'run_id')::bigint) FILTER (WHERE kind=$1), '{}'),
			COALESCE(array_agg((payload->>'collection_id')::bigint) FILTER (WHERE kind IN ($2,$3)), '{}'),
			COALESCE(array_agg((payload->>'collector_id')::bigint) FILTER (WHERE kind=$4), '{}')
			FROM jobs WHERE status IN ('queued','running')`,
			jobs.KindAnalysisRun, jobs.KindCollectionIngest, jobs.KindCollectionUnlock, jobs.KindCollectorBuild).Scan(&runs, &busy, &building); err != nil {
			return err
		}
		const lost = `interrompu par une mise à jour de la plateforme : à relancer`
		for _, x := range []struct {
			sql string
			ids []int64
		}{
			{`UPDATE analysis_runs SET status='failed', error=$2, finished_at=now() WHERE status IN ('queued','running') AND id <> ALL($1)`, runs},
			{`UPDATE collections SET status='failed', error=$2 WHERE status IN ('uploading','uploaded','extracting') AND id <> ALL($1)`, busy},
			{`UPDATE collectors SET status='failed', error=$2 WHERE status IN ('queued','building') AND id <> ALL($1)`, building},
		} {
			if _, err := tx.Exec(ctx, x.sql, x.ids, lost); err != nil {
				return err
			}
		}

		ddl = nil
		for _, i := range indexes {
			ddl = append(ddl, i.Def)
		}
		for _, t := range []string{"analysis_runs", "events", "findings"} {
			ddl = append(ddl, `SELECT setval('`+t+`_id_seq', (SELECT GREATEST(max(id), 1) FROM `+t+`))`)
		}
		return execAll(ctx, tx, append(ddl, `ALTER TABLE analysis_runs ENABLE TRIGGER analysis_runs_collection_open`,
			`ALTER TABLE finding_triage ENABLE TRIGGER finding_triage_collection_open`))
	})
}

func execAll(ctx context.Context, tx pgx.Tx, list []string) error {
	for _, q := range list {
		if _, err := tx.Exec(ctx, q); err != nil {
			return fmt.Errorf("%s : %w", strings.SplitN(q, "(", 2)[0], err)
		}
	}
	return nil
}

// finish removes what the control database still says about the evidence. The
// schema goes last: while it exists, this is done again at the next start.
func (v *Conversion) finish(ctx context.Context) error {
	err := pgx.BeginFunc(ctx, v.Cases.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DROP TABLE IF EXISTS legacy.findings, legacy.events, legacy.finding_triage, legacy.analysis_runs,
			legacy.collections, legacy.collectors, legacy.iocs, legacy.finding_suppressions CASCADE`); err != nil {
			return err
		}
		// The details are now in the audit log of each case.
		if _, err := tx.Exec(ctx, `UPDATE audit_log SET `+cases.Redact+`
			WHERE action LIKE 'collection.%' OR action LIKE 'collector.%' OR action LIKE 'finding.%' OR action LIKE 'case.%'
				OR (action LIKE 'ioc.%' AND COALESCE(details->>'case_id', '') <> '')`, cases.AuditKept()); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE jobs SET error='échec : détail dans le dossier' WHERE error <> ''
			AND kind IN ($1,$2,$3,$4)`, jobs.KindAnalysisRun, jobs.KindCollectionIngest, jobs.KindCollectionUnlock, jobs.KindCollectorBuild)
		return err
	})
	if err != nil {
		return err
	}
	if _, err := purge.Rewrite(ctx, v.Cases.DB, []string{"cases", "case_items", "jobs", "audit_log", "iocs", "finding_suppressions"},
		v.Cases.Root, v.MinFreeBytes); err != nil {
		return err
	}
	if _, err := v.Cases.DB.Exec(ctx, `DROP SCHEMA legacy`); err != nil {
		return err
	}
	if _, err := purge.DropWAL(ctx, v.Cases.DB); err != nil {
		return err
	}
	// The former directories are empty now; what is left belongs to no case
	// and is reported as such (purge.Orphans).
	for _, d := range []string{"collections", "collectors"} {
		if err := os.Remove(filepath.Join(filepath.Dir(v.Cases.Root), d)); err != nil && !errors.Is(err, os.ErrNotExist) {
			slog.Warn("former directory kept", "dir", d)
		}
	}
	slog.Info("every case has its own database")
	return nil
}
