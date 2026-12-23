package purge

import (
	"context"
	"errors"
	"fmt"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Tables of a case database that hold evidence, or text about it.
var caseTables = []string{"findings", "events", "processes", "http_requests", "finding_triage", "memory_extracts", "triage_undo_rows", "triage_undo", "analysis_runs", "collections", "collectors", "audit_log"}

// Tables of the control database that name or number a case.
var controlTables = []string{"cases", "case_items", "jobs"}

const (
	snapshotTimeout = 5 * time.Minute
	lockTimeout     = "5min"
	walTimeout      = 5 * time.Minute
)

// Rewrite removes what DELETE leaves behind in a database: dead rows in the
// tables and sampled values in the planner statistics. VACUUM alone only
// marks the space as reusable. path is on the disk of the database, minFree
// the space to leave free on it.
func Rewrite(ctx context.Context, db *pgxpool.Pool, tables []string, path string, minFree uint64) ([]string, error) {
	conn, err := db.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Release()
	// ANALYZE leaves the samples of a table that has become empty.
	if _, err := conn.Exec(ctx, `DELETE FROM pg_catalog.pg_statistic WHERE starelid IN (SELECT t::regclass FROM unnest($1::text[]) t)`, tables); err != nil {
		return nil, err
	}
	if err := waitSnapshots(ctx, conn); err != nil {
		return nil, err
	}
	if _, err := conn.Exec(ctx, `SET lock_timeout='`+lockTimeout+`'`); err != nil {
		return nil, err
	}
	defer func() { _, _ = conn.Exec(context.WithoutCancel(ctx), `RESET lock_timeout`) }()
	var done []string
	// pg_statistic last: ANALYZE has just sampled the rows that remain.
	for _, t := range append(append([]string{}, tables...), "pg_catalog.pg_statistic") {
		if err := rewrite(ctx, conn, t, path, minFree); err != nil {
			return nil, fmt.Errorf("réécriture de %s : %w", t, err)
		}
		done = append(done, t)
	}
	return done, nil
}

// DropWAL makes every journal segment written so far disappear: they hold a
// copy of what was written, dropped databases included.
func DropWAL(ctx context.Context, db *pgxpool.Pool) (int, error) {
	conn, err := db.Acquire(ctx)
	if err != nil {
		return 0, err
	}
	defer conn.Release()
	return rotateWAL(ctx, conn)
}

// waitSnapshots waits for the queries that started before the deletion:
// PostgreSQL keeps deleted rows as long as one of them could still see them.
func waitSnapshots(ctx context.Context, conn *pgxpool.Conn) error {
	var xid string
	if err := conn.QueryRow(ctx, `SELECT pg_current_xact_id()::xid::text`).Scan(&xid); err != nil {
		return err
	}
	deadline := time.Now().Add(snapshotTimeout)
	for {
		var n int
		if err := conn.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity
			WHERE datname = current_database() AND pid <> pg_backend_pid() AND backend_xmin IS NOT NULL AND age(backend_xmin) >= age($1::text::xid)`, xid).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("une requête plus ancienne que la suppression est toujours en cours ; relancez quand elle sera terminée")
		}
		if err := sleep(ctx, 500*time.Millisecond); err != nil {
			return err
		}
	}
}

func rewrite(ctx context.Context, conn *pgxpool.Conn, table, path string, minFree uint64) error {
	var before, after uint32
	var need int64
	// Space needed: the live share of the table.
	if err := conn.QueryRow(ctx, `SELECT pg_relation_filenode($1::regclass),
		(pg_total_relation_size($1::regclass) * COALESCE((SELECT n_live_tup::float8 / NULLIF(n_live_tup + n_dead_tup, 0)
			FROM pg_stat_all_tables WHERE relid = $1::regclass), 1))::bigint`, table).Scan(&before, &need); err != nil {
		return err
	}
	// A small table is always rewritten: a full disk must not prevent the
	// deletion that will free it.
	if free, ok := FreeBytes(path); ok && minFree > 0 && need > 64<<20 && free < uint64(need)+minFree {
		return fmt.Errorf("espace disque insuffisant : %.1f Go libres, %.1f Go nécessaires", float64(free)/(1<<30),
			float64(uint64(need)+minFree)/(1<<30))
	}
	if _, err := conn.Exec(ctx, `VACUUM (FULL, ANALYZE) `+table); err != nil {
		return err
	}
	if err := conn.QueryRow(ctx, `SELECT pg_relation_filenode($1::regclass)`, table).Scan(&after); err != nil {
		return err
	}
	if before == after {
		return errors.New("PostgreSQL n'a pas réécrit la table (droits insuffisants ?)")
	}
	return nil
}

// rotateWAL makes every segment written so far disappear. Segments must be
// unlinked, not renamed for later use: a recycled segment keeps its content.
func rotateWAL(ctx context.Context, conn *pgxpool.Conn) (int, error) {
	var recycle, lsn string
	if err := conn.QueryRow(ctx, `SELECT current_setting('wal_recycle'), pg_current_wal_insert_lsn()::text`).Scan(&recycle, &lsn); err != nil {
		return 0, err
	}
	if recycle != "off" {
		return 0, errors.New("PostgreSQL doit être lancé avec wal_recycle=off (voir docker-compose.yml)")
	}
	deadline := time.Now().Add(walTimeout)
	for n := 1; ; n++ {
		if _, err := conn.Exec(ctx, `SELECT pg_switch_wal()`); err != nil {
			return n, err
		}
		if _, err := conn.Exec(ctx, `CHECKPOINT`); err != nil {
			return n, err
		}
		// Old segments, and those recycled for later use before the setting
		// was turned off (their name is ahead of the current one).
		var left int
		if err := conn.QueryRow(ctx, `SELECT count(*) FROM pg_ls_waldir() WHERE name ~ '^[0-9A-F]{24}$'
			AND (name <= pg_walfile_name($1::text::pg_lsn) OR name > pg_walfile_name(pg_current_wal_insert_lsn()))`, lsn).Scan(&left); err != nil {
			return n, err
		}
		if left == 0 {
			return n, nil
		}
		if time.Now().After(deadline) {
			return n, fmt.Errorf("%d anciens segments WAL sont toujours présents (archivage ou réplication en cours ?)", left)
		}
		if err := ctx.Err(); err != nil {
			return n, err
		}
	}
}

func sleep(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

// FreeBytes is the space available on the disk of path.
func FreeBytes(path string) (uint64, bool) {
	var st syscall.Statfs_t
	if syscall.Statfs(path, &st) != nil {
		return 0, false
	}
	return uint64(st.Bavail) * uint64(st.Bsize), true
}
