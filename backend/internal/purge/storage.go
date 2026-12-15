package purge

import (
	"context"
	"errors"
	"fmt"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Tables holding case data, shared by every case until each one has its own
// database (ADR 0021, step 2).
var tables = []string{"findings", "events", "finding_triage", "analysis_runs", "collections", "collectors", "cases", "iocs",
	"finding_suppressions", "jobs", "audit_log"}

const (
	snapshotTimeout = 5 * time.Minute
	lockTimeout     = "5min"
	walTimeout      = 5 * time.Minute
)

// cleanStorage removes what DELETE leaves behind: dead rows in the tables,
// sampled values in the planner statistics, copies in the WAL. VACUUM alone
// only marks the space as reusable.
func (s *Service) cleanStorage(ctx context.Context, step func(string)) (rewritten []string, rotations int, err error) {
	conn, err := s.DB.Acquire(ctx)
	if err != nil {
		return nil, 0, err
	}
	defer conn.Release()
	step("réécriture des tables")
	if err := s.waitSnapshots(ctx, conn); err != nil {
		return nil, 0, err
	}
	if _, err := conn.Exec(ctx, `SET lock_timeout='`+lockTimeout+`'`); err != nil {
		return nil, 0, err
	}
	defer func() { _, _ = conn.Exec(context.WithoutCancel(ctx), `RESET lock_timeout`) }()
	// pg_statistic last: ANALYZE has just replaced the sampled values.
	for _, t := range append(append([]string{}, tables...), "pg_catalog.pg_statistic") {
		if err := s.rewrite(ctx, conn, t); err != nil {
			return nil, 0, fmt.Errorf("réécriture de %s : %w", t, err)
		}
		rewritten = append(rewritten, t)
	}
	step("suppression des anciens journaux WAL")
	rotations, err = rotateWAL(ctx, conn)
	return rewritten, rotations, err
}

// waitSnapshots waits for the queries that started before the deletion:
// PostgreSQL keeps deleted rows as long as one of them could still see them.
func (s *Service) waitSnapshots(ctx context.Context, conn *pgxpool.Conn) error {
	var xid string
	if err := conn.QueryRow(ctx, `SELECT pg_current_xact_id()::xid::text`).Scan(&xid); err != nil {
		return err
	}
	deadline := time.Now().Add(snapshotTimeout)
	for {
		var n int
		if err := conn.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity
			WHERE pid <> pg_backend_pid() AND backend_xmin IS NOT NULL AND age(backend_xmin) >= age($1::text::xid)`, xid).Scan(&n); err != nil {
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

func (s *Service) rewrite(ctx context.Context, conn *pgxpool.Conn, table string) error {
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
	if free, ok := freeBytes(s.CollectionsDir); ok && s.MinFreeBytes > 0 && need > 64<<20 && free < uint64(need)+s.MinFreeBytes {
		return fmt.Errorf("espace disque insuffisant : %.1f Go libres, %.1f Go nécessaires", float64(free)/(1<<30),
			float64(uint64(need)+s.MinFreeBytes)/(1<<30))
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

func freeBytes(path string) (uint64, bool) {
	var st syscall.Statfs_t
	if syscall.Statfs(path, &st) != nil {
		return 0, false
	}
	return uint64(st.Bavail) * uint64(st.Bsize), true
}
