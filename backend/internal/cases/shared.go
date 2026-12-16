package cases

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Rows of the control database copied into every case: platform-wide IOCs and
// suppressions, and the names of the accounts. Names are never removed, so
// that the author of a triage stays known.
var shared = []struct {
	table string
	read  string
	cols  []string
	prune string
}{
	{"people", `SELECT id, username FROM users`, []string{"id", "username"}, ""},
	{"iocs", `SELECT id, true, type, value, description, severity, source, enabled, created_by, created_at, updated_at FROM iocs`,
		[]string{"id", "shared", "type", "value", "description", "severity", "source", "enabled", "created_by", "created_at", "updated_at"},
		`DELETE FROM iocs WHERE shared AND id NOT IN (SELECT id FROM incoming)`},
	{"finding_suppressions", `SELECT id, true, engine, rule_title, host, target_contains, reason, created_by, created_at FROM finding_suppressions`,
		[]string{"id", "shared", "engine", "rule_title", "host", "target_contains", "reason", "created_by", "created_at"},
		`DELETE FROM finding_suppressions WHERE shared AND id NOT IN (SELECT id FROM incoming)`},
}

// syncShared refreshes the shared rows of a case and returns their version.
func syncShared(ctx context.Context, control, pool *pgxpool.Pool) (int64, error) {
	// One snapshot: the rows read are those of this version.
	src, err := control.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return 0, err
	}
	defer func() { _ = src.Rollback(context.WithoutCancel(ctx)) }()
	dst, err := pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = dst.Rollback(context.WithoutCancel(ctx)) }()

	var rev int64
	if err := src.QueryRow(ctx, `SELECT rev FROM shared_state`).Scan(&rev); err != nil {
		return 0, err
	}
	for _, t := range shared {
		rows, err := src.Query(ctx, t.read)
		if err != nil {
			return 0, err
		}
		list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) ([]any, error) { return r.Values() })
		if err != nil {
			return 0, err
		}
		if _, err := dst.Exec(ctx, `CREATE TEMP TABLE incoming (LIKE `+t.table+` INCLUDING DEFAULTS) ON COMMIT DROP`); err != nil {
			return 0, err
		}
		if _, err := dst.CopyFrom(ctx, pgx.Identifier{"incoming"}, t.cols, pgx.CopyFromRows(list)); err != nil {
			return 0, err
		}
		if t.prune != "" {
			if _, err := dst.Exec(ctx, t.prune); err != nil {
				return 0, err
			}
		}
		cols, set := "", ""
		for i, c := range t.cols {
			if i > 0 {
				cols += ", "
				set += ", "
			}
			cols += c
			set += c + "=EXCLUDED." + c
		}
		if _, err := dst.Exec(ctx, `INSERT INTO `+t.table+` AS cur (`+cols+`) SELECT `+cols+` FROM incoming
			ON CONFLICT (id) DO UPDATE SET `+set+` WHERE cur.* IS DISTINCT FROM EXCLUDED.*`); err != nil {
			return 0, err
		}
		if _, err := dst.Exec(ctx, `DROP TABLE incoming`); err != nil {
			return 0, err
		}
	}
	if _, err := dst.Exec(ctx, `UPDATE case_state SET shared_rev=$1`, rev); err != nil {
		return 0, err
	}
	return rev, dst.Commit(ctx)
}
