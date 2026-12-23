// Package transfer moves evidence between databases: from the tables shared
// by older versions to the database of each case (conversion), and from one
// case to another (ADR 0021).
package transfer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/hbriffaux/dfir-orc/backend/internal/cases"
)

// Tables that follow a collection, parents first.
var collectionTables = []struct{ name, key, cols string }{
	{"collections", "id", "id, name, original_filename, format, hostname, os, status, error, size, sha256, meta, uploaded_by, created_at, deleting_at"},
	{"analysis_runs", "collection_id", "id, collection_id, engine, status, source_versions, stats, error, log, created_by, created_at, started_at, finished_at"},
	{"events", "collection_id", "id, collection_id, run_id, ts, artifact, message, data"},
	{"findings", "collection_id", "id, collection_id, run_id, engine, ts, severity, rule_title, rule_id, host, target, data"},
	{"http_requests", "collection_id", "id, collection_id, run_id, ts, tz_known, server, site, vhost, server_ip, client_ip, username, method, uri_stem, uri_query, status, bytes_out, bytes_in, time_taken, user_agent, referer, flagged, file, line"},
	{"processes", "collection_id", "id, collection_id, run_id, node, parent_node, host, pid, ppid, guid, image, name, command_line, user_name, logon_id, integrity, hashes, cwd, started_at, ended_at, sources, flags, refs, children"},
	{"finding_triage", "collection_id", "collection_id, fingerprint, status, note, assignee_id, updated_by, updated_at"},
	// Without its number, given again by the case that receives it: the
	// files are found by the token.
	{"memory_extracts", "collection_id", "collection_id, token, image, os, kind, pid, process, status, error, files, requested_by, requested_by_name, requested_at, finished_at"},
}

const collectorCols = "id, name, tool, os, arch, options, status, error, log, file_name, file_size, sha256, tool_versions, created_by, created_at, built_at, deleting_at"

// pipe streams the result of a query into a table of another database.
func pipe(ctx context.Context, src, dst *pgconn.PgConn, query, table, cols string) (int64, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	r, w := io.Pipe()
	sent := make(chan error, 1)
	go func() {
		_, err := src.CopyTo(ctx, w, `COPY (`+query+`) TO STDOUT (FORMAT binary)`)
		w.CloseWithError(err) // nil: end of the data
		sent <- err
	}()
	tag, err := dst.CopyFrom(ctx, r, `COPY `+table+` (`+cols+`) FROM STDIN (FORMAT binary)`)
	// Unblocks the sender when the receiver stopped first.
	_ = r.CloseWithError(errors.New("copie interrompue"))
	if serr := <-sent; err == nil {
		err = serr
	}
	if err != nil {
		return 0, fmt.Errorf("copie de %s : %w", table, err)
	}
	return tag.RowsAffected(), nil
}

// copyCollections copies collections and everything attached to them, and
// checks that every row has arrived. With a status, the collections take it
// in their new case and runs get new numbers, as do events and findings: they
// are only unique within a case.
func copyCollections(ctx context.Context, src *pgx.Conn, schema string, dst pgx.Tx, ids []int64, status string) error {
	if len(ids) == 0 {
		return nil
	}
	renumber := status != ""
	var oldRuns, newRuns []int64
	if renumber {
		rows, err := src.Query(ctx, `SELECT id FROM `+schema+`.analysis_runs WHERE collection_id = ANY($1) ORDER BY id`, ids)
		if err != nil {
			return err
		}
		if oldRuns, err = pgx.CollectRows(rows, pgx.RowTo[int64]); err != nil {
			return err
		}
		if rows, err = dst.Query(ctx, `SELECT nextval('analysis_runs_id_seq') FROM generate_series(1, $1::int)`, len(oldRuns)); err != nil {
			return err
		}
		if newRuns, err = pgx.CollectRows(rows, pgx.RowTo[int64]); err != nil {
			return err
		}
	}
	for _, t := range collectionTables {
		// Tables added after the source schema was written (the shared
		// tables of older versions have no http_requests or processes table).
		var present bool
		if err := src.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, schema+"."+t.name).Scan(&present); err != nil {
			return err
		}
		if !present {
			continue
		}
		cols, read := t.cols, t.cols
		from := schema + "." + t.name + " x"
		if renumber && t.name == "collections" {
			read = strings.Replace(read, "status", "'"+strings.ReplaceAll(status, "'", "''")+"'", 1)
		}
		if renumber && strings.HasPrefix(t.cols, "id, collection_id") {
			run := "x.run_id"
			if t.name == "analysis_runs" {
				run = "x.id"
				read = strings.Replace(read, "id, ", "m.n, ", 1)
			} else {
				cols = strings.TrimPrefix(cols, "id, ")
				read = strings.Replace(cols, "run_id", "m.n", 1)
			}
			from += " JOIN unnest(" + cases.IDList(oldRuns) + ", " + cases.IDList(newRuns) + ") m(o, n) ON m.o = " + run
		}
		n, err := pipe(ctx, src.PgConn(), dst.Conn().PgConn(), `SELECT `+read+` FROM `+from+` WHERE x.`+t.key+` = ANY(`+cases.IDList(ids)+`)`, t.name, cols)
		if err != nil {
			return err
		}
		if err := sameCount(ctx, src, schema+"."+t.name, t.key, ids, n, dst, t.name); err != nil {
			return err
		}
	}
	return nil
}

func copyCollectors(ctx context.Context, src *pgx.Conn, schema string, dst pgx.Tx, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	n, err := pipe(ctx, src.PgConn(), dst.Conn().PgConn(), `SELECT `+collectorCols+` FROM `+schema+`.collectors WHERE id = ANY(`+cases.IDList(ids)+`)`,
		"collectors", collectorCols)
	if err != nil {
		return err
	}
	return sameCount(ctx, src, schema+".collectors", "id", ids, n, dst, "collectors")
}

func sameCount(ctx context.Context, src *pgx.Conn, from, key string, ids []int64, sent int64, dst pgx.Tx, to string) error {
	var a, b int64
	if err := src.QueryRow(ctx, `SELECT count(*) FROM `+from+` WHERE `+key+` = ANY($1)`, ids).Scan(&a); err != nil {
		return err
	}
	if err := dst.QueryRow(ctx, `SELECT count(*) FROM `+to+` WHERE `+key+` = ANY($1)`, ids).Scan(&b); err != nil {
		return err
	}
	if a != b || a != sent {
		return fmt.Errorf("contrôle de %s : %d lignes d'origine, %d copiées", to, a, b)
	}
	return nil
}

// moveDir renames a directory. It can be replayed: a directory already moved,
// or that never existed, is not an error.
func moveDir(from, to string) error {
	if _, err := os.Lstat(from); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(to), 0o750); err != nil {
		return err
	}
	if _, err := os.Lstat(to); err == nil {
		return fmt.Errorf("%s existe déjà", to)
	}
	return os.Rename(from, to)
}
