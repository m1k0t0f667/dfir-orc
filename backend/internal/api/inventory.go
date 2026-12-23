package api

import (
	"context"
	"errors"
	"io/fs"
	"net/http"
	"path/filepath"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/httpx"
)

// What deleting a case erases, shown before its name is asked (ADR 0021).

// The directory of a case can hold millions of extracted files: past this
// time the size found so far is given, and said to be partial.
const inventoryWalk = 5 * time.Second

type caseInventory struct {
	Collections int64 `json:"collections"`
	// Size of the archives as they were received.
	ArchiveBytes int64 `json:"archive_bytes"`
	Events       int64 `json:"events"`
	Findings     int64 `json:"findings"`
	// Findings somebody gave a status, an analyst or a comment.
	Triaged      int64 `json:"triaged"`
	Suppressions int64 `json:"suppressions"`
	IOCs         int64 `json:"iocs"`
	Collectors   int64 `json:"collectors"`
	Members      int64 `json:"members"`
	// Jobs queued or running on the case: deleting stops them.
	Running int64 `json:"running"`
	// Database of the case, as PostgreSQL stores it.
	DatabaseBytes int64 `json:"database_bytes"`
	// Directory of the case: archives, extracted files, collectors.
	DiskBytes   int64 `json:"disk_bytes"`
	DiskFiles   int64 `json:"disk_files"`
	DiskPartial bool  `json:"disk_partial"`
}

func (s *Server) caseInventory(w http.ResponseWriter, r *http.Request) error {
	c, err := s.pathCase(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	var v caseInventory
	if err := c.DB.QueryRow(ctx, `SELECT (SELECT count(*) FROM collections), (SELECT COALESCE(sum(size), 0) FROM collections),
		(SELECT count(*) FROM events), (SELECT count(*) FROM findings), (SELECT count(*) FROM finding_triage),
		(SELECT count(*) FROM finding_suppressions), (SELECT count(*) FROM iocs WHERE NOT shared), (SELECT count(*) FROM collectors),
		pg_database_size(current_database())`).
		Scan(&v.Collections, &v.ArchiveBytes, &v.Events, &v.Findings, &v.Triaged, &v.Suppressions, &v.IOCs, &v.Collectors, &v.DatabaseBytes); err != nil {
		return err
	}
	if err := s.DB.QueryRow(ctx, `SELECT (SELECT count(*) FROM case_members WHERE case_id = $1),
		(SELECT count(*) FROM jobs j WHERE j.status IN ('queued', 'running') AND EXISTS (SELECT 1 FROM case_items i WHERE i.case_id = $1
			AND ((i.kind = 'collection' AND i.id = (j.payload->>'collection_id')::bigint)
			  OR (i.kind = 'collector' AND i.id = (j.payload->>'collector_id')::bigint))))`, c.ID).
		Scan(&v.Members, &v.Running); err != nil {
		return err
	}
	v.DiskBytes, v.DiskFiles, v.DiskPartial = dirSize(ctx, c.Dir, inventoryWalk)
	w.Header().Set("Cache-Control", "no-store")
	httpx.JSON(w, http.StatusOK, v)
	return nil
}

// dirSize adds up the regular files under dir. It stops at the deadline, or
// at the first directory it cannot read, and then says the sum is partial.
func dirSize(ctx context.Context, dir string, limit time.Duration) (bytes, files int64, partial bool) {
	deadline := time.Now().Add(limit)
	err := filepath.WalkDir(dir, func(_ string, e fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		if ctx.Err() != nil || time.Now().After(deadline) {
			return context.DeadlineExceeded
		}
		if e.Type().IsRegular() {
			if i, err := e.Info(); err == nil {
				bytes += i.Size()
				files++
			}
		}
		return nil
	})
	return bytes, files, err != nil
}

// getDeletion gives the progress of one deletion to whoever asked for it, or
// may follow them all. Its report holds numbers and hashes, no name.
func (s *Server) getDeletion(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		return err
	}
	u := auth.FromContext(r.Context())
	var by int64
	err = s.DB.QueryRow(r.Context(), `SELECT COALESCE(requested_by, 0) FROM deletions WHERE id = $1`, id).Scan(&by)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && by != u.ID && !u.Can(auth.PermDeletionsManage)) {
		return httpx.Errorf(http.StatusNotFound, "suppression introuvable")
	}
	if err != nil {
		return err
	}
	d, err := s.Purge.Get(r.Context(), id)
	if err != nil {
		return err
	}
	w.Header().Set("Cache-Control", "no-store")
	httpx.JSON(w, http.StatusOK, d)
	return nil
}
