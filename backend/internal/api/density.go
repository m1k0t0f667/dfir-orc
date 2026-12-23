package api

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/hbriffaux/dfir-orc/backend/internal/cases"
	"github.com/hbriffaux/dfir-orc/backend/internal/httpx"
)

// Density of a timeline: how many events each machine has in each slice of a
// period, and where its serious findings fall (ADR 0031).

const (
	densityBuckets    = 120
	maxDensityBuckets = 480
	// Collections are counted side by side: the pool of a case holds 8 connections.
	densityWorkers = 4
	densityTimeout = 20 * time.Second
	// With no period asked for, 1/200 of the dated events of a collection is
	// left out at each end: one file dated 1601 would flatten everything else.
	spanTrim = 200
)

type densityHost struct {
	CollectionID   int64   `json:"collection_id"`
	CollectionName string  `json:"collection_name"`
	Hostname       string  `json:"hostname"`
	Total          int64   `json:"total"`
	Counts         []int64 `json:"counts"`
	// Slices holding at least one open finding of that severity.
	Critical []int `json:"critical"`
	High     []int `json:"high"`
}

func (s *Server) caseDensity(w http.ResponseWriter, r *http.Request) error {
	c, err := s.pathCase(r)
	if err != nil {
		return err
	}
	ids, err := caseCollectionIDs(r, c)
	if err != nil {
		return err
	}
	return density(w, r, c, ids)
}

func (s *Server) collectionDensity(w http.ResponseWriter, r *http.Request) error {
	c, id, err := s.pathItem(r, cases.Collection)
	if err != nil {
		return err
	}
	return density(w, r, c, []int64{id})
}

// eachCollection runs fn for every collection, a few at a time, and returns
// the first error; the others are then cancelled.
func eachCollection(ctx context.Context, ids []int64, fn func(ctx context.Context, i int, id int64) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		wg    sync.WaitGroup
		once  sync.Once
		first error
		sem   = make(chan struct{}, densityWorkers)
	)
	for i, id := range ids {
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				once.Do(func() { first = ctx.Err() })
				return
			}
			if err := fn(ctx, i, id); err != nil {
				once.Do(func() { first = err })
				cancel()
			}
		}()
	}
	wg.Wait()
	return first
}

// eventSpan gives the period that holds the dated events of the collections,
// the most extreme ones left out; ok is false when none is dated.
func eventSpan(ctx context.Context, c *cases.Case, ids []int64) (lo, hi time.Time, ok bool, err error) {
	type span struct{ lo, hi *time.Time }
	spans := make([]span, len(ids))
	err = eachCollection(ctx, ids, func(ctx context.Context, i int, id int64) error {
		// Three walks of the (collection_id, ts) index: a count, then the two ends.
		return c.DB.QueryRow(ctx, `WITH n AS (SELECT count(*) / $2 AS k FROM events WHERE collection_id=$1 AND ts IS NOT NULL)
			SELECT (SELECT ts FROM events WHERE collection_id=$1 AND ts IS NOT NULL ORDER BY ts OFFSET (SELECT k FROM n) LIMIT 1),
			       (SELECT ts FROM events WHERE collection_id=$1 AND ts IS NOT NULL ORDER BY ts DESC OFFSET (SELECT k FROM n) LIMIT 1)`,
			id, spanTrim).Scan(&spans[i].lo, &spans[i].hi)
	})
	if err != nil {
		return lo, hi, false, err
	}
	for _, s := range spans {
		if s.lo == nil || s.hi == nil {
			continue
		}
		if !ok || s.lo.Before(lo) {
			lo = *s.lo
		}
		if !ok || s.hi.After(hi) {
			hi = *s.hi
		}
		ok = true
	}
	return lo, hi, ok, nil
}

func density(w http.ResponseWriter, r *http.Request, c *cases.Case, ids []int64) error {
	q := r.URL.Query()
	n := httpx.QueryInt(r, "buckets", densityBuckets, maxDensityBuckets)
	if n < 1 {
		n = densityBuckets
	}
	from, hasFrom := parseTimeParam(q.Get("from"))
	to, hasTo := parseTimeParam(q.Get("to"))
	if (q.Get("from") != "" && !hasFrom) || (q.Get("to") != "" && !hasTo) {
		return httpx.Errorf(http.StatusBadRequest, "période illisible")
	}
	if hasFrom && hasTo && !to.After(from) {
		return httpx.Errorf(http.StatusBadRequest, "la période se termine avant de commencer")
	}
	ctx, cancel := context.WithTimeout(r.Context(), densityTimeout)
	defer cancel()
	late := func(err error) error {
		if errors.Is(err, context.DeadlineExceeded) && r.Context().Err() == nil {
			return httpx.Errorf(http.StatusServiceUnavailable, "le calcul de l'activité a pris trop de temps : resserrez la période")
		}
		return err
	}

	hosts := make([]densityHost, 0, len(ids))
	rows, err := c.DB.Query(ctx, `SELECT id, name, hostname FROM collections WHERE id = ANY($1) AND deleting_at IS NULL ORDER BY id`, ids)
	if err != nil {
		return late(err)
	}
	ids = ids[:0:0]
	for rows.Next() {
		h := densityHost{Counts: []int64{}, Critical: []int{}, High: []int{}}
		if err := rows.Scan(&h.CollectionID, &h.CollectionName, &h.Hostname); err != nil {
			rows.Close()
			return err
		}
		hosts = append(hosts, h)
		ids = append(ids, h.CollectionID)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return late(err)
	}

	empty := func() error {
		httpx.JSON(w, http.StatusOK, map[string]any{"from": nil, "to": nil, "buckets": 0, "step_seconds": 0, "hosts": hosts})
		return nil
	}
	if len(ids) == 0 {
		return empty()
	}
	if !hasFrom || !hasTo {
		lo, hi, ok, err := eventSpan(ctx, c, ids)
		if err != nil {
			return late(err)
		}
		if !ok {
			return empty()
		}
		if !hasFrom {
			from = lo
		}
		if !hasTo {
			to = hi
		}
		// A single bound beyond the events, or events of one instant: an hour is shown.
		if !to.After(from) {
			if hasFrom {
				to = from.Add(time.Hour)
			} else if hasTo {
				from = to.Add(-time.Hour)
			} else {
				from, to = from.Add(-30*time.Minute), to.Add(30*time.Minute)
			}
		}
	}

	// Microseconds, as PostgreSQL keeps them: a Duration would overflow between 1601 and today.
	width := to.UnixMicro() - from.UnixMicro()
	step := max(width/int64(n), 1)
	if step*int64(n) < width {
		step++ // the last slice must reach the end of the period
	}
	slot := func(t time.Time) int {
		return int(min((t.UnixMicro()-from.UnixMicro())/step, int64(n-1)))
	}

	err = eachCollection(ctx, ids, func(ctx context.Context, i int, id int64) error {
		rows, err := c.DB.Query(ctx, `SELECT date_bin($4::bigint * interval '1 microsecond', ts, $2), count(*) FROM events
			WHERE collection_id=$1 AND ts >= $2 AND ts <= $3 GROUP BY 1`, id, from, to, step)
		if err != nil {
			return err
		}
		defer rows.Close()
		counts := make([]int64, n)
		var total int64
		for rows.Next() {
			var t time.Time
			var k int64
			if err := rows.Scan(&t, &k); err != nil {
				return err
			}
			counts[slot(t)] += k
			total += k
		}
		hosts[i].Counts, hosts[i].Total = counts, total
		return rows.Err()
	})
	if err != nil {
		return late(err)
	}

	at := make(map[int64]*densityHost, len(hosts))
	for i := range hosts {
		at[hosts[i].CollectionID] = &hosts[i]
	}
	marks, err := c.DB.Query(ctx, `SELECT collection_id, severity, date_bin($4::bigint * interval '1 microsecond', ts, $2) AS slice FROM findings_triaged
		WHERE collection_id = ANY($1) AND severity IN ('critical','high') AND triage_status = ANY($5) AND ts >= $2 AND ts <= $3
		GROUP BY 1, 2, 3 ORDER BY 1, 3`, ids, from, to, step, openStatuses)
	if err != nil {
		return late(err)
	}
	defer marks.Close()
	for marks.Next() {
		var id int64
		var sev string
		var t time.Time
		if err := marks.Scan(&id, &sev, &t); err != nil {
			return late(err)
		}
		h := at[id]
		if h == nil {
			continue
		}
		// An event of the very last instant shares the last slice: no slice twice.
		list := &h.High
		if sev == "critical" {
			list = &h.Critical
		}
		if k := slot(t); len(*list) == 0 || (*list)[len(*list)-1] != k {
			*list = append(*list, k)
		}
	}
	if err := marks.Err(); err != nil {
		return late(err)
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"from": from.UTC(), "to": to.UTC(), "buckets": n, "step_seconds": float64(step) / 1e6, "hosts": hosts})
	return nil
}
