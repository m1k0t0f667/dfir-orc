package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/hbriffaux/dfir-orc/backend/internal/analysis"
	"github.com/hbriffaux/dfir-orc/backend/internal/httpx"
)

// Case-wide investigation views (ADR 0009).

// maxCaseTimelineDepth caps offset+limit of the merged case timeline: each
// collection is read in index order up to this depth.
const maxCaseTimelineDepth = 10000

// caseCollectionIDs returns the collections of a case, optionally narrowed
// to a requested subset.
func (s *Server) caseCollectionIDs(r *http.Request, caseID int64) ([]int64, error) {
	rows, err := s.DB.Query(r.Context(), `SELECT id FROM collections WHERE case_id=$1 ORDER BY id`, caseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	want := map[int64]bool{}
	for _, id := range int64List(r.URL.Query()["collection_id"]) {
		want[id] = true
	}
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		if len(want) == 0 || want[id] {
			out = append(out, id)
		}
	}
	return out, rows.Err()
}

type caseEventRow struct {
	ID             int64           `json:"id"`
	CollectionID   int64           `json:"collection_id"`
	CollectionName string          `json:"collection_name"`
	Hostname       string          `json:"hostname"`
	TS             *time.Time      `json:"ts"`
	Artifact       string          `json:"artifact"`
	Message        string          `json:"message"`
	Data           json.RawMessage `json:"data,omitempty"`
}

// eventFilters builds the timeline conditions; coll is the condition that
// selects the collection(s) and is added first.
func eventFilters(r *http.Request, f *filterBuilder, coll string, collArg ...any) *filterBuilder {
	q := r.URL.Query()
	f.add(coll, collArg...)
	if v := q["artifact"]; len(v) > 0 {
		f.add("artifact = ANY(?)", v)
	}
	if v := strings.TrimSpace(q.Get("q")); v != "" {
		f.add("message ILIKE ?", like(v))
	}
	if t, ok := parseTimeParam(q.Get("from")); ok {
		f.add("ts >= ?", t)
	}
	if t, ok := parseTimeParam(q.Get("to")); ok {
		f.add("ts <= ?", t)
	}
	if q.Get("dated") == "1" {
		f.add("ts IS NOT NULL")
	}
	return f
}

// caseTimeline merges the timelines of every collection of a case. Each
// collection is read in (collection_id, ts) index order up to offset+limit
// rows, then the already sorted lists are merged: the cost depends on the
// page, not on the size of the case.
func (s *Server) caseTimeline(w http.ResponseWriter, r *http.Request) error {
	caseID, err := httpx.PathID(r, "case")
	if err != nil {
		return err
	}
	ids, err := s.caseCollectionIDs(r, caseID)
	if err != nil {
		return err
	}
	limit, offset := httpx.QueryInt(r, "limit", 200, 1000), httpx.QueryInt(r, "offset", 0, 0)
	if offset >= maxCaseTimelineDepth {
		return httpx.Errorf(http.StatusBadRequest, fmt.Sprintf("au-delà de %d événements, resserrez la période ou les filtres", maxCaseTimelineDepth))
	}
	// The last reachable page is cut short instead of refused, whatever the page size.
	limit = min(limit, maxCaseTimelineDepth-offset)
	if len(ids) == 0 {
		httpx.JSON(w, http.StatusOK, map[string]any{"total": 0, "total_capped": false, "items": []caseEventRow{}})
		return nil
	}
	desc := r.URL.Query().Get("order") == "desc"
	inner, outer := "ts ASC NULLS LAST, id", "e.ts ASC NULLS LAST, e.collection_id, e.id"
	if desc {
		inner, outer = "ts DESC NULLS LAST, id DESC", "e.ts DESC NULLS LAST, e.collection_id DESC, e.id DESC"
	}

	var total int64
	cf := eventFilters(r, &filterBuilder{}, "collection_id = ANY(?)", ids)
	if err := s.DB.QueryRow(r.Context(), `SELECT count(*) FROM (SELECT 1 FROM events`+cf.where()+` LIMIT 100001) t`, cf.args...).Scan(&total); err != nil {
		return err
	}

	// $1 is the id array unnested below.
	f := eventFilters(r, &filterBuilder{args: []any{ids}}, "collection_id = cid.id")
	where := f.where()
	args := append(f.args, offset+limit, limit, offset)
	n := len(args)
	rows, err := s.DB.Query(r.Context(), fmt.Sprintf(`SELECT e.id, e.collection_id, c.name, c.hostname, e.ts, e.artifact, e.message, e.data
		FROM unnest($1::bigint[]) AS cid(id)
		JOIN collections c ON c.id = cid.id
		CROSS JOIN LATERAL (SELECT id, collection_id, ts, artifact, message, data FROM events %s ORDER BY %s LIMIT $%d) e
		ORDER BY %s LIMIT $%d OFFSET $%d`, where, inner, n-2, outer, n-1, n), args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	items := []caseEventRow{}
	for rows.Next() {
		var e caseEventRow
		if err := rows.Scan(&e.ID, &e.CollectionID, &e.CollectionName, &e.Hostname, &e.TS, &e.Artifact, &e.Message, &e.Data); err != nil {
			return err
		}
		items = append(items, e)
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"total": total, "total_capped": total > 100000, "items": items,
		"max_depth": maxCaseTimelineDepth})
	return rows.Err()
}

func (s *Server) caseArtifacts(w http.ResponseWriter, r *http.Request) error {
	caseID, err := httpx.PathID(r, "case")
	if err != nil {
		return err
	}
	ids, err := s.caseCollectionIDs(r, caseID)
	if err != nil {
		return err
	}
	rows, err := s.DB.Query(r.Context(), `SELECT artifact, count(*), count(DISTINCT collection_id) FROM events
		WHERE collection_id = ANY($1) GROUP BY artifact ORDER BY artifact`, ids)
	if err != nil {
		return err
	}
	defer rows.Close()
	type art struct {
		Artifact string `json:"artifact"`
		Count    int    `json:"count"`
		Hosts    int    `json:"hosts"`
	}
	out := []art{}
	for rows.Next() {
		var a art
		if err := rows.Scan(&a.Artifact, &a.Count, &a.Hosts); err != nil {
			return err
		}
		out = append(out, a)
	}
	httpx.JSON(w, http.StatusOK, out)
	return rows.Err()
}

// caseSearch is the pivot: for an indicator, per machine of the case, how
// many events and findings contain it, first and last seen.
func (s *Server) caseSearch(w http.ResponseWriter, r *http.Request) error {
	caseID, err := httpx.PathID(r, "case")
	if err != nil {
		return err
	}
	q := analysis.Refang(r.URL.Query().Get("q"))
	if len([]rune(q)) < 3 {
		return httpx.Errorf(http.StatusBadRequest, "3 caractères minimum")
	}
	typ := r.URL.Query().Get("type")
	if typ == "auto" {
		typ = analysis.GuessIOCType(q)
	} else if typ != "" {
		if typ = analysis.CanonicalIOCType(typ); typ == "" {
			return httpx.Errorf(http.StatusBadRequest, "type d'indicateur inconnu")
		}
	}
	op, pat := "ILIKE", like(q)
	if typ != "" && typ != analysis.IOCString {
		norm, err := analysis.NormalizeIOC(typ, q)
		if err != nil {
			return httpx.Errorf(http.StatusBadRequest, err.Error())
		}
		q = norm
		op, pat = analysis.IOCMatch(typ, q)
	}
	type hostHit struct {
		CollectionID   int64      `json:"collection_id"`
		CollectionName string     `json:"collection_name"`
		Hostname       string     `json:"hostname"`
		Events         int64      `json:"events"`
		EventsFirst    *time.Time `json:"events_first"`
		EventsLast     *time.Time `json:"events_last"`
		Findings       int64      `json:"findings"`
		FindingsFirst  *time.Time `json:"findings_first"`
		FindingsLast   *time.Time `json:"findings_last"`
	}
	rows, err := s.DB.Query(r.Context(), `SELECT c.id, c.name, c.hostname, ev.n, ev.first, ev.last, fi.n, fi.first, fi.last
		FROM collections c
		CROSS JOIN LATERAL (SELECT count(*) n, min(ts) first, max(ts) last FROM events WHERE collection_id=c.id AND message `+op+` $2) ev
		CROSS JOIN LATERAL (SELECT count(*) n, min(ts) first, max(ts) last FROM findings
			WHERE collection_id=c.id AND (rule_title `+op+` $2 OR target `+op+` $2 OR data::text `+op+` $2)) fi
		WHERE c.case_id=$1
		ORDER BY LEAST(ev.first, fi.first) NULLS LAST, c.id`, caseID, pat)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []hostHit{}
	for rows.Next() {
		var h hostHit
		if err := rows.Scan(&h.CollectionID, &h.CollectionName, &h.Hostname, &h.Events, &h.EventsFirst, &h.EventsLast,
			&h.Findings, &h.FindingsFirst, &h.FindingsLast); err != nil {
			return err
		}
		out = append(out, h)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"query": q, "type": typ, "hosts": out})
	return nil
}
