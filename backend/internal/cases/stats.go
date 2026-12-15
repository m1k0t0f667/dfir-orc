package cases

import (
	"context"
	"sort"
	"sync"
)

// OpenFindings restricts a findings_triaged query to findings still open.
const OpenFindings = `triage_status IN ('new','in_progress','true_positive')`

// Hit is a rule that matched on a collection, for the dashboard.
type Hit struct {
	CollectionID int64  `json:"collection_id"`
	Collection   string `json:"collection"`
	Hostname     string `json:"hostname"`
	Rule         string `json:"rule"`
	Engine       string `json:"engine"`
	Severity     string `json:"severity"`
	Count        int    `json:"count"`
}

const maxHits = 12

// Stats are the counters of a case. They stay in memory: the control database
// must not hold what they say about the evidence.
type Stats struct {
	Collections int
	Collectors  int
	Severities  map[string]int // open findings
	Top         []Hit          // critical and high
}

type stats struct {
	mu  sync.Mutex
	rev map[int64]int64 // bumped by each change of the case
	val map[int64]cached
}

type cached struct {
	rev int64
	Stats
}

func newStats() stats { return stats{rev: map[int64]int64{}, val: map[int64]cached{}} }

func (s *stats) drop(id int64) {
	s.mu.Lock()
	delete(s.val, id)
	s.mu.Unlock()
}

// Touch says that the counters of a case have changed.
func (m *Manager) Touch(id int64) {
	m.stats.mu.Lock()
	m.stats.rev[id]++
	m.stats.mu.Unlock()
}

// TouchAll says that the counters of every case have changed.
func (m *Manager) TouchAll() {
	m.stats.mu.Lock()
	m.stats.val = map[int64]cached{}
	for id := range m.stats.rev {
		m.stats.rev[id]++
	}
	m.stats.mu.Unlock()
}

// Stats returns the counters of these cases, read again only for those that
// changed. A case that cannot be read is absent from the result.
func (m *Manager) Stats(ctx context.Context, list []Info) (map[int64]Stats, error) {
	out := map[int64]Stats{}
	var stale []int64
	m.stats.mu.Lock()
	for _, i := range list {
		if v, ok := m.stats.val[i.ID]; ok && v.rev == m.stats.rev[i.ID] {
			out[i.ID] = v.Stats
		} else if i.State == StateReady {
			stale = append(stale, i.ID)
		}
	}
	m.stats.mu.Unlock()
	var mu sync.Mutex
	err := m.each(ctx, stale, func(ctx context.Context, c *Case) error {
		m.stats.mu.Lock()
		rev := m.stats.rev[c.ID]
		m.stats.mu.Unlock()
		v, err := readStats(ctx, c)
		if err != nil {
			return err
		}
		m.stats.mu.Lock()
		m.stats.val[c.ID] = cached{rev, v}
		m.stats.mu.Unlock()
		mu.Lock()
		out[c.ID] = v
		mu.Unlock()
		return nil
	})
	return out, err
}

func readStats(ctx context.Context, c *Case) (Stats, error) {
	v := Stats{Severities: map[string]int{}}
	if err := c.DB.QueryRow(ctx, `SELECT (SELECT count(*) FROM collections WHERE deleting_at IS NULL), (SELECT count(*) FROM collectors WHERE deleting_at IS NULL),
		(SELECT COALESCE(jsonb_object_agg(severity, n), '{}') FROM (SELECT severity, count(*) n FROM findings_triaged WHERE `+OpenFindings+` GROUP BY severity) s)`).
		Scan(&v.Collections, &v.Collectors, &v.Severities); err != nil {
		return v, err
	}
	if v.Severities["critical"]+v.Severities["high"] == 0 {
		return v, nil
	}
	rows, err := c.DB.Query(ctx, `SELECT collection_id, collection_name, collection_host, rule_title, engine, severity, count(*)
		FROM findings_triaged WHERE severity IN ('critical','high') AND `+OpenFindings+`
		GROUP BY 1,2,3,4,5,6 ORDER BY severity, count(*) DESC LIMIT $1`, maxHits)
	if err != nil {
		return v, err
	}
	defer rows.Close()
	for rows.Next() {
		var h Hit
		if err := rows.Scan(&h.CollectionID, &h.Collection, &h.Hostname, &h.Rule, &h.Engine, &h.Severity, &h.Count); err != nil {
			return v, err
		}
		v.Top = append(v.Top, h)
	}
	return v, rows.Err()
}

// Top merges the dashboard hits of several cases: critical first, then the
// most frequent.
func Top(all map[int64]Stats) []Hit {
	out := []Hit{}
	for _, v := range all {
		out = append(out, v.Top...)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Severity != b.Severity {
			return a.Severity < b.Severity // critical < high
		}
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		return a.CollectionID > b.CollectionID
	})
	return out[:min(len(out), maxHits)]
}
