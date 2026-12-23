package cases

import (
	"context"
	"sort"
	"sync"
	"time"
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

// Waiting is a collection whose protected archives wait for their password.
type Waiting struct {
	CollectionID int64
	Collection   string
	Hostname     string
	Archives     []string
	Since        time.Time
}

// Stats are the counters of a case. They stay in memory: the control database
// must not hold what they say about the evidence.
type Stats struct {
	Collections int
	Collectors  int
	Machines    int            // distinct host names; a collection without one counts for itself
	Severities  map[string]int // open findings
	Rules       map[string]int // rules with an open finding, by severity
	ToTriage    int            // rules with a finding nobody has looked at
	Top         []Hit          // critical and high
	// The last thing anybody, or an engine, did in the case.
	LastActivity *time.Time
	Protected    []Waiting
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
	v := Stats{Severities: map[string]int{}, Rules: map[string]int{}}
	// A rule is what the list of findings shows on one line: engine, title and severity.
	if err := c.DB.QueryRow(ctx, `WITH open AS (SELECT engine, rule_title, severity, count(*) n, bool_or(triage_status = 'new') fresh
			FROM findings_triaged WHERE `+OpenFindings+` GROUP BY 1, 2, 3)
		SELECT (SELECT count(*) FROM collections WHERE deleting_at IS NULL), (SELECT count(*) FROM collectors WHERE deleting_at IS NULL),
		(SELECT count(DISTINCT COALESCE(NULLIF(lower(hostname), ''), id::text)) FROM collections WHERE deleting_at IS NULL),
		(SELECT COALESCE(jsonb_object_agg(severity, n), '{}') FROM (SELECT severity, sum(n) n FROM open GROUP BY severity) s),
		(SELECT COALESCE(jsonb_object_agg(severity, n), '{}') FROM (SELECT severity, count(*) n FROM open GROUP BY severity) s),
		(SELECT count(*) FROM open WHERE fresh),
		(SELECT max(t) FROM (SELECT (SELECT created_at FROM audit_log ORDER BY id DESC LIMIT 1) t
			UNION ALL SELECT max(COALESCE(finished_at, started_at, created_at)) FROM analysis_runs
			UNION ALL SELECT max(created_at) FROM collections WHERE deleting_at IS NULL) x)`).
		Scan(&v.Collections, &v.Collectors, &v.Machines, &v.Severities, &v.Rules, &v.ToTriage, &v.LastActivity); err != nil {
		return v, err
	}
	waiting, err := c.DB.Query(ctx, `SELECT id, name, hostname, ARRAY(SELECT jsonb_array_elements_text(meta->'protected_archives')), created_at
		FROM collections WHERE deleting_at IS NULL AND status = 'ready' AND jsonb_typeof(meta->'protected_archives') = 'array'
			AND jsonb_array_length(meta->'protected_archives') > 0 ORDER BY created_at`)
	if err != nil {
		return v, err
	}
	for waiting.Next() {
		var w Waiting
		if err := waiting.Scan(&w.CollectionID, &w.Collection, &w.Hostname, &w.Archives, &w.Since); err != nil {
			waiting.Close()
			return v, err
		}
		v.Protected = append(v.Protected, w)
	}
	waiting.Close()
	if err := waiting.Err(); err != nil {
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
