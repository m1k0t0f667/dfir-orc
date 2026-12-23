package api

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/cases"
	"github.com/hbriffaux/dfir-orc/backend/internal/httpx"
	"github.com/hbriffaux/dfir-orc/backend/internal/jobs"
)

// Activity: what waits for the user, what is running and what has just
// ended, in the cases they belong to. The jobs of the platform (sources,
// rules) are shown to everybody: they say nothing about any evidence.

const (
	activityDone   = 10
	activityWindow = 24 * time.Hour
)

type activityItem struct {
	// Kind of the job; collection.protected for archives waiting for their
	// password; deletion.case, deletion.collection or deletion.collector.
	Kind string `json:"kind"`
	// waiting, queued, running, done or failed.
	Status string `json:"status"`
	JobID  int64  `json:"job_id,omitempty"`
	// Of a deletion, with the number of what it erases: its name is gone with it.
	DeletionID   int64      `json:"deletion_id,omitempty"`
	TargetID     int64      `json:"target_id,omitempty"`
	CaseID       int64      `json:"case_id,omitempty"`
	CaseName     string     `json:"case_name,omitempty"`
	CollectionID int64      `json:"collection_id,omitempty"`
	Collection   string     `json:"collection,omitempty"`
	Hostname     string     `json:"hostname,omitempty"`
	CollectorID  int64      `json:"collector_id,omitempty"`
	Collector    string     `json:"collector,omitempty"`
	Engine       string     `json:"engine,omitempty"`
	Source       string     `json:"source,omitempty"`
	Archives     []string   `json:"archives,omitempty"`
	Error        string     `json:"error,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	StartedAt    *time.Time `json:"started_at,omitempty"`
	FinishedAt   *time.Time `json:"finished_at,omitempty"`

	runID int64
}

func (s *Server) activity(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	list, err := s.Cases.List(ctx)
	if err != nil {
		return err
	}
	mine := map[int64]cases.Info{}
	for _, i := range list {
		mine[i.ID] = i
	}
	stats, err := s.Cases.Stats(ctx, list)
	if err != nil {
		return err
	}
	waiting := []activityItem{}
	for _, i := range list {
		// Only for those who can give the password.
		if !slices.Contains(i.Permissions, auth.PermCollectionsWrite) {
			continue
		}
		for _, p := range stats[i.ID].Protected {
			waiting = append(waiting, activityItem{Kind: "collection.protected", Status: "waiting", CaseID: i.ID, CaseName: i.Name,
				CollectionID: p.CollectionID, Collection: p.Collection, Hostname: p.Hostname, Archives: p.Archives, CreatedAt: p.Since})
		}
	}
	sort.SliceStable(waiting, func(a, b int) bool { return waiting[a].CreatedAt.Before(waiting[b].CreatedAt) })

	rows, err := s.DB.Query(ctx, `SELECT id, kind, payload, status, error, created_at, started_at, finished_at FROM jobs
		WHERE status IN ('queued','running') OR finished_at > now() - $1::interval ORDER BY id DESC LIMIT 500`, activityWindow.String())
	if err != nil {
		return err
	}
	var all []activityItem
	var collections, collectors []int64
	for rows.Next() {
		var j jobs.Job
		if err := rows.Scan(&j.ID, &j.Kind, &j.Payload, &j.Status, &j.Error, &j.CreatedAt, &j.StartedAt, &j.FinishedAt); err != nil {
			rows.Close()
			return err
		}
		var p struct {
			CollectionID int64  `json:"collection_id"`
			CollectorID  int64  `json:"collector_id"`
			RunID        int64  `json:"run_id"`
			SourceID     string `json:"source_id"`
		}
		_ = json.Unmarshal(j.Payload, &p)
		first, _, _ := strings.Cut(j.Error, "\n")
		all = append(all, activityItem{Kind: j.Kind, Status: j.Status, JobID: j.ID, CollectionID: p.CollectionID, CollectorID: p.CollectorID,
			Source: p.SourceID, Error: first, CreatedAt: j.CreatedAt, StartedAt: j.StartedAt, FinishedAt: j.FinishedAt, runID: p.RunID})
		if p.CollectionID != 0 {
			collections = append(collections, p.CollectionID)
		} else if p.CollectorID != 0 {
			collectors = append(collectors, p.CollectorID)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	// A job belongs to the case of what it works on. One that works on
	// something deleted since, or on a case of somebody else, is left out.
	owner, err := s.jobOwners(ctx, collections, collectors)
	if err != nil {
		return err
	}
	running, done := []activityItem{}, []activityItem{}
	for _, a := range all {
		switch {
		case a.CollectionID != 0:
			a.CaseID = owner[caseItem{cases.Collection, a.CollectionID}]
		case a.CollectorID != 0:
			a.CaseID = owner[caseItem{cases.Collector, a.CollectorID}]
		}
		if a.CollectionID+a.CollectorID != 0 {
			i, ok := mine[a.CaseID]
			if !ok {
				continue
			}
			a.CaseName = i.Name
		}
		if a.Status == "queued" || a.Status == "running" {
			running = append(running, a)
		} else if len(done) < activityDone {
			done = append(done, a)
		}
	}
	// What runs before what waits its turn, the oldest first.
	sort.SliceStable(running, func(a, b int) bool {
		if (running[a].Status == "running") != (running[b].Status == "running") {
			return running[a].Status == "running"
		}
		return running[a].JobID < running[b].JobID
	})
	if err := s.nameActivity(ctx, running, done); err != nil {
		return err
	}
	// Deletions: those the user asked for, all of them for who may follow them.
	// One that failed waits for somebody to retry it.
	u := auth.FromContext(ctx)
	dels, err := s.DB.Query(ctx, `SELECT id, kind, target_id, status, error, requested_at, finished_at FROM deletions
		WHERE (status <> 'done' OR finished_at > now() - $1::interval) AND (requested_by = $2 OR $3) ORDER BY id DESC LIMIT 50`,
		activityWindow.String(), u.ID, u.Can(auth.PermDeletionsManage))
	if err != nil {
		return err
	}
	for dels.Next() {
		a := activityItem{}
		var long string
		if err := dels.Scan(&a.DeletionID, &a.Kind, &a.TargetID, &a.Status, &long, &a.CreatedAt, &a.FinishedAt); err != nil {
			dels.Close()
			return err
		}
		a.Kind = "deletion." + a.Kind
		a.Error, _, _ = strings.Cut(long, "\n")
		switch a.Status {
		case "failed":
			waiting = append(waiting, a)
		case "done":
			done = append(done, a)
		default:
			running = append(running, a)
		}
	}
	dels.Close()
	if err := dels.Err(); err != nil {
		return err
	}
	sort.SliceStable(done, func(a, b int) bool {
		return done[a].FinishedAt != nil && (done[b].FinishedAt == nil || done[a].FinishedAt.After(*done[b].FinishedAt))
	})
	if len(done) > activityDone {
		done = done[:activityDone]
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"waiting": waiting, "running": running, "done": done})
	return nil
}

// caseItem names a collection or a collector across cases.
type caseItem struct {
	kind string
	id   int64
}

// jobOwners gives the case of each collection and collector that still exists.
func (s *Server) jobOwners(ctx context.Context, collections, collectors []int64) (map[caseItem]int64, error) {
	owner := map[caseItem]int64{}
	if len(collections)+len(collectors) == 0 {
		return owner, nil
	}
	rows, err := s.DB.Query(ctx, `SELECT kind, id, case_id FROM case_items WHERE deleting_at IS NULL
		AND ((kind = $1 AND id = ANY($2)) OR (kind = $3 AND id = ANY($4)))`, cases.Collection, collections, cases.Collector, collectors)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var k caseItem
		var caseID int64
		if err := rows.Scan(&k.kind, &k.id, &caseID); err != nil {
			return nil, err
		}
		owner[k] = caseID
	}
	return owner, rows.Err()
}

// visibleJobs keeps the jobs the user may read. Those of the platform are
// for everybody. One that works in a case is for its members; who may see
// every case also sees that it exists, without its error, which can name a
// file or a machine of the case.
func (s *Server) visibleJobs(ctx context.Context, list []jobs.Job) ([]jobs.Job, error) {
	type target struct {
		CollectionID int64 `json:"collection_id"`
		CollectorID  int64 `json:"collector_id"`
	}
	targets := make([]target, len(list))
	var collections, collectors []int64
	for i, j := range list {
		_ = json.Unmarshal(j.Payload, &targets[i])
		if id := targets[i].CollectionID; id != 0 {
			collections = append(collections, id)
		} else if id := targets[i].CollectorID; id != 0 {
			collectors = append(collectors, id)
		}
	}
	owner, err := s.jobOwners(ctx, collections, collectors)
	if err != nil {
		return nil, err
	}
	member, err := s.Cases.List(ctx)
	if err != nil {
		return nil, err
	}
	mine := map[int64]bool{}
	for _, i := range member {
		mine[i.ID] = true
	}
	all := auth.FromContext(ctx).Can(auth.PermCasesAdmin)
	out := []jobs.Job{}
	for i, j := range list {
		t := targets[i]
		switch {
		case t.CollectionID == 0 && t.CollectorID == 0:
		case t.CollectionID != 0 && mine[owner[caseItem{cases.Collection, t.CollectionID}]]:
		case t.CollectionID == 0 && mine[owner[caseItem{cases.Collector, t.CollectorID}]]:
		case all:
			j.Error = ""
		default:
			continue
		}
		out = append(out, j)
	}
	return out, nil
}

// nameActivity reads, in each case, the names of what its jobs work on.
func (s *Server) nameActivity(ctx context.Context, lists ...[]activityItem) error {
	type ids struct{ collections, collectors, runs []int64 }
	byCase := map[int64]*ids{}
	for _, l := range lists {
		for _, a := range l {
			if a.CaseID == 0 {
				continue
			}
			v := byCase[a.CaseID]
			if v == nil {
				v = &ids{}
				byCase[a.CaseID] = v
			}
			if a.CollectionID != 0 {
				v.collections = append(v.collections, a.CollectionID)
			}
			if a.CollectorID != 0 {
				v.collectors = append(v.collectors, a.CollectorID)
			}
			if a.runID != 0 {
				v.runs = append(v.runs, a.runID)
			}
		}
	}
	type key struct {
		caseID int64
		kind   string
		id     int64
	}
	names := map[key][2]string{}
	for caseID, v := range byCase {
		c, err := s.Cases.Open(ctx, caseID)
		if err != nil {
			continue // deleted meanwhile, or not converted yet: the job shows without a name
		}
		rows, err := c.DB.Query(ctx, `SELECT 'collection', id, name, hostname FROM collections WHERE id = ANY($1)
			UNION ALL SELECT 'collector', id, name, '' FROM collectors WHERE id = ANY($2)
			UNION ALL SELECT 'run', id, engine, '' FROM analysis_runs WHERE id = ANY($3)`, v.collections, v.collectors, v.runs)
		if err != nil {
			return err
		}
		for rows.Next() {
			k := key{caseID: caseID}
			var n [2]string
			if err := rows.Scan(&k.kind, &k.id, &n[0], &n[1]); err != nil {
				rows.Close()
				return err
			}
			names[k] = n
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
	}
	for _, l := range lists {
		for i := range l {
			a := &l[i]
			n := names[key{a.CaseID, "collection", a.CollectionID}]
			a.Collection, a.Hostname = n[0], n[1]
			a.Collector = names[key{a.CaseID, "collector", a.CollectorID}][0]
			a.Engine = names[key{a.CaseID, "run", a.runID}][0]
		}
	}
	return nil
}
