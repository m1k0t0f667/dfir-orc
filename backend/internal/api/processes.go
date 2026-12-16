package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hbriffaux/dfir-orc/backend/internal/cases"
	"github.com/hbriffaux/dfir-orc/backend/internal/httpx"
	"github.com/hbriffaux/dfir-orc/backend/internal/proctree"
)

// Process trees rebuilt by the processes engine (ADR 0027).

type processRow struct {
	ID          int64      `json:"id"`
	Node        int        `json:"node"`
	ParentNode  *int       `json:"parent_node"`
	Host        string     `json:"host"`
	PID         int64      `json:"pid"`
	PPID        int64      `json:"ppid"`
	GUID        string     `json:"guid,omitempty"`
	Image       string     `json:"image"`
	Name        string     `json:"name"`
	CommandLine string     `json:"command_line"`
	User        string     `json:"user"`
	LogonID     string     `json:"logon_id,omitempty"`
	Integrity   string     `json:"integrity,omitempty"`
	Hashes      string     `json:"hashes,omitempty"`
	CWD         string     `json:"cwd,omitempty"`
	StartedAt   *time.Time `json:"started_at"`
	EndedAt     *time.Time `json:"ended_at"`
	Sources     []string   `json:"sources"`
	Flags       []string   `json:"flags"`
	Refs        []string   `json:"refs,omitempty"`
	Children    int        `json:"children"`
}

const processCols = `id, node, parent_node, host, pid, ppid, guid, image, name, command_line, user_name, logon_id, integrity,
	hashes, cwd, started_at, ended_at, sources, flags, refs, children`

func scanProcesses(rows pgx.Rows) ([]processRow, error) {
	defer rows.Close()
	out := []processRow{}
	for rows.Next() {
		var p processRow
		if err := rows.Scan(&p.ID, &p.Node, &p.ParentNode, &p.Host, &p.PID, &p.PPID, &p.GUID, &p.Image, &p.Name, &p.CommandLine,
			&p.User, &p.LogonID, &p.Integrity, &p.Hashes, &p.CWD, &p.StartedAt, &p.EndedAt, &p.Sources, &p.Flags, &p.Refs, &p.Children); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// processRun returns the last completed run of the processes engine, 0
// when there is none.
func processRun(ctx context.Context, db *pgxpool.Pool, collID int64) (int64, map[string]any, error) {
	var id int64
	var raw []byte
	err := db.QueryRow(ctx, `SELECT id, stats FROM analysis_runs WHERE collection_id=$1 AND engine='processes' AND status IN ('done','skipped')
		ORDER BY id DESC LIMIT 1`, collID).Scan(&id, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil, nil
	}
	if err != nil {
		return 0, nil, err
	}
	var stats map[string]any
	_ = json.Unmarshal(raw, &stats)
	return id, stats, nil
}

// listProcesses searches the processes of a collection.
func (s *Server) listProcesses(w http.ResponseWriter, r *http.Request) error {
	c, id, err := s.pathItem(r, cases.Collection)
	if err != nil {
		return err
	}
	run, stats, err := processRun(r.Context(), c.DB, id)
	if err != nil {
		return err
	}
	resp := map[string]any{"run_id": run, "stats": stats, "flag_labels": proctree.FlagLabels, "total": 0, "items": []processRow{}, "hosts": []string{}}
	if run == 0 {
		httpx.JSON(w, http.StatusOK, resp)
		return nil
	}
	q := r.URL.Query()
	f := &filterBuilder{}
	f.add("run_id=?", run)
	if v := strings.TrimSpace(q.Get("q")); v != "" {
		f.add("(image || ' ' || command_line) ILIKE ?", like(v))
	}
	if v := q.Get("host"); v != "" {
		f.add("host=?", v)
	}
	if v := q.Get("flag"); v != "" {
		f.add("?=ANY(flags)", v)
	} else if q.Get("flagged") == "1" {
		f.add("flags <> '{}'")
	}
	if v := httpx.QueryInt(r, "pid", 0, 0); v > 0 {
		f.add("pid=?", int64(v))
	}
	if t, ok := parseTimeParam(q.Get("from")); ok {
		f.add("started_at >= ?", t)
	}
	if t, ok := parseTimeParam(q.Get("to")); ok {
		f.add("started_at <= ?", t)
	}
	if q.Get("node") != "" {
		f.add("node=?", httpx.QueryInt(r, "node", 0, 0))
	}
	limit, offset := httpx.QueryInt(r, "limit", 200, 1000), httpx.QueryInt(r, "offset", 0, 0)
	var total int64
	if err := c.DB.QueryRow(r.Context(), `SELECT count(*) FROM (SELECT 1 FROM processes`+f.where()+` LIMIT 100001) t`, f.args...).Scan(&total); err != nil {
		return err
	}
	args := append(f.args, limit, offset)
	rows, err := c.DB.Query(r.Context(), fmt.Sprintf(`SELECT %s FROM processes %s ORDER BY started_at ASC NULLS FIRST, node LIMIT $%d OFFSET $%d`,
		processCols, f.where(), len(args)-1, len(args)), args...)
	if err != nil {
		return err
	}
	items, err := scanProcesses(rows)
	if err != nil {
		return err
	}
	hrows, err := c.DB.Query(r.Context(), `SELECT DISTINCT host FROM processes WHERE run_id=$1 ORDER BY host`, run)
	if err != nil {
		return err
	}
	hosts, err := pgx.CollectRows(hrows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	resp["total"], resp["total_capped"], resp["items"], resp["hosts"] = total, total > 100000, items, hosts
	httpx.JSON(w, http.StatusOK, resp)
	return nil
}

// maxTreeChildren bounds the children returned per process, maxTreeNodes
// the descendants returned in all (the rest are counted in More).
const (
	maxTreeChildren = 300
	maxTreeNodes    = 2000
)

type treeNode struct {
	processRow
	Kids []*treeNode `json:"kids"`
	// More counts the children not returned (depth or width limit).
	More int `json:"more"`
}

// processTree returns a process with its ancestors (root first) and its
// descendants down to depth levels (default 2, at most 6).
func (s *Server) processTree(w http.ResponseWriter, r *http.Request) error {
	c, id, err := s.pathItem(r, cases.Collection)
	if err != nil {
		return err
	}
	pid, err := httpx.PathID(r, "proc")
	if err != nil {
		return err
	}
	ctx := r.Context()
	rows, err := c.DB.Query(ctx, `SELECT `+processCols+`, run_id FROM processes WHERE id=$1 AND collection_id=$2`, pid, id)
	if err != nil {
		return err
	}
	var run int64
	var node *processRow
	for rows.Next() {
		var p processRow
		if err := rows.Scan(&p.ID, &p.Node, &p.ParentNode, &p.Host, &p.PID, &p.PPID, &p.GUID, &p.Image, &p.Name, &p.CommandLine,
			&p.User, &p.LogonID, &p.Integrity, &p.Hashes, &p.CWD, &p.StartedAt, &p.EndedAt, &p.Sources, &p.Flags, &p.Refs, &p.Children, &run); err != nil {
			rows.Close()
			return err
		}
		node = &p
	}
	rows.Close()
	if node == nil {
		return httpx.Errorf(http.StatusNotFound, "processus introuvable")
	}
	rows, err = c.DB.Query(ctx, `WITH RECURSIVE up AS (
			SELECT p.*, 1 AS depth FROM processes p WHERE p.run_id=$1 AND p.node=$2
			UNION ALL
			SELECT p.*, up.depth+1 FROM processes p JOIN up ON p.run_id=$1 AND p.node=up.parent_node WHERE up.depth < 200
		) SELECT `+processCols+` FROM up ORDER BY depth DESC`, run, node.ParentNode)
	if err != nil {
		return err
	}
	ancestors, err := scanProcesses(rows)
	if node.ParentNode == nil {
		ancestors = []processRow{}
	}
	if err != nil {
		return err
	}
	depth := httpx.QueryInt(r, "depth", 2, 6)
	root := &treeNode{processRow: *node, Kids: []*treeNode{}}
	if err := s.loadChildren(ctx, c.DB, run, []*treeNode{root}, depth); err != nil {
		return err
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"ancestors": ancestors, "node": root, "web_requests": s.webRequestsNear(ctx, c.DB, id, node, ancestors)})
	return nil
}

// loadChildren fills the children of the given nodes, level by level.
func (s *Server) loadChildren(ctx context.Context, db *pgxpool.Pool, run int64, level []*treeNode, depth int) error {
	budget := maxTreeNodes
	for d := 0; d < depth && len(level) > 0 && budget > 0; d++ {
		byNode := map[int]*treeNode{}
		nodes := make([]int32, 0, len(level))
		for _, n := range level {
			if n.Children == 0 {
				continue
			}
			byNode[n.Node] = n
			nodes = append(nodes, int32(n.Node))
		}
		if len(nodes) == 0 {
			return nil
		}
		rows, err := db.Query(ctx, `SELECT `+processCols+` FROM (
				SELECT p.*, row_number() OVER (PARTITION BY parent_node ORDER BY started_at NULLS FIRST, node) AS rn
				FROM processes p WHERE run_id=$1 AND parent_node = ANY($2)) x
			WHERE rn <= $3 ORDER BY rn, started_at NULLS FIRST, node LIMIT $4`, run, nodes, maxTreeChildren, budget)
		if err != nil {
			return err
		}
		kids, err := scanProcesses(rows)
		if err != nil {
			return err
		}
		budget -= len(kids)
		var next []*treeNode
		for _, k := range kids {
			parent := byNode[*k.ParentNode]
			tn := &treeNode{processRow: k, Kids: []*treeNode{}}
			parent.Kids = append(parent.Kids, tn)
			next = append(next, tn)
		}
		for _, n := range byNode {
			n.More = n.Children - len(n.Kids)
		}
		level = next
	}
	// Children beyond the depth limit are only counted.
	for _, n := range level {
		if n.Kids == nil {
			n.Kids = []*treeNode{}
		}
		n.More = n.Children - len(n.Kids)
	}
	return nil
}

// Web servers whose child processes are compared with the web requests.
var webServerNames = map[string]bool{"w3wp.exe": true, "httpd.exe": true, "php-cgi.exe": true, "nginx.exe": true,
	"httpd": true, "apache2": true, "php-fpm": true, "nginx": true, "tomcat.exe": true, "java.exe": true}

type webRequest struct {
	ID       int64      `json:"id"`
	TS       *time.Time `json:"ts"`
	Artifact string     `json:"artifact"`
	Message  string     `json:"message"`
}

// webRequestsNear lists the web requests logged shortly before a process
// started by a web server (or one of its descendants): the request that
// ran a web shell is usually among them. Only requests the web log engine
// copied to the timeline are seen (not the successful GET and HEAD).
func (s *Server) webRequestsNear(ctx context.Context, db *pgxpool.Pool, collID int64, node *processRow, ancestors []processRow) []webRequest {
	out := []webRequest{}
	if node.StartedAt == nil {
		return out
	}
	under := webServerNames[node.Name]
	for _, a := range ancestors {
		if webServerNames[a.Name] {
			under = true
		}
	}
	if !under || webServerNames[node.Name] {
		return out
	}
	t := *node.StartedAt
	rows, err := db.Query(ctx, `SELECT id, ts, artifact, message FROM events
		WHERE collection_id=$1 AND artifact LIKE 'WebLogs.Access/%' AND ts BETWEEN $2 AND $3
		ORDER BY abs(extract(epoch FROM ts - $4)) LIMIT 20`, collID, t.Add(-2*time.Minute), t.Add(10*time.Second), t)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var e webRequest
		if rows.Scan(&e.ID, &e.TS, &e.Artifact, &e.Message) == nil {
			out = append(out, e)
		}
	}
	return out
}
