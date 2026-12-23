package analysis

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hbriffaux/dfir-orc/backend/internal/proctree"
)

// EngineProcesses rebuilds process trees (ADR 0027).
const EngineProcesses = "processes"

// processesParser versions the engine's own code.
const processesParser = "1"

// maxProcessRecords bounds the memory used by one run.
const maxProcessRecords = 3_000_000

// Memory artifacts written by the memory engine.
const (
	memArtifactProcesses = "Mémoire/Processus"
	memArtifactScan      = "Mémoire/Processus (scan)"
	memArtifactCmdlines  = "Mémoire/Lignes de commande"
)

// processEVTX reports whether an EVTX file may hold process events: the
// Security log (archived copies included) and Sysmon's.
func processEVTX(name string) bool {
	n := strings.ToLower(name)
	return strings.Contains(n, "security") || strings.Contains(n, "sysmon")
}

// runProcesses reads the process events of the EVTX files and the process
// lists of the memory engine, rebuilds the trees, stores them in the
// processes table and reports suspicious parent-child pairs. It returns a
// skip reason when there is nothing to build a tree from.
func runProcesses(ctx context.Context, db *pgxpool.Pool, collID, runID int64, dir, host string, findings findingSink, log io.Writer) (map[string]any, string, error) {
	var recs []proctree.Record
	full := false
	add := func(r proctree.Record) error {
		if len(recs) >= maxProcessRecords {
			full = true
			return errStopWalk
		}
		recs = append(recs, r)
		return nil
	}
	files := 0
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil
		}
		name, ok := evtxName(p)
		if !ok || !processEVTX(name) {
			return nil
		}
		files++
		rel, _ := filepath.Rel(dir, p)
		n, err := proctree.ReadEVTX(ctx, p, filepath.ToSlash(rel), add)
		if err == errStopWalk {
			return fs.SkipAll
		}
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			fmt.Fprintf(log, "%s : %v (%d événements lus)\n", rel, err, n)
			return nil
		}
		fmt.Fprintf(log, "%s : %d événements de processus\n", rel, n)
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	nMem, err := memoryProcessRecords(ctx, db, collID, host, add)
	if err != nil && err != errStopWalk {
		return nil, "", err
	}
	if nMem > 0 {
		fmt.Fprintf(log, "mémoire : %d processus\n", nMem)
	}
	if full {
		fmt.Fprintf(log, "plafond de %d enregistrements atteint : la suite est ignorée\n", maxProcessRecords)
	}
	if len(recs) == 0 {
		if files == 0 && nMem == 0 {
			return nil, "aucun journal Security ou Sysmon ni processus en mémoire dans la collecte", nil
		}
		return nil, "aucune création de processus : ni Sysmon (événement 1) ni audit des créations de processus (4688) dans les journaux collectés", nil
	}

	tree := proctree.Build(recs)
	recs = nil
	children := make([]int, len(tree.Nodes))
	for _, n := range tree.Nodes {
		if n.Parent >= 0 {
			children[n.Parent]++
		}
	}
	rows := make([][]any, 0, len(tree.Nodes))
	for _, n := range tree.Nodes {
		var parent any
		if n.Parent >= 0 {
			parent = n.Parent
		}
		h := n.Host
		if h == "" {
			h = host
		}
		rows = append(rows, []any{collID, runID, n.ID, parent, pgText(h), n.PID, n.PPID, n.GUID, pgText(n.Image), pgText(n.Name()),
			pgText(n.CommandLine), pgText(n.User), n.LogonID, n.Integrity, pgText(n.Hashes), pgText(n.CWD),
			nullTime(n.Start), nullTime(n.End), orEmpty(n.Sources), orEmpty(n.Flags), orEmpty(n.Refs), children[n.ID]})
	}
	if _, err := db.CopyFrom(ctx, pgx.Identifier{"processes"}, []string{"collection_id", "run_id", "node", "parent_node", "host", "pid", "ppid",
		"guid", "image", "name", "command_line", "user_name", "logon_id", "integrity", "hashes", "cwd", "started_at", "ended_at",
		"sources", "flags", "refs", "children"}, pgx.CopyFromRows(rows)); err != nil {
		return nil, "", err
	}

	nFindings := 0
	levels := map[string]int{}
	for _, n := range tree.Nodes {
		for _, f := range n.Flags {
			sev := ""
			switch f {
			case proctree.FlagServerChild:
				sev = "high"
			case proctree.FlagOfficeChild:
				sev = "medium"
			default:
				continue
			}
			chain := ancestry(tree, n, 4)
			data, _ := json.Marshal(map[string]any{
				"rule": map[string]any{"title": proctree.FlagLabels[f], "id": "dfirlab-proc-" + f, "level": sev, "author": "DFIR Lab",
					"source": "plateforme/processus"},
				"process": map[string]any{"run_id": runID, "node": n.ID, "pid": n.PID, "image": n.Image, "command_line": n.CommandLine,
					"user": n.User, "sources": n.Sources},
				"chain": chain,
			})
			var ts *time.Time
			if !n.Start.IsZero() {
				t := n.Start
				ts = &t
			}
			target := strings.Join(chain, " → ")
			if n.CommandLine != "" {
				target += " : " + clip(n.CommandLine, 200)
			}
			if err := findings.add(Finding{TS: ts, Severity: sev, RuleTitle: proctree.FlagLabels[f], RuleID: "dfirlab-proc-" + f,
				Host: firstNonEmpty(n.Host, host), Target: target, Data: data}); err != nil {
				return nil, "", err
			}
			levels[sev]++
			nFindings++
		}
	}
	fmt.Fprintf(log, "%d processus (%d rattachés à leur parent, %d parents déduits), %d signalés\n",
		tree.Stats.Nodes, tree.Stats.Linked, tree.Stats.Inferred, tree.Stats.Flagged)
	return map[string]any{
		"evtx_files": files, "records": tree.Stats.Records, "duplicates": tree.Stats.Duplicates, "merged": tree.Stats.Merged,
		"exits": tree.Stats.Exits, "processes": tree.Stats.Nodes, "linked": tree.Stats.Linked, "inferred": tree.Stats.Inferred,
		"flagged": tree.Stats.Flagged, "hosts": tree.Stats.Hosts, "detections": nFindings, "levels": levels, "capped": full,
	}, "", nil
}

var errStopWalk = fmt.Errorf("plafond atteint")

// ancestry names a process and up to depth ancestors, oldest first.
func ancestry(t *proctree.Tree, n *proctree.Node, depth int) []string {
	var out []string
	for cur, i := n, 0; cur != nil && i <= depth; i++ {
		name := cur.Name()
		if name == "" || name == "." {
			name = "PID " + strconv.FormatInt(cur.PID, 10)
		}
		out = append([]string{name}, out...)
		if cur.Parent < 0 {
			break
		}
		cur = t.Nodes[cur.Parent]
	}
	return out
}

// orEmpty turns a nil slice into an empty array (the columns are NOT NULL).
func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func nullTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t
}

// memoryProcessRecords turns the process lists of the memory engine
// (pslist, psscan; command lines from cmdline / psaux) into records.
func memoryProcessRecords(ctx context.Context, db *pgxpool.Pool, collID int64, host string, add func(proctree.Record) error) (int, error) {
	cmdlines := map[int64]string{}
	rows, err := db.Query(ctx, `SELECT data FROM events WHERE collection_id=$1 AND artifact=$2`, collID, memArtifactCmdlines)
	if err != nil {
		return 0, err
	}
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			rows.Close()
			return 0, err
		}
		var m map[string]any
		if json.Unmarshal(raw, &m) != nil {
			continue
		}
		pid := memInt(m, "PID")
		if args := firstNonEmpty(memStr(m, "Args"), memStr(m, "ARGS")); pid != 0 && args != "" && !strings.HasPrefix(args, "Required memory") {
			cmdlines[pid] = args
		}
	}
	rows.Close()

	rows, err = db.Query(ctx, `SELECT artifact, data FROM events WHERE collection_id=$1 AND artifact IN ($2, $3) ORDER BY artifact`,
		collID, memArtifactProcesses, memArtifactScan)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	n := 0
	// What the list says of a process, for the scan that finds it again: the
	// list comes first (ORDER BY artifact).
	type listedProc struct {
		key   string
		start time.Time
	}
	listed := map[string]listedProc{}
	for rows.Next() {
		var art string
		var raw []byte
		if err := rows.Scan(&art, &raw); err != nil {
			return n, err
		}
		var m map[string]any
		if json.Unmarshal(raw, &m) != nil {
			continue
		}
		pid := memInt(m, "PID")
		if pid == 0 {
			continue
		}
		// The scan of a Linux image returns every thread, under the number of
		// its process and its own name: only the process itself is one.
		if tid := memInt(m, "TID"); art == memArtifactScan && tid != 0 && tid != pid {
			continue
		}
		r := proctree.Record{Source: proctree.SourceMemory, Host: host, PID: pid, PPID: memInt(m, "PPID"),
			Image: firstNonEmpty(memStr(m, "ImageFileName"), memStr(m, "COMM")), CommandLine: cmdlines[pid]}
		if t := parseTS(firstNonEmpty(memStr(m, "CreateTime"), memStr(m, "CREATION TIME"))); t != nil && t.Year() > 1971 {
			r.Start = *t
		}
		if t := parseTS(memStr(m, "ExitTime")); t != nil && t.Year() > 1971 {
			r.End = *t
		}
		r.Ref = fmt.Sprintf("%s (%s)", art, memStr(m, "image"))
		// pslist and psscan list the same processes: one record each. The
		// scan of a Linux image gives no start time: a process the list
		// knows takes the one it gives there.
		ident := fmt.Sprintf("%s|%d|%s", memStr(m, "image"), pid, strings.ToLower(r.Image))
		r.Key = fmt.Sprintf("mem|%s|%d|%s|%s", memStr(m, "image"), pid, r.Start.Format(time.RFC3339), strings.ToLower(r.Image))
		if l, ok := listed[ident]; art == memArtifactScan && ok && r.Start.IsZero() {
			r.Key, r.Start = l.key, l.start
		} else if art == memArtifactProcesses {
			listed[ident] = listedProc{r.Key, r.Start}
		}
		if err := add(r); err != nil {
			return n, err
		}
		n++
	}
	return n, rows.Err()
}

func memStr(m map[string]any, k string) string {
	v, ok := m[k]
	if !ok || v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s)
	}
	return strings.TrimSpace(fmt.Sprint(v))
}

func memInt(m map[string]any, k string) int64 {
	switch v := m[k].(type) {
	case float64:
		return int64(v)
	case string:
		i, _ := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		return i
	}
	return 0
}
