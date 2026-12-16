// Package proctree rebuilds process trees from what a collection holds:
// Sysmon process creation and termination events (1, 5), Security process
// auditing (4688, 4689) and the process lists of memory images. Records
// of the same process seen by several sources are merged, parents are
// linked by Sysmon process GUID, otherwise by PID and time (PIDs are
// reused), and a parent known only from its child's record is added as an
// inferred node. See ADR 0027.
package proctree

import (
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Sources of a process record.
const (
	SourceSysmon   = "sysmon"
	SourceSecurity = "security"
	SourceMemory   = "memory"
	// SourceInferred marks a parent known only from its child's record.
	SourceInferred = "inferred"
)

// Record is one observation of a process start, or of its end (End set,
// Start zero).
type Record struct {
	Source      string
	Host        string
	PID, PPID   int64
	GUID        string // Sysmon ProcessGuid
	ParentGUID  string
	Image       string
	ParentImage string
	CommandLine string
	ParentCmd   string
	User        string
	LogonID     string
	Integrity   string
	Hashes      string
	CWD         string
	Start       time.Time
	End         time.Time
	// Exit marks a termination record (Sysmon 5, Security 4689).
	Exit bool
	// Ref locates the record: file and record number, or memory plugin row.
	Ref string
	// Key deduplicates identical records (the same EVTX file collected
	// from several shadow copies).
	Key string
}

// Node is a process of the rebuilt tree.
type Node struct {
	ID          int // index in Tree.Nodes
	Parent      int // -1 for a root
	Host        string
	PID, PPID   int64
	GUID        string
	ParentGUID  string
	Image       string
	CommandLine string
	User        string
	LogonID     string
	Integrity   string
	Hashes      string
	CWD         string
	Start, End  time.Time
	Sources     []string
	Refs        []string
	// Flags are reasons to look at this process (see Flag* constants).
	Flags []string
}

// Name returns the lower-cased file name of the image.
func (n *Node) Name() string { return ImageName(n.Image) }

// ImageName returns the lower-cased file name of a Windows or Unix path.
func ImageName(image string) string {
	return strings.ToLower(path.Base(strings.ReplaceAll(image, `\`, "/")))
}

// Tree is the result of Build.
type Tree struct {
	Nodes []*Node
	Stats Stats
}

type Stats struct {
	Records    map[string]int `json:"records"` // by source, after deduplication
	Duplicates int            `json:"duplicates"`
	Merged     int            `json:"merged"` // records folded into a node seen by another source
	Exits      int            `json:"exits"`  // terminations matched to a process
	Nodes      int            `json:"nodes"`
	Linked     int            `json:"linked"`   // nodes with a parent
	Inferred   int            `json:"inferred"` // parents added from their child's record
	Flagged    int            `json:"flagged"`
	Hosts      int            `json:"hosts"`
}

// Tolerance between the times two sources give for the same start.
const sameStart = 2 * time.Second

// Build merges the records into nodes and links them.
func Build(records []Record) *Tree {
	t := &Tree{Stats: Stats{Records: map[string]int{}}}
	seen := map[string]bool{}
	var starts, exits []Record
	for _, r := range records {
		if r.Key != "" {
			if seen[r.Key] {
				t.Stats.Duplicates++
				continue
			}
			seen[r.Key] = true
		}
		t.Stats.Records[r.Source]++
		if r.Exit {
			exits = append(exits, r)
		} else {
			starts = append(starts, r)
		}
	}
	// Sysmon first: its records carry GUIDs and the richest fields, the
	// other sources are merged into its nodes.
	rank := map[string]int{SourceSysmon: 0, SourceSecurity: 1, SourceMemory: 2}
	sort.SliceStable(starts, func(i, j int) bool {
		if rank[starts[i].Source] != rank[starts[j].Source] {
			return rank[starts[i].Source] < rank[starts[j].Source]
		}
		return starts[i].Start.Before(starts[j].Start)
	})

	byGUID := map[string]*Node{}
	byPID := map[hostPID][]*Node{}
	for _, r := range starts {
		if n := t.match(byGUID, byPID, r); n != nil {
			merge(n, r)
			t.Stats.Merged++
			continue
		}
		n := &Node{ID: len(t.Nodes), Parent: -1}
		merge(n, r)
		t.Nodes = append(t.Nodes, n)
		if n.GUID != "" {
			byGUID[strings.ToLower(n.GUID)] = n
		}
		k := hostPID{strings.ToLower(n.Host), n.PID}
		byPID[k] = append(byPID[k], n)
	}
	for _, list := range byPID {
		sort.SliceStable(list, func(i, j int) bool { return list[i].Start.Before(list[j].Start) })
	}

	for _, r := range exits {
		if n := t.exitOf(byGUID, byPID, r); n != nil && n.End.IsZero() {
			n.End = r.End
			n.Refs = appendUniq(n.Refs, r.Ref)
			n.Sources = appendUniq(n.Sources, r.Source)
			t.Stats.Exits++
		}
	}

	// Link parents. Inferred parents are appended while iterating: only
	// the nodes present before are linked.
	inferred := map[string]*Node{}
	parentInfo := map[int]Record{}
	for _, r := range starts {
		if n := t.lookup(byGUID, byPID, r); n != nil {
			if _, ok := parentInfo[n.ID]; !ok || r.ParentImage != "" {
				parentInfo[n.ID] = r
			}
		}
	}
	count := len(t.Nodes)
	trees := &forest{}
	for i := 0; i < count; i++ {
		n := t.Nodes[i]
		pr := parentInfo[n.ID]
		var p *Node
		if n.ParentGUID != "" {
			p = byGUID[strings.ToLower(n.ParentGUID)]
		}
		if p == nil {
			p = parentByPID(byPID[hostPID{strings.ToLower(n.Host), n.PPID}], n, pr.ParentImage)
		}
		if p == nil && (n.PPID != 0 || pr.ParentImage != "") && !isRootPID(n.PPID) {
			key := strings.ToLower(n.Host) + "|" + strconv.FormatInt(n.PPID, 10) + "|" + strings.ToLower(n.ParentGUID) + "|" + strings.ToLower(pr.ParentImage)
			if p = inferred[key]; p == nil {
				p = &Node{ID: len(t.Nodes), Parent: -1, Host: n.Host, PID: n.PPID, GUID: n.ParentGUID,
					Image: pr.ParentImage, CommandLine: pr.ParentCmd, Sources: []string{SourceInferred}}
				t.Nodes = append(t.Nodes, p)
				inferred[key] = p
				t.Stats.Inferred++
			}
		}
		// n has no parent yet, so it is the root of its tree: linking it
		// below p makes a cycle exactly when p is already in that tree.
		if p != nil && trees.union(n.ID, p.ID) {
			n.Parent = p.ID
			t.Stats.Linked++
		}
	}

	hosts := map[string]bool{}
	for _, n := range t.Nodes {
		hosts[strings.ToLower(n.Host)] = true
		var parent *Node
		if n.Parent >= 0 {
			parent = t.Nodes[n.Parent]
		}
		n.Flags = flags(n, parent)
		if len(n.Flags) > 0 {
			t.Stats.Flagged++
		}
	}
	t.Stats.Nodes = len(t.Nodes)
	t.Stats.Hosts = len(hosts)
	return t
}

type hostPID struct {
	host string
	pid  int64
}

// match finds the node an incoming start record describes again: the same
// Sysmon GUID, or the same host, PID, image and start time.
func (t *Tree) match(byGUID map[string]*Node, byPID map[hostPID][]*Node, r Record) *Node {
	if r.GUID != "" {
		if n := byGUID[strings.ToLower(r.GUID)]; n != nil {
			return n
		}
	}
	for _, n := range byPID[hostPID{strings.ToLower(r.Host), r.PID}] {
		if n.Start.IsZero() || r.Start.IsZero() {
			continue
		}
		if absDur(n.Start.Sub(r.Start)) <= sameStart && sameImage(n.Image, r.Image) {
			return n
		}
	}
	return nil
}

// lookup returns the node a start record ended up in.
func (t *Tree) lookup(byGUID map[string]*Node, byPID map[hostPID][]*Node, r Record) *Node {
	if r.GUID != "" {
		if n := byGUID[strings.ToLower(r.GUID)]; n != nil {
			return n
		}
	}
	for _, n := range byPID[hostPID{strings.ToLower(r.Host), r.PID}] {
		if n.Start.Equal(r.Start) || (!n.Start.IsZero() && !r.Start.IsZero() && absDur(n.Start.Sub(r.Start)) <= sameStart && sameImage(n.Image, r.Image)) {
			return n
		}
	}
	return nil
}

// exitOf finds the process a termination record ends: same GUID, or the
// last process of that PID started before the end.
func (t *Tree) exitOf(byGUID map[string]*Node, byPID map[hostPID][]*Node, r Record) *Node {
	if r.GUID != "" {
		if n := byGUID[strings.ToLower(r.GUID)]; n != nil {
			return n
		}
	}
	var best *Node
	for _, n := range byPID[hostPID{strings.ToLower(r.Host), r.PID}] {
		if n.Start.IsZero() || n.Start.After(r.End.Add(sameStart)) {
			continue
		}
		if r.Image != "" && n.Image != "" && !sameImage(n.Image, r.Image) {
			continue
		}
		if best == nil || n.Start.After(best.Start) {
			best = n
		}
	}
	return best
}

// parentByPID picks, among the processes that had the parent PID, the one
// alive when the child started: the last one started before it and not
// ended before it. A parent image given by the child's record breaks ties.
func parentByPID(cands []*Node, child *Node, parentImage string) *Node {
	if child.PPID == child.PID && child.PPID != 0 {
		return nil
	}
	var best *Node
	for _, p := range cands {
		if p == child {
			continue
		}
		if !child.Start.IsZero() {
			if !p.Start.IsZero() && p.Start.After(child.Start.Add(sameStart)) {
				continue
			}
			if !p.End.IsZero() && p.End.Before(child.Start.Add(-sameStart)) {
				continue
			}
		}
		if parentImage != "" && p.Image != "" && !sameImage(p.Image, parentImage) {
			continue
		}
		if best == nil || p.Start.After(best.Start) {
			best = p
		}
	}
	return best
}

// isRootPID: the System Idle process and "no parent" have no record.
func isRootPID(pid int64) bool { return pid == 0 }

// forest tracks which nodes are in the same tree (union-find), so that a
// link that would make a cycle (PID reuse, clock skew) is refused in
// near-constant time, however deep the trees are.
type forest struct{ up []int }

func (f *forest) find(x int) int {
	for len(f.up) <= x {
		f.up = append(f.up, len(f.up))
	}
	root := x
	for f.up[root] != root {
		root = f.up[root]
	}
	for f.up[x] != root {
		f.up[x], x = root, f.up[x]
	}
	return root
}

// union joins the trees of a and b; false when they already are one tree.
func (f *forest) union(a, b int) bool {
	ra, rb := f.find(a), f.find(b)
	if ra == rb {
		return false
	}
	f.up[ra] = rb
	return true
}

// sameImage compares two images by file name. Memory lists truncate the
// name (15 characters on Windows), so a prefix matches too.
func sameImage(a, b string) bool {
	if a == "" || b == "" {
		return true
	}
	x, y := ImageName(a), ImageName(b)
	if x == y {
		return true
	}
	if len(x) > len(y) {
		x, y = y, x
	}
	return len(x) >= 14 && strings.HasPrefix(y, x)
}

func merge(n *Node, r Record) {
	if n.Host == "" {
		n.Host = r.Host
	}
	if n.PID == 0 {
		n.PID = r.PID
	}
	if n.PPID == 0 {
		n.PPID = r.PPID
	}
	setIf(&n.GUID, r.GUID)
	setIf(&n.ParentGUID, r.ParentGUID)
	// Memory truncates names: a full path from another source wins.
	if n.Image == "" || (len(r.Image) > len(n.Image) && sameImage(n.Image, r.Image)) {
		n.Image = r.Image
	}
	setIf(&n.CommandLine, r.CommandLine)
	setIf(&n.User, r.User)
	setIf(&n.LogonID, r.LogonID)
	setIf(&n.Integrity, r.Integrity)
	setIf(&n.Hashes, r.Hashes)
	setIf(&n.CWD, r.CWD)
	if n.Start.IsZero() {
		n.Start = r.Start
	}
	if n.End.IsZero() && !r.End.IsZero() {
		n.End = r.End
	}
	n.Sources = appendUniq(n.Sources, r.Source)
	n.Refs = appendUniq(n.Refs, r.Ref)
}

func setIf(dst *string, v string) {
	if *dst == "" && v != "" && v != "-" {
		*dst = v
	}
}

func appendUniq(list []string, v string) []string {
	if v == "" {
		return list
	}
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

func absDur(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}
