package analysis

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"

	"github.com/hbriffaux/dfir-orc/backend/internal/sigma"
)

// hitStore keeps the events that correlation rules count until every log is
// read. A server exposed to the Internet logs millions of failed logins:
// each event is reduced to what a correlation reads (the fields it groups
// by, and the start of the line for the report), and the whole stays within
// a memory budget.
//
// The budget is split between the base rules, so that a flood matching one
// rule cannot take the room of the others. A rule that runs out of room
// stops being recorded: the store says which and how many, and the engine
// reports it as a finding, since a correlation computed on part of the
// events may have missed what came after.
type hitStore struct {
	keys    []string // lower-case names of the fields kept
	quota   int      // bytes per base rule
	used    map[*sigma.Rule]int
	dropped map[*sigma.Rule]int
	intern  map[string]string
	hits    []sigma.Hit
}

const (
	hitRawChars   = 200
	hitValueChars = 256
	hitOverhead   = 136 // the hit, its reduced event and the slice headers
	internCost    = 64  // a map entry
)

// correlationBudget is the memory the events kept for correlations may
// take: about two million failed logins.
var correlationBudget = 512 << 20

// newHitStore prepares a store for the base rules of the given correlations.
func newHitStore(correlations []*sigma.Rule, bases int) *hitStore {
	seen := map[string]bool{}
	s := &hitStore{used: map[*sigma.Rule]int{}, dropped: map[*sigma.Rule]int{}, intern: map[string]string{},
		quota: correlationBudget / max(bases, 1)}
	add := func(n string) {
		if n = strings.ToLower(n); !seen[n] {
			seen[n] = true
			s.keys = append(s.keys, n)
		}
	}
	for _, c := range correlations {
		for _, g := range c.Correlation.GroupBy {
			add(g)
			for _, f := range c.Correlation.Aliases[g] {
				add(f)
			}
		}
	}
	return s
}

// add records an event matched by a base rule.
func (s *hitStore) add(r *sigma.Rule, ts time.Time, ev sigma.Event) {
	// Everything kept is a copy: a piece of the line, or of one of its
	// fields, would keep the whole line in memory with it.
	short := clip(ev.Raw(), hitRawChars)
	cost := hitOverhead + len(short) + 16*len(s.keys)
	vals := make([]string, len(s.keys))
	fresh := make([]bool, len(s.keys))
	for i, k := range s.keys {
		v, _ := ev.Field(k)
		if len(v) > hitValueChars {
			// Cut, with a digest of the whole so that two long values
			// that start alike stay two groups.
			sum := sha256.Sum256([]byte(v))
			v = clip(v, hitValueChars) + "#" + hex.EncodeToString(sum[:8])
		}
		// The values a correlation groups by repeat (an address, an
		// account): one copy each, charged to the rule that brings it.
		if in, ok := s.intern[v]; ok {
			v = in
		} else {
			fresh[i] = true
			cost += len(v) + internCost
		}
		vals[i] = v
	}
	if s.used[r]+cost > s.quota {
		s.dropped[r]++
		return
	}
	s.used[r] += cost
	for i, v := range vals {
		if fresh[i] {
			if in, ok := s.intern[v]; ok { // twice in this event
				vals[i] = in
				continue
			}
			v = strings.Clone(v)
			s.intern[v], vals[i] = v, v
		}
	}
	s.hits = append(s.hits, sigma.Hit{Rule: r, TS: ts, Event: slimEvent{keys: s.keys, vals: vals, raw: strings.Clone(short)}})
}

// slimEvent is what is kept of an event for the correlations.
type slimEvent struct {
	keys, vals []string
	raw        string
}

func (e slimEvent) Field(n string) (string, bool) {
	n = strings.ToLower(n)
	for i, k := range e.keys {
		if k == n {
			return e.vals[i], e.vals[i] != ""
		}
	}
	return "", false
}
func (e slimEvent) Raw() string      { return e.raw }
func (e slimEvent) LowerRaw() string { return strings.ToLower(e.raw) }
