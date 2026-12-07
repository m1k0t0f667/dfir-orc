// Package sigma evaluates Sigma detection rules (and Sigma v2 temporal /
// event_count correlations) against in-memory events. It implements the
// subset used by log-file rules: field selections with the contains,
// startswith, endswith, all, re, cidr and exists modifiers, keyword
// searches, wildcards, and full boolean conditions (and/or/not,
// parentheses, "1 of", "all of", "them").
package sigma

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Event is what rules are evaluated against.
type Event interface {
	// Field returns the value of a field (case-insensitive name).
	Field(name string) (string, bool)
	// Raw is the original log line, searched by keyword rules.
	Raw() string
}

// LowerRawer is optionally implemented by events that cache their
// lowercased raw line, so keyword rules do not lowercase it once per rule.
type LowerRawer interface {
	LowerRaw() string
}

// text is a value under evaluation; its lowercase form is computed once,
// on first use, and shared by every matcher of the same field.
type text struct {
	s, l string
	lowered bool
}

func (t *text) lower() string {
	if !t.lowered {
		t.l, t.lowered = strings.ToLower(t.s), true
	}
	return t.l
}

func rawText(ev Event) *text {
	if lr, ok := ev.(LowerRawer); ok {
		return &text{s: ev.Raw(), l: lr.LowerRaw(), lowered: true}
	}
	return &text{s: ev.Raw()}
}

type Logsource struct {
	Category string `yaml:"category"`
	Product  string `yaml:"product"`
	Service  string `yaml:"service"`
}

type Correlation struct {
	Type     string                       `yaml:"type"`
	Rules    []string                     `yaml:"rules"`
	GroupBy  []string                     `yaml:"group-by"`
	Timespan string                       `yaml:"timespan"`
	Generate bool                         `yaml:"generate"`
	Cond     map[string]any               `yaml:"condition"`
	Aliases  map[string]map[string]string `yaml:"aliases"`

	span      time.Duration
	threshold func(int) bool
}

type Rule struct {
	Title       string       `yaml:"title"`
	ID          string       `yaml:"id"`
	Name        string       `yaml:"name"`
	Status      string       `yaml:"status"`
	Description string       `yaml:"description"`
	Author      string       `yaml:"author"`
	Date        string       `yaml:"date"`
	Modified    string       `yaml:"modified"`
	References  []string     `yaml:"references"`
	Tags        []string     `yaml:"tags"`
	Level       string       `yaml:"level"`
	Logsource   Logsource    `yaml:"logsource"`
	Detection   yaml.Node    `yaml:"detection"`
	Correlation *Correlation `yaml:"correlation"`

	Source string `yaml:"-"` // file the rule comes from

	searches map[string]*search
	cond     node
}

// IsCorrelation reports whether the rule is a correlation (meta) rule.
func (r *Rule) IsCorrelation() bool { return r.Correlation != nil }

// Ref returns the identifiers other rules may use to reference this one.
func (r *Rule) Ref() []string {
	var out []string
	for _, s := range []string{r.Name, r.ID, r.Title} {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

// ErrUnsupported marks rules using features this engine does not implement.
var ErrUnsupported = errors.New("fonctionnalité Sigma non supportée")

// Parse reads one YAML file (possibly multi-document) and compiles every
// rule in it. Action documents (action: global/reset/repeat) are refused.
func Parse(data []byte, source string) ([]*Rule, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var out []*Rule
	for {
		var raw map[string]any
		var doc yaml.Node
		if err := dec.Decode(&doc); err != nil {
			if err == io.EOF {
				break
			}
			return nil, err
		}
		if err := doc.Decode(&raw); err != nil {
			return nil, err
		}
		if _, ok := raw["action"]; ok {
			return nil, fmt.Errorf("%w : document « action »", ErrUnsupported)
		}
		var r Rule
		if err := doc.Decode(&r); err != nil {
			return nil, err
		}
		r.Source = source
		if err := r.compile(); err != nil {
			return nil, fmt.Errorf("%s : %w", r.Title, err)
		}
		out = append(out, &r)
	}
	return out, nil
}

func (r *Rule) compile() error {
	if r.Correlation != nil {
		return r.Correlation.compile()
	}
	if r.Detection.Kind != yaml.MappingNode {
		return errors.New("detection manquante")
	}
	r.searches = map[string]*search{}
	var condition []string
	for i := 0; i+1 < len(r.Detection.Content); i += 2 {
		key, val := r.Detection.Content[i].Value, r.Detection.Content[i+1]
		if key == "condition" {
			switch val.Kind {
			case yaml.ScalarNode:
				condition = []string{val.Value}
			case yaml.SequenceNode:
				for _, c := range val.Content {
					condition = append(condition, c.Value)
				}
			}
			continue
		}
		if key == "timeframe" {
			return fmt.Errorf("%w : timeframe", ErrUnsupported)
		}
		s, err := compileSearch(val)
		if err != nil {
			return fmt.Errorf("%s : %w", key, err)
		}
		r.searches[key] = s
	}
	if len(condition) == 0 {
		return errors.New("condition manquante")
	}
	// Several conditions are OR-ed.
	var nodes []node
	for _, c := range condition {
		if strings.Contains(c, "|") {
			return fmt.Errorf("%w : agrégation dans la condition", ErrUnsupported)
		}
		n, err := parseCondition(c, r.searches)
		if err != nil {
			return err
		}
		nodes = append(nodes, n)
	}
	if len(nodes) == 1 {
		r.cond = nodes[0]
	} else {
		r.cond = orNode(nodes)
	}
	return nil
}

// Match evaluates a detection rule.
func (r *Rule) Match(ev Event) bool {
	if r.cond == nil {
		return false
	}
	return r.cond.eval(ev)
}

// ------------------------------------------------------------------ search

type search struct {
	// A search is either an OR of maps (each an AND of field matchers) or
	// a keyword list (OR, matched against the raw line).
	maps     [][]fieldMatcher
	keywords []valueMatcher
}

type fieldMatcher struct {
	field   string
	keyword bool // no field name: matched against the raw line
	all     bool
	values  []valueMatcher
	exists  *bool
	null    bool
}

type valueMatcher func(*text) bool

func compileSearch(n *yaml.Node) (*search, error) {
	s := &search{}
	switch n.Kind {
	case yaml.MappingNode:
		m, err := compileMap(n)
		if err != nil {
			return nil, err
		}
		s.maps = append(s.maps, m)
	case yaml.SequenceNode:
		for _, item := range n.Content {
			switch item.Kind {
			case yaml.MappingNode:
				m, err := compileMap(item)
				if err != nil {
					return nil, err
				}
				s.maps = append(s.maps, m)
			case yaml.ScalarNode:
				vm, err := valueFor(item.Value, []string{"contains"})
				if err != nil {
					return nil, err
				}
				s.keywords = append(s.keywords, vm)
			default:
				return nil, errors.New("liste de recherche invalide")
			}
		}
	case yaml.ScalarNode:
		vm, err := valueFor(n.Value, []string{"contains"})
		if err != nil {
			return nil, err
		}
		s.keywords = append(s.keywords, vm)
	default:
		return nil, errors.New("recherche invalide")
	}
	return s, nil
}

func compileMap(n *yaml.Node) ([]fieldMatcher, error) {
	var out []fieldMatcher
	for i := 0; i+1 < len(n.Content); i += 2 {
		parts := strings.Split(n.Content[i].Value, "|")
		fm := fieldMatcher{field: strings.ToLower(parts[0])}
		mods := parts[1:]
		var valueMods []string
		for _, m := range mods {
			switch m {
			case "all":
				fm.all = true
			case "exists":
				b := n.Content[i+1].Value == "true"
				fm.exists = &b
			default:
				valueMods = append(valueMods, m)
			}
		}
		if fm.exists != nil {
			out = append(out, fm)
			continue
		}
		// A key without field name ('|all': [...]) is a keyword list with
		// modifiers, searched in the raw line (contains by default).
		if fm.field == "" {
			fm.keyword = true
			if len(valueMods) == 0 {
				valueMods = []string{"contains"}
			}
		}
		val := n.Content[i+1]
		var raws []*yaml.Node
		if val.Kind == yaml.SequenceNode {
			raws = val.Content
		} else {
			raws = []*yaml.Node{val}
		}
		for _, rv := range raws {
			if rv.Kind != yaml.ScalarNode {
				return nil, fmt.Errorf("%w : valeur non scalaire", ErrUnsupported)
			}
			if rv.Tag == "!!null" {
				fm.null = true
				continue
			}
			vm, err := valueFor(rv.Value, valueMods)
			if err != nil {
				return nil, err
			}
			fm.values = append(fm.values, vm)
		}
		out = append(out, fm)
	}
	return out, nil
}

// valueFor builds a matcher for one value with its transformation modifiers.
// String comparison is case-insensitive, as in Sigma.
func valueFor(v string, mods []string) (valueMatcher, error) {
	kind := ""
	for _, m := range mods {
		switch m {
		case "contains", "startswith", "endswith", "re", "cidr":
			kind = m
		case "i", "m", "s": // regex flags (re|i...)
		default:
			return nil, fmt.Errorf("%w : modificateur %s", ErrUnsupported, m)
		}
	}
	switch kind {
	case "re":
		flags := "(?s)"
		for _, m := range mods {
			if m == "i" {
				flags = "(?is)"
			}
		}
		re, err := regexp.Compile(flags + v)
		if err != nil {
			return nil, fmt.Errorf("regex invalide : %w", err)
		}
		return func(t *text) bool { return re.MatchString(t.s) }, nil
	case "cidr":
		_, nw, err := net.ParseCIDR(v)
		if err != nil {
			return nil, err
		}
		return func(t *text) bool {
			ip := net.ParseIP(strings.Trim(t.s, "[]"))
			return ip != nil && nw.Contains(ip)
		}, nil
	}
	pattern := v
	switch kind {
	case "contains":
		pattern = "*" + v + "*"
	case "startswith":
		pattern = v + "*"
	case "endswith":
		pattern = "*" + v
	}
	return globMatcher(pattern), nil
}

// globMatcher implements Sigma wildcards (* and ?, escaped with \),
// case-insensitively. Patterns made only of literals and * (nearly all
// Sigma values) are matched by ordered substring search on the lowercased
// value; ? falls back to an anchored regex.
func globMatcher(p string) valueMatcher {
	var b strings.Builder
	b.WriteString("(?is)^")
	var segs []string
	var cur strings.Builder
	question := false
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch {
		case c == '\\' && i+1 < len(p) && (p[i+1] == '*' || p[i+1] == '?' || p[i+1] == '\\'):
			b.WriteString(regexp.QuoteMeta(string(p[i+1])))
			cur.WriteByte(p[i+1])
			i++
		case c == '*':
			b.WriteString(".*")
			segs = append(segs, strings.ToLower(cur.String()))
			cur.Reset()
		case c == '?':
			b.WriteString(".")
			question = true
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
			cur.WriteByte(c)
		}
	}
	segs = append(segs, strings.ToLower(cur.String()))
	if question {
		b.WriteString("$")
		re := regexp.MustCompile(b.String())
		return func(t *text) bool { return re.MatchString(t.s) }
	}
	return func(t *text) bool { return globSegments(t.lower(), segs) }
}

// globSegments reports whether s matches segs joined by "*": the first
// segment is a prefix, the last a suffix, the middle ones appear in order.
func globSegments(s string, segs []string) bool {
	n := len(segs)
	if n == 1 {
		return s == segs[0]
	}
	if !strings.HasPrefix(s, segs[0]) {
		return false
	}
	s = s[len(segs[0]):]
	last := segs[n-1]
	if !strings.HasSuffix(s, last) {
		return false
	}
	s = s[:len(s)-len(last)]
	for _, seg := range segs[1 : n-1] {
		if seg == "" {
			continue
		}
		i := strings.Index(s, seg)
		if i < 0 {
			return false
		}
		s = s[i+len(seg):]
	}
	return true
}

func (s *search) eval(ev Event) bool {
	if len(s.keywords) > 0 {
		raw := rawText(ev)
		for _, k := range s.keywords {
			if k(raw) {
				return true
			}
		}
		return false
	}
	for _, m := range s.maps {
		if matchAll(m, ev) {
			return true
		}
	}
	return false
}

func matchAll(m []fieldMatcher, ev Event) bool {
	for _, fm := range m {
		var v string
		var ok bool
		var t *text
		if fm.keyword {
			t, ok = rawText(ev), true
			v = t.s
		} else {
			v, ok = ev.Field(fm.field)
			t = &text{s: v}
		}
		if fm.exists != nil {
			if ok != *fm.exists {
				return false
			}
			continue
		}
		if !ok || v == "" {
			// Absent/empty field: only satisfies a "null" value.
			if fm.null {
				continue
			}
			return false
		}
		if len(fm.values) == 0 {
			if fm.null {
				return false // present, but only null was accepted
			}
			continue
		}
		if fm.all {
			for _, vm := range fm.values {
				if !vm(t) {
					return false
				}
			}
		} else {
			hit := false
			for _, vm := range fm.values {
				if vm(t) {
					hit = true
					break
				}
			}
			if !hit {
				return false
			}
		}
	}
	return true
}

// ------------------------------------------------------------------ condition

// node is a compiled condition (AST). "eval" evaluates the boolean tree
// against an event; no code is generated or executed dynamically.
type node interface{ eval(Event) bool }

type andNode []node
type orNode []node
type notNode struct{ n node }

func (a andNode) eval(ev Event) bool {
	for _, n := range a {
		if !n.eval(ev) {
			return false
		}
	}
	return true
}

func (o orNode) eval(ev Event) bool {
	for _, n := range o {
		if n.eval(ev) {
			return true
		}
	}
	return false
}

func (n notNode) eval(ev Event) bool { return !n.n.eval(ev) }

func tokenize(s string) []string {
	s = strings.ReplaceAll(s, "(", " ( ")
	s = strings.ReplaceAll(s, ")", " ) ")
	return strings.Fields(s)
}

type condParser struct {
	toks     []string
	pos      int
	searches map[string]*search
}

func parseCondition(s string, searches map[string]*search) (node, error) {
	p := &condParser{toks: tokenize(s), searches: searches}
	n, err := p.or()
	if err != nil {
		return nil, err
	}
	if p.pos != len(p.toks) {
		return nil, fmt.Errorf("condition invalide près de %q", p.toks[p.pos])
	}
	return n, nil
}

func (p *condParser) peek() string {
	if p.pos < len(p.toks) {
		return strings.ToLower(p.toks[p.pos])
	}
	return ""
}

func (p *condParser) or() (node, error) {
	left, err := p.and()
	if err != nil {
		return nil, err
	}
	nodes := []node{left}
	for p.peek() == "or" {
		p.pos++
		n, err := p.and()
		if err != nil {
			return nil, err
		}
		nodes = append(nodes, n)
	}
	if len(nodes) == 1 {
		return left, nil
	}
	return orNode(nodes), nil
}

func (p *condParser) and() (node, error) {
	left, err := p.not()
	if err != nil {
		return nil, err
	}
	nodes := []node{left}
	for p.peek() == "and" {
		p.pos++
		n, err := p.not()
		if err != nil {
			return nil, err
		}
		nodes = append(nodes, n)
	}
	if len(nodes) == 1 {
		return left, nil
	}
	return andNode(nodes), nil
}

func (p *condParser) not() (node, error) {
	if p.peek() == "not" {
		p.pos++
		n, err := p.not()
		if err != nil {
			return nil, err
		}
		return notNode{n}, nil
	}
	return p.primary()
}

func (p *condParser) primary() (node, error) {
	t := p.peek()
	switch {
	case t == "":
		return nil, errors.New("condition incomplète")
	case t == "(":
		p.pos++
		n, err := p.or()
		if err != nil {
			return nil, err
		}
		if p.peek() != ")" {
			return nil, errors.New("parenthèse non fermée")
		}
		p.pos++
		return n, nil
	case t == "1" || t == "all" || t == "any":
		if p.pos+2 >= len(p.toks) || strings.ToLower(p.toks[p.pos+1]) != "of" {
			return nil, fmt.Errorf("« of » attendu après %q", t)
		}
		pattern := p.toks[p.pos+2]
		p.pos += 3
		var group []node
		names := make([]string, 0, len(p.searches))
		for name := range p.searches {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			if pattern == "them" || globName(pattern, name) {
				group = append(group, p.searches[name])
			}
		}
		if len(group) == 0 {
			return nil, fmt.Errorf("aucune recherche ne correspond à %q", pattern)
		}
		if t == "all" {
			return andNode(group), nil
		}
		return orNode(group), nil
	default:
		name := p.toks[p.pos]
		s, ok := p.searches[name]
		if !ok {
			return nil, fmt.Errorf("recherche inconnue %q", name)
		}
		p.pos++
		return s, nil
	}
}

func globName(pattern, name string) bool {
	if strings.HasSuffix(pattern, "*") {
		return strings.HasPrefix(name, strings.TrimSuffix(pattern, "*"))
	}
	return pattern == name
}

// ------------------------------------------------------------------ correlation

func (c *Correlation) compile() error {
	switch c.Type {
	case "temporal", "temporal_ordered", "event_count":
	default:
		return fmt.Errorf("%w : corrélation %s", ErrUnsupported, c.Type)
	}
	if len(c.Rules) == 0 {
		return errors.New("corrélation sans règles")
	}
	d, err := ParseTimespan(c.Timespan)
	if err != nil {
		return err
	}
	c.span = d
	c.threshold = func(n int) bool { return n >= 1 }
	if c.Type == "event_count" {
		if len(c.Cond) == 0 {
			return errors.New("condition de comptage manquante")
		}
		for op, v := range c.Cond {
			n, err := strconv.Atoi(fmt.Sprint(v))
			if err != nil {
				return fmt.Errorf("seuil invalide : %v", v)
			}
			switch op {
			case "gt":
				c.threshold = func(x int) bool { return x > n }
			case "gte":
				c.threshold = func(x int) bool { return x >= n }
			case "lt":
				c.threshold = func(x int) bool { return x < n }
			case "lte":
				c.threshold = func(x int) bool { return x <= n }
			case "eq":
				c.threshold = func(x int) bool { return x == n }
			default:
				return fmt.Errorf("%w : opérateur %s", ErrUnsupported, op)
			}
		}
	}
	return nil
}

// ParseTimespan accepts Sigma durations (10s, 5m, 2h, 1d).
func ParseTimespan(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if len(s) < 2 {
		return 0, fmt.Errorf("timespan invalide %q", s)
	}
	n, err := strconv.Atoi(s[:len(s)-1])
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("timespan invalide %q", s)
	}
	unit := map[byte]time.Duration{'s': time.Second, 'm': time.Minute, 'h': time.Hour, 'd': 24 * time.Hour}[s[len(s)-1]]
	if unit == 0 {
		return 0, fmt.Errorf("timespan invalide %q", s)
	}
	return time.Duration(n) * unit, nil
}

// Hit is a base-rule match used as input of correlations.
type Hit struct {
	Rule  *Rule
	TS    time.Time
	Event Event
	Index int // position of the event, for reporting
}

// CorrelationMatch is one window satisfying a correlation.
type CorrelationMatch struct {
	Start, End time.Time
	Group      map[string]string
	Hits       []Hit
}

// Correlate evaluates a correlation rule over the hits of its base rules.
func (r *Rule) Correlate(hits []Hit) []CorrelationMatch {
	c := r.Correlation
	wanted := map[string]int{} // reference -> order index
	for i, ref := range c.Rules {
		wanted[ref] = i
	}
	order := func(h Hit) (int, bool) {
		for _, ref := range h.Rule.Ref() {
			if i, ok := wanted[ref]; ok {
				return i, true
			}
		}
		return 0, false
	}
	groups := map[string][]Hit{}
	groupVals := map[string]map[string]string{}
	for _, h := range hits {
		if _, ok := order(h); !ok {
			continue
		}
		key := ""
		vals := map[string]string{}
		for _, g := range c.GroupBy {
			field := g
			if al, ok := c.Aliases[g]; ok {
				for _, ref := range h.Rule.Ref() {
					if f, ok := al[ref]; ok {
						field = f
					}
				}
			}
			v, _ := h.Event.Field(field)
			vals[g] = v
			key += g + "=" + v + "\x00"
		}
		groups[key] = append(groups[key], h)
		groupVals[key] = vals
	}
	var out []CorrelationMatch
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		hs := groups[k]
		sort.SliceStable(hs, func(i, j int) bool { return hs[i].TS.Before(hs[j].TS) })
		lastEnd := time.Time{}
		for i := range hs {
			if !lastEnd.IsZero() && !hs[i].TS.After(lastEnd) {
				continue // already reported in a previous window
			}
			end := hs[i].TS.Add(c.span)
			var window []Hit
			for j := i; j < len(hs) && !hs[j].TS.After(end); j++ {
				window = append(window, hs[j])
			}
			if !c.satisfied(window, order) {
				continue
			}
			out = append(out, CorrelationMatch{Start: window[0].TS, End: window[len(window)-1].TS, Group: groupVals[k], Hits: window})
			lastEnd = window[len(window)-1].TS
		}
	}
	return out
}

func (c *Correlation) satisfied(window []Hit, order func(Hit) (int, bool)) bool {
	switch c.Type {
	case "event_count":
		return c.threshold(len(window))
	case "temporal":
		seen := map[int]bool{}
		for _, h := range window {
			i, _ := order(h)
			seen[i] = true
		}
		return len(seen) == len(c.Rules)
	case "temporal_ordered":
		next := 0
		for _, h := range window {
			if i, _ := order(h); i == next {
				next++
				if next == len(c.Rules) {
					return true
				}
			}
		}
		return false
	}
	return false
}
