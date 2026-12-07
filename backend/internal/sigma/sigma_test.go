package sigma

import (
	"errors"
	"strings"
	"testing"
	"time"
)

type ev struct {
	f   map[string]string
	raw string
}

func (e ev) Field(n string) (string, bool) { v, ok := e.f[strings.ToLower(n)]; return v, ok }
func (e ev) Raw() string                   { return e.raw }

func one(t *testing.T, y string) *Rule {
	t.Helper()
	rs, err := Parse([]byte(y), "test.yml")
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 1 {
		t.Fatalf("%d rules", len(rs))
	}
	return rs[0]
}

func TestSelectionsAndModifiers(t *testing.T) {
	r := one(t, `
title: t
logsource: {category: webserver}
detection:
  selection_method:
    cs-method: POST
  selection_uri:
    cs-uri-query|contains|all: ['/cgi-bin/', '.sh']
  selection_ua:
    cs-user-agent|startswith: ['curl/', 'python-requests']
  filter_status:
    sc-status: '404'
  condition: selection_method and (selection_uri or 1 of selection_ua*) and not filter_status
`)
	hit := ev{f: map[string]string{"cs-method": "post", "cs-uri-query": "/CGI-BIN/x.SH?a", "sc-status": "200"}}
	if !r.Match(hit) {
		t.Fatal("expected match (case-insensitive, contains|all)")
	}
	ua := ev{f: map[string]string{"cs-method": "POST", "cs-uri-query": "/", "cs-user-agent": "curl/8.1", "sc-status": "200"}}
	if !r.Match(ua) {
		t.Fatal("expected match through 1 of selection_ua*")
	}
	filtered := ev{f: map[string]string{"cs-method": "POST", "cs-uri-query": "/cgi-bin/a.sh", "sc-status": "404"}}
	if r.Match(filtered) {
		t.Fatal("filter must exclude")
	}
	if r.Match(ev{f: map[string]string{"cs-method": "GET", "cs-uri-query": "/cgi-bin/a.sh"}}) {
		t.Fatal("method mismatch")
	}
}

func TestKeywordsWildcardsRegexNull(t *testing.T) {
	r := one(t, `
title: k
logsource: {service: apache}
detection:
  keywords:
    - 'exit signal Segmentation Fault'
    - 'core dumped*signal ?'
  condition: keywords
`)
	if !r.Match(ev{raw: "[notice] child pid 3 exit signal segmentation fault (11)"}) {
		t.Fatal("keyword contains, case-insensitive")
	}
	if !r.Match(ev{raw: "x core dumped on signal 6 y"}) {
		t.Fatal("keyword wildcard")
	}
	if r.Match(ev{raw: "all good"}) {
		t.Fatal("no keyword")
	}

	re := one(t, `
title: re
logsource: {category: webserver}
detection:
  sel:
    cs-uri-query|re: '\.\./\.\./'
    cs-referer: null
  condition: all of them
`)
	if !re.Match(ev{f: map[string]string{"cs-uri-query": "/a/../../etc/passwd"}}) {
		t.Fatal("regex + absent field as null")
	}
	if re.Match(ev{f: map[string]string{"cs-uri-query": "/a/../../etc/passwd", "cs-referer": "http://x"}}) {
		t.Fatal("null must reject a present field")
	}
}

func TestUnsupported(t *testing.T) {
	_, err := Parse([]byte(`
title: agg
logsource: {category: webserver}
detection:
  sel: {cs-method: POST}
  condition: sel | count() > 5
`), "x")
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("aggregation: %v", err)
	}
	_, err = Parse([]byte(`
title: b64
logsource: {category: webserver}
detection:
  sel: {cs-uri-query|base64offset|contains: whoami}
  condition: sel
`), "x")
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("modifier: %v", err)
	}
}

const corrRules = `
title: a
name: rule_a
logsource: {category: webserver}
detection:
  sel: {cs-method: POST, sc-status: '500'}
  condition: sel
---
title: b
name: rule_b
logsource: {service: apache}
detection:
  sel: {message|contains: 'Unknown on line 0'}
  condition: sel
---
title: corr
correlation:
  type: %s
  rules: [rule_a, rule_b]
  timespan: 60s
  condition: {gte: 3}
level: high
`

func hits(rs []*Rule, spec ...any) []Hit {
	var out []Hit
	base := time.Date(2026, 11, 14, 20, 36, 0, 0, time.UTC)
	for i := 0; i < len(spec); i += 2 {
		name := spec[i].(string)
		for _, r := range rs {
			if r.Name == name {
				out = append(out, Hit{Rule: r, TS: base.Add(time.Duration(spec[i+1].(int)) * time.Second), Event: ev{}})
			}
		}
	}
	return out
}

func TestCorrelations(t *testing.T) {
	load := func(typ string) []*Rule {
		rs, err := Parse([]byte(strings.Replace(corrRules, "%s", typ, 1)), "c")
		if err != nil {
			t.Fatal(err)
		}
		return rs
	}
	rs := load("temporal")
	c := rs[2]
	if got := c.Correlate(hits(rs, "rule_a", 0, "rule_b", 32)); len(got) != 1 {
		t.Fatalf("temporal: %d", len(got))
	}
	if got := c.Correlate(hits(rs, "rule_a", 0, "rule_b", 120)); len(got) != 0 {
		t.Fatal("outside timespan must not correlate")
	}
	if got := c.Correlate(hits(rs, "rule_a", 0, "rule_a", 5)); len(got) != 0 {
		t.Fatal("only one rule matched")
	}
	rs = load("temporal_ordered")
	if got := rs[2].Correlate(hits(rs, "rule_b", 0, "rule_a", 10)); len(got) != 0 {
		t.Fatal("ordered: wrong order accepted")
	}
	if got := rs[2].Correlate(hits(rs, "rule_a", 0, "rule_b", 10)); len(got) != 1 {
		t.Fatal("ordered: right order rejected")
	}
	rs = load("event_count")
	if got := rs[2].Correlate(hits(rs, "rule_a", 0, "rule_a", 10, "rule_b", 20)); len(got) != 1 {
		t.Fatalf("event_count: %d", len(got))
	}
}

func TestKeywordAllModifier(t *testing.T) {
	r := one(t, `
title: all keywords
logsource: {product: linux, service: auditd}
detection:
  selection:
    type: EXECVE
  keywords_dd:
    '|all':
      - 'dd'
      - 'if='
  keywords_filter:
    - 'of='
  condition: selection and keywords_dd and not keywords_filter
`)
	if !r.Match(ev{f: map[string]string{"type": "EXECVE"}, raw: `type=EXECVE a0="dd" a1="if=/dev/sda"`}) {
		t.Fatal("all keywords present must match")
	}
	if r.Match(ev{f: map[string]string{"type": "EXECVE"}, raw: `type=EXECVE a0="dd" a1="bs=1"`}) {
		t.Fatal("one keyword missing must not match")
	}
	if r.Match(ev{f: map[string]string{"type": "EXECVE"}, raw: `type=EXECVE a0="dd" a1="if=/a" a2="of=/b"`}) {
		t.Fatal("filter keyword must exclude")
	}
}

func TestGlobSegments(t *testing.T) {
	cases := []struct {
		pat, in string
		want    bool
	}{
		{"abc", "ABC", true},
		{"abc", "abcd", false},
		{"ab*", "ABxyz", true},
		{"*yz", "abXYZ", true},
		{"*b*", "abc", true},
		{"a*c*e", "aXcYe", true},
		{"a*c*e", "aXeYc", false},
		{"ab*b", "ab", false},
		{"ab*ba", "aba", false},
		{"**", "", true},
		{`a\*b*`, "a*bc", true},
		{`a\*b*`, "axbc", false},
		{`c:\\windows\\*`, `C:\Windows\x`, true},
		{"a?c", "ABC", true},
		{"a?c", "ac", false},
	}
	for _, c := range cases {
		if got := globMatcher(c.pat)(&text{s: c.in}); got != c.want {
			t.Errorf("glob %q sur %q = %v, attendu %v", c.pat, c.in, got, c.want)
		}
	}
}
