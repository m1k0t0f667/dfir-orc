package cti

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// Candidate is an indicator read from a MISP or STIX document, before the
// platform validates and normalizes it.
type Candidate struct {
	Ref         string // where it comes from, for error messages
	Type        string
	Value       string
	Description string
}

// Parsed is the result of reading a document.
type Parsed struct {
	Format     string // "misp" or "stix"
	Title      string // MISP event info or STIX report name
	Candidates []Candidate
	Skipped    map[string]int // unsupported attribute types / patterns
}

// ErrNotCTI means the text is not a MISP or STIX JSON document.
var ErrNotCTI = errors.New("ni un événement MISP ni un bundle STIX")

// LooksLikeJSON reports whether text should be read as a document rather than
// as a list of values. A list may start with "{" (a GUID, a mutex): it is
// taken as JSON only if it is valid JSON or holds object keys, so that a
// truncated document is rejected instead of imported line by line.
func LooksLikeJSON(text string) bool {
	t := strings.TrimSpace(text)
	if !strings.HasPrefix(t, "{") && !strings.HasPrefix(t, "[") {
		return false
	}
	return json.Valid([]byte(t)) || strings.Contains(t, `":`)
}

// Parse reads a MISP event (or a list of events, or an API response) or a
// STIX 2.x bundle.
func Parse(data []byte) (*Parsed, error) {
	data = bytes.TrimSpace(data)
	var probe any
	if err := json.Unmarshal(data, &probe); err != nil {
		return nil, fmt.Errorf("JSON invalide : %w", err)
	}
	p := &Parsed{Skipped: map[string]int{}}
	switch v := probe.(type) {
	case map[string]any:
		if v["type"] == "bundle" {
			p.Format = "stix"
			return p, p.stix(v)
		}
		if ev := mispEvents(v); ev != nil {
			p.Format = "misp"
			return p, p.misp(ev)
		}
	case []any:
		var evs []map[string]any
		for _, x := range v {
			if m, ok := x.(map[string]any); ok {
				evs = append(evs, mispEvents(m)...)
			}
		}
		if len(evs) > 0 {
			p.Format = "misp"
			return p, p.misp(evs)
		}
	}
	return nil, ErrNotCTI
}

// mispEvents finds the events of a MISP document: {"Event": …},
// {"response": [{"Event": …}]} or a bare event.
func mispEvents(m map[string]any) []map[string]any {
	if ev, ok := m["Event"].(map[string]any); ok {
		return []map[string]any{ev}
	}
	if resp, ok := m["response"].([]any); ok {
		var out []map[string]any
		for _, x := range resp {
			if r, ok := x.(map[string]any); ok {
				out = append(out, mispEvents(r)...)
			}
		}
		return out
	}
	if _, ok := m["Attribute"]; ok {
		if _, ok := m["info"]; ok {
			return []map[string]any{m}
		}
	}
	return nil
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

func list(v any) []map[string]any {
	a, _ := v.([]any)
	out := make([]map[string]any, 0, len(a))
	for _, x := range a {
		if m, ok := x.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

// mispMap maps MISP attribute types to platform IOC types. "split" types
// hold two values separated by "|".
var mispMap = map[string]string{
	"ip-src": "ip", "ip-dst": "ip", "ip-src|port": "ip", "ip-dst|port": "ip",
	"domain": "domain", "hostname": "hostname", "domain|ip": "domain|ip", "hostname|port": "hostname",
	"regkey": "registry", "regkey|value": "registry",
	"url": "url", "link": "",
	"md5": "hash", "sha1": "hash", "sha256": "hash", "sha512": "hash",
	"filename|md5": "filename|hash", "filename|sha1": "filename|hash", "filename|sha256": "filename|hash", "filename|sha512": "filename|hash",
	"filename": "filename", "target-user": "user",
	"email": "string", "email-src": "string", "email-dst": "string", "mutex": "string",
	"user-agent": "string", "named pipe": "string",
}

func (p *Parsed) misp(events []map[string]any) error {
	for ei, ev := range events {
		if p.Title == "" {
			p.Title = str(ev["info"])
		}
		attrs := list(ev["Attribute"])
		for _, o := range list(ev["Object"]) {
			if b, _ := o["deleted"].(bool); b {
				continue
			}
			attrs = append(attrs, list(o["Attribute"])...)
		}
		for ai, a := range attrs {
			if b, _ := a["deleted"].(bool); b {
				continue
			}
			typ, value := str(a["type"]), strings.TrimSpace(str(a["value"]))
			desc := str(a["comment"])
			if desc == "" {
				desc = str(ev["info"])
			}
			ref := fmt.Sprintf("attribut %d", ai+1)
			if len(events) > 1 {
				ref = fmt.Sprintf("événement %d, attribut %d", ei+1, ai+1)
			}
			to, known := mispMap[typ]
			if !known || to == "" || value == "" {
				p.Skipped[typ]++
				continue
			}
			add := func(t, v, d string) {
				p.Candidates = append(p.Candidates, Candidate{Ref: ref, Type: t, Value: v, Description: d})
			}
			first, second, _ := strings.Cut(value, "|")
			switch to {
			case "domain|ip":
				add("domain", first, desc)
				if second != "" {
					add("ip", second, desc)
				}
			case "filename|hash":
				d := first
				if desc != "" {
					d = first + " — " + desc
				}
				add("hash", second, d)
			case "ip", "domain", "registry":
				add(to, first, desc)
			case "hostname":
				// MISP hostnames are usually fully qualified: hunted as domains,
				// which also match their subdomains. Short names are machine names.
				if strings.Contains(first, ".") {
					add("domain", first, desc)
				} else {
					add("hostname", first, desc)
				}
			case "filename":
				if strings.ContainsAny(value, `/\`) {
					add("path", value, desc)
				} else {
					add("filename", value, desc)
				}
			default:
				add(to, value, desc)
			}
		}
	}
	return nil
}

// reComparison finds "object:property OP 'value'" in a STIX pattern.
var reComparison = regexp.MustCompile(`([a-z0-9-]+):((?:[A-Za-z0-9_\-.]|'[^']*')+)\s*(!=|<=|>=|=|<|>|NOT\s+\w+|LIKE|MATCHES|IN|ISSUBSET|ISSUPERSET)\s*'((?:[^'\\]|\\.)*)'`)

var stixUnescape = strings.NewReplacer(`\'`, `'`, `\\`, `\`)

// stixProp maps object:property to a platform IOC type.
func stixProp(obj, prop string) string {
	switch {
	case (obj == "ipv4-addr" || obj == "ipv6-addr") && prop == "value":
		return "ip"
	case obj == "domain-name" && prop == "value":
		return "domain"
	case obj == "url" && prop == "value":
		return "url"
	case obj == "file" && strings.HasPrefix(prop, "hashes."):
		return "hash"
	case obj == "file" && prop == "name":
		return "filename"
	case obj == "file" && prop == "parent_directory_ref.path":
		return "dir"
	case obj == "directory" && prop == "path":
		return "path"
	case obj == "user-account" && (prop == "account_login" || prop == "user_id"):
		return "user"
	case obj == "windows-registry-key" && prop == "key":
		return "registry"
	case obj == "email-addr" && prop == "value",
		obj == "mutex" && prop == "name",
		obj == "process" && prop == "command_line":
		return "string"
	}
	return ""
}

// PatternIndicators extracts the indicators of a STIX pattern; only equality
// comparisons are kept. A directory and a file name compared in the same
// pattern become a path.
func PatternIndicators(pattern string) (out []Candidate, skipped []string) {
	var dir, name string
	for _, m := range reComparison.FindAllStringSubmatch(pattern, -1) {
		obj, prop, op, val := m[1], m[2], m[3], stixUnescape.Replace(m[4])
		t := stixProp(obj, prop)
		if t == "" || op != "=" {
			skipped = append(skipped, obj+":"+prop)
			continue
		}
		switch t {
		case "dir":
			dir = val
			continue
		case "filename":
			name = val
			continue
		case "ip":
			// A single address in CIDR notation is accepted; ranges are not supported.
			if pf, err := netip.ParsePrefix(val); err == nil {
				if !pf.IsSingleIP() {
					skipped = append(skipped, obj+":"+prop+" (plage)")
					continue
				}
				val = pf.Addr().String()
			}
		}
		out = append(out, Candidate{Type: t, Value: val})
	}
	switch {
	case dir != "" && name != "":
		sep := "/"
		if strings.Contains(dir, `\`) {
			sep = `\`
		}
		out = append(out, Candidate{Type: "path", Value: strings.TrimRight(dir, `/\`) + sep + name})
	case name != "":
		out = append(out, Candidate{Type: "filename", Value: name})
	case dir != "":
		out = append(out, Candidate{Type: "path", Value: dir})
	}
	return out, skipped
}

func (p *Parsed) stix(bundle map[string]any) error {
	n := 0
	for _, o := range list(bundle["objects"]) {
		switch str(o["type"]) {
		case "report":
			if p.Title == "" {
				p.Title = str(o["name"])
			}
		case "indicator":
			n++
			if b, _ := o["revoked"].(bool); b {
				continue
			}
			if pt := str(o["pattern_type"]); pt != "" && pt != "stix" {
				p.Skipped["pattern "+pt]++
				continue
			}
			desc := str(o["description"])
			if desc == "" {
				desc = str(o["name"])
			}
			cs, skipped := PatternIndicators(str(o["pattern"]))
			for _, s := range skipped {
				p.Skipped[s]++
			}
			for _, c := range cs {
				c.Ref = fmt.Sprintf("indicateur %d", n)
				c.Description = desc
				p.Candidates = append(p.Candidates, c)
			}
		}
	}
	return nil
}
