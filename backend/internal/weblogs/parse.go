// Package weblogs finds web server logs inside a collection and parses
// them into timestamped events (Apache 2.2/2.4, nginx, PHP error_log).
package weblogs

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	KindAccess = "access"
	KindError  = "error"
)

// Event is one parsed log line. Fields use the Sigma web server taxonomy
// (c-ip, cs-method, cs-uri-query, sc-status...) for access logs and
// level/module/message/client for error logs.
type Event struct {
	TS      time.Time
	TZKnown bool // false when the log has no UTC offset (local time)
	Offset  int  // UTC offset in seconds when TZKnown
	Kind    string
	File    string // path relative to the collection root
	Line    int
	Raw     string
	Fields  map[string]string
	Server  string // httpd | nginx | php
}

// LogFile is a web log discovered in a collection.
type LogFile struct {
	Path   string // absolute
	Rel    string // relative to the collection root
	Kind   string
	Server string
}

var (
	reAccessName = regexp.MustCompile(`(?i)(^|[._-])(ssl_)?(access|request)([._-]log)?([._-].*)?$`)
	reErrorName  = regexp.MustCompile(`(?i)(^|[._-])(ssl_)?error([._-]log)?([._-].*)?$`)
)

// Discover lists web server logs under root. A file qualifies when it lives
// under an httpd/apache/nginx/php log directory and its name looks like an
// access or error log (rotations and .gz included). Identical copies of a
// log stored under several paths are returned once, the others listed as
// duplicates.
func Discover(root string) ([]LogFile, []Duplicate, error) {
	var out []LogFile
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		relSlash := filepath.ToSlash(rel)
		dec, _ := url.PathUnescape(relSlash)
		lower := strings.ToLower(dec)
		server := ""
		switch {
		case strings.Contains(lower, "/httpd/") || strings.Contains(lower, "/apache2/") || strings.Contains(lower, "/apache/"):
			server = "httpd"
		case strings.Contains(lower, "/nginx/"):
			server = "nginx"
		case strings.Contains(lower, "php") && strings.Contains(lower, "/log"):
			server = "php"
		default:
			return nil
		}
		if !strings.Contains(lower, "/log") {
			return nil
		}
		base := strings.ToLower(d.Name())
		kind := ""
		switch {
		case reErrorName.MatchString(base):
			kind = KindError
		case reAccessName.MatchString(base):
			kind = KindAccess
		case server == "php" && strings.HasSuffix(base, ".log"):
			kind = KindError
		default:
			return nil
		}
		out = append(out, LogFile{Path: p, Rel: relSlash, Kind: kind, Server: server})
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return dedupe(out)
}

// Duplicate reports a log file skipped because an identical copy exists.
type Duplicate struct {
	Rel, SameAs string
}

// dedupe drops files whose content is identical to another discovered file.
// Collectors often store the same log under several paths: on RHEL,
// /etc/httpd/logs is a symlink to /var/log/httpd and both are collected.
// The copy under /var/log is kept.
func dedupe(files []LogFile) ([]LogFile, []Duplicate, error) {
	var dups []Duplicate
	sort.SliceStable(files, func(i, j int) bool { return pathRank(files[i].Rel) < pathRank(files[j].Rel) })
	// Only files of equal size can be identical: hash those alone.
	bySize := map[int64][]int{}
	for i, f := range files {
		st, err := os.Stat(f.Path)
		if err != nil {
			return nil, nil, err
		}
		bySize[st.Size()] = append(bySize[st.Size()], i)
	}
	drop := map[int]bool{}
	hashes := map[int]string{}
	for _, idx := range bySize {
		if len(idx) < 2 {
			continue
		}
		seen := map[string]int{}
		for _, i := range idx {
			h, ok := hashes[i]
			if !ok {
				var err error
				if h, err = fileHash(files[i].Path); err != nil {
					return nil, nil, err
				}
				hashes[i] = h
			}
			if first, dup := seen[h]; dup {
				drop[i] = true
				dups = append(dups, Duplicate{Rel: files[i].Rel, SameAs: files[first].Rel})
				continue
			}
			seen[h] = i
		}
	}
	var out []LogFile
	for i, f := range files {
		if !drop[i] {
			out = append(out, f)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Rel < out[j].Rel })
	sort.Slice(dups, func(i, j int) bool { return dups[i].Rel < dups[j].Rel })
	return out, dups, nil
}

// pathRank prefers canonical log locations when choosing among copies.
func pathRank(rel string) int {
	switch {
	case strings.Contains(rel, "/var/log/"):
		return 0
	case strings.Contains(rel, "/etc/"):
		return 2
	}
	return 1
}

func fileHash(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func open(path string) (io.ReadCloser, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	if strings.HasSuffix(strings.ToLower(path), ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			f.Close()
			return nil, err
		}
		return struct {
			io.Reader
			io.Closer
		}{gz, f}, nil
	}
	return f, nil
}

// Parse streams the events of one log file. Lines that do not parse are
// skipped (counted in the returned number of skipped lines).
func Parse(ctx context.Context, lf LogFile, maxLines int, fn func(Event) error) (parsed, skipped int, err error) {
	rc, err := open(lf.Path)
	if err != nil {
		return 0, 0, err
	}
	defer rc.Close()
	sc := bufio.NewScanner(rc)
	sc.Buffer(make([]byte, 256<<10), 4<<20)
	n := 0
	for sc.Scan() {
		n++
		if n%5000 == 0 && ctx.Err() != nil {
			return parsed, skipped, ctx.Err()
		}
		// PostgreSQL text cannot hold NUL bytes (seen in real ssl_access_log).
		line := strings.ToValidUTF8(strings.ReplaceAll(strings.TrimRight(sc.Text(), "\r"), "\x00", ""), "?")
		if strings.TrimSpace(line) == "" {
			continue
		}
		var ev *Event
		if lf.Kind == KindAccess {
			ev = ParseAccess(line)
		} else {
			ev = ParseError(line)
		}
		if ev == nil {
			skipped++
			continue
		}
		ev.Kind, ev.File, ev.Line, ev.Raw, ev.Server = lf.Kind, lf.Rel, n, line, lf.Server
		if err := fn(*ev); err != nil {
			return parsed, skipped, err
		}
		parsed++
		if maxLines > 0 && parsed >= maxLines {
			break
		}
	}
	return parsed, skipped, sc.Err()
}

// ------------------------------------------------------------------ access

var (
	// Common / Combined Log Format (Apache and nginx defaults).
	reCombined = regexp.MustCompile(`^(\S+) (\S+) (\S+) \[([^\]]+)\] "((?:[^"\\]|\\.)*)" (\d{3}|-) (\S+)(?: "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)")?`)
	// mod_ssl ssl_request_log: [date] client protocol cipher "request" bytes
	reSSLRequest = regexp.MustCompile(`^\[([^\]]+)\] (\S+) (\S+) (\S+) "((?:[^"\\]|\\.)*)" (\S+)`)
)

const clfTime = "02/Jan/2006:15:04:05 -0700"

func splitRequest(req string, f map[string]string) {
	parts := strings.SplitN(req, " ", 3)
	if len(parts) >= 2 {
		f["cs-method"] = parts[0]
		target := parts[1]
		f["cs-uri"] = target
		stem, query, hasQuery := strings.Cut(target, "?")
		f["cs-uri-stem"] = stem
		// SigmaHQ web server rules match request content in cs-uri-query;
		// Apache logs a single request target, so expose the full target
		// there (path and query), as Sigma backends do for these logs.
		f["cs-uri-query"] = target
		if hasQuery {
			f["uri-query-string"] = query
		}
		if len(parts) == 3 {
			f["cs-version"] = parts[2]
		}
	} else {
		f["cs-uri"] = req
		f["cs-uri-query"] = req
	}
	f["request"] = req
}

// ParseAccess parses a Common/Combined or ssl_request_log line.
func ParseAccess(line string) *Event {
	if m := reCombined.FindStringSubmatch(line); m != nil {
		t, err := time.Parse(clfTime, m[4])
		if err != nil {
			return nil
		}
		f := map[string]string{"c-ip": m[1], "cs-username": dash(m[3]), "sc-status": dash(m[6]), "sc-bytes": dash(m[7])}
		splitRequest(unescape(m[5]), f)
		if m[8] != "" || m[9] != "" {
			f["cs-referer"] = dash(unescape(m[8]))
			f["cs-user-agent"] = dash(unescape(m[9]))
		}
		_, off := t.Zone()
		return &Event{TS: t.UTC(), TZKnown: true, Offset: off, Fields: f}
	}
	if m := reSSLRequest.FindStringSubmatch(line); m != nil {
		t, err := time.Parse(clfTime, m[1])
		if err != nil {
			return nil
		}
		f := map[string]string{"c-ip": m[2], "ssl-protocol": m[3], "ssl-cipher": m[4], "sc-bytes": dash(m[6])}
		splitRequest(unescape(m[5]), f)
		_, off := t.Zone()
		return &Event{TS: t.UTC(), TZKnown: true, Offset: off, Fields: f}
	}
	return nil
}

func dash(s string) string {
	if s == "-" {
		return ""
	}
	return s
}

func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	return strings.NewReplacer(`\"`, `"`, `\\`, `\`).Replace(s)
}

// ------------------------------------------------------------------ error

var (
	// Apache 2.4: [Thu Nov 13 15:01:02.123456 2026] [php7:error] [pid 1:tid 2] [client 1.2.3.4:5] message
	// Apache 2.2: [Thu Nov 13 15:01:02 2026] [error] [client 1.2.3.4] message
	reApacheError = regexp.MustCompile(`^\[(\w{3} \w{3} +\d{1,2} \d{2}:\d{2}:\d{2}(?:\.\d+)? \d{4})\] \[([^\]]*)\]((?: \[[^\]]*\])*) ?(.*)$`)
	// PHP native error_log: [13-Nov-2026 15:01:02 Europe/Paris] PHP Fatal error: ...
	rePHPError = regexp.MustCompile(`^\[(\d{2}-\w{3}-\d{4} \d{2}:\d{2}:\d{2})(?: ([^\]]+))?\] (.*)$`)
	// nginx: 2026/11/13 15:01:02 [error] 123#0: *1 message, client: 1.2.3.4, server: x, request: "GET / HTTP/1.1"
	reNginxError = regexp.MustCompile(`^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}) \[(\w+)\] (\d+)#\d+: (?:\*\d+ )?(.*)$`)
	reBracket    = regexp.MustCompile(`\[([^\]]*)\]`)
	reNginxField = regexp.MustCompile(`, (client|server|request|host|upstream|referrer): "?([^",]*)"?`)
)

// ParseError parses Apache (2.2/2.4), PHP and nginx error log lines.
func ParseError(line string) *Event {
	if m := reApacheError.FindStringSubmatch(line); m != nil {
		ts := m[1]
		layout := "Mon Jan _2 15:04:05 2006"
		if strings.Contains(ts, ".") {
			layout = "Mon Jan _2 15:04:05.000000 2006"
		}
		t, err := time.Parse(layout, strings.Join(strings.Fields(ts), " "))
		if err != nil {
			if t, err = time.Parse("Mon Jan 2 15:04:05.000000 2006", strings.Join(strings.Fields(ts), " ")); err != nil {
				return nil
			}
		}
		f := map[string]string{}
		module, level, ok := strings.Cut(m[2], ":")
		if ok {
			f["module"], f["level"] = module, level
		} else {
			f["level"] = m[2]
		}
		for _, b := range reBracket.FindAllStringSubmatch(m[3], -1) {
			k, v, _ := strings.Cut(b[1], " ")
			switch k {
			case "pid":
				f["pid"] = v
			case "client", "remote":
				f["client"] = hostOnly(v)
			}
		}
		msg := m[4]
		// Apache 2.2 keeps [client x] inside the message part.
		if strings.HasPrefix(msg, "[client ") {
			if end := strings.Index(msg, "] "); end > 0 {
				f["client"] = hostOnly(msg[8:end])
				msg = msg[end+2:]
			}
		}
		msg, ref, _ := strings.Cut(msg, ", referer: ")
		if ref != "" {
			f["referer"] = ref
		}
		f["message"] = msg
		return &Event{TS: t, TZKnown: false, Fields: f}
	}
	if m := rePHPError.FindStringSubmatch(line); m != nil {
		t, err := time.Parse("02-Jan-2006 15:04:05", m[1])
		if err != nil {
			return nil
		}
		known := false
		if m[2] != "" {
			if loc, err := time.LoadLocation(m[2]); err == nil {
				t = time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 0, loc).UTC()
				known = true
			}
		}
		f := map[string]string{"message": m[3], "module": "php"}
		if strings.HasPrefix(m[3], "PHP ") {
			lvl, _, _ := strings.Cut(strings.TrimPrefix(m[3], "PHP "), ":")
			f["level"] = strings.ToLower(lvl)
		}
		return &Event{TS: t, TZKnown: known, Fields: f}
	}
	if m := reNginxError.FindStringSubmatch(line); m != nil {
		t, err := time.Parse("2006/01/02 15:04:05", m[1])
		if err != nil {
			return nil
		}
		f := map[string]string{"level": m[2], "pid": m[3], "module": "nginx"}
		msg := m[4]
		if i := strings.Index(msg, ", client: "); i >= 0 {
			for _, kv := range reNginxField.FindAllStringSubmatch(msg[i:], -1) {
				f[kv[1]] = kv[2]
			}
			msg = msg[:i]
		}
		f["message"] = msg
		return &Event{TS: t, TZKnown: false, Fields: f}
	}
	return nil
}

func hostOnly(s string) string {
	if i := strings.LastIndex(s, ":"); i > 0 && !strings.Contains(s[i+1:], ".") {
		if _, err := strconv.Atoi(s[i+1:]); err == nil && strings.Count(s, ":") == 1 {
			return s[:i]
		}
	}
	return s
}
