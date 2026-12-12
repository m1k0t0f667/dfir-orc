package weblogs

import (
	"bufio"
	"regexp"
	"strings"
	"time"

	"github.com/hbriffaux/dfir-orc/backend/internal/logfiles"
)

// IIS log sources (Event.Server, LogFile.Server).
const (
	ServerIIS     = "iis"     // W3C access logs (u_ex*.log)
	ServerHTTPErr = "httperr" // HTTP.sys error logs (HTTPERR\httperr*.log)
)

var (
	// u_ex261201.log, u_ex26120110.log (hourly), u_ex261201_x.log
	// (custom fields), u_in / u_nc (IIS and NCSA formats under UTF-8).
	reIISUtf8 = regexp.MustCompile(`(?i)^u_(ex|in|nc)\d{4,}.*\.log(\.gz)?$`)
	// ex261201.log: W3C logs without the UTF-8 prefix (older servers).
	reIISAnsi = regexp.MustCompile(`(?i)^ex\d{6,}.*\.log(\.gz)?$`)
	reHTTPErr = regexp.MustCompile(`(?i)^httperr\d+\.log(\.gz)?$`)
)

// iisLog reports whether a file is an IIS or HTTP.sys log, from its original
// name (DFIR-ORC renames collected files) and its path.
func iisLog(lowerRel, origName string) (server string, ok bool) {
	if strings.Contains(lowerRel, "/ftpsvc") || strings.Contains(lowerRel, "/smtpsvc") {
		return "", false // FTP and SMTP W3C logs: no web request
	}
	switch {
	case reHTTPErr.MatchString(origName):
		return ServerHTTPErr, true
	case reIISUtf8.MatchString(origName):
		return ServerIIS, true
	case reIISAnsi.MatchString(origName) && strings.Contains(lowerRel, "w3svc"):
		return ServerIIS, true
	}
	return "", false
}

// isW3C checks the header of a log: IIS and HTTP.sys write W3C extended
// logs whose directives start with "#" ("#Software:", "#Fields:").
func isW3C(path string) bool {
	rc, err := logfiles.Open(path)
	if err != nil {
		return false
	}
	defer rc.Close()
	sc := bufio.NewScanner(rc)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for i := 0; i < 8 && sc.Scan(); i++ {
		line := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\ufeff"))
		if strings.HasPrefix(line, "#Fields:") {
			return true
		}
		if line != "" && !strings.HasPrefix(line, "#") {
			return false
		}
	}
	return false
}

// w3cParser parses W3C extended log lines. The "#Fields:" directive gives
// the columns and may change within a file (IIS restarts, configuration
// changes), so the parser keeps the last one seen.
type w3cParser struct {
	fields []string
}

// parse returns the event of a data line; directive lines update the
// columns and return comment=true.
func (w *w3cParser) parse(line string) (ev *Event, comment bool) {
	line = strings.TrimPrefix(line, "\ufeff")
	if strings.HasPrefix(line, "#") {
		if rest, ok := strings.CutPrefix(line, "#Fields:"); ok {
			w.fields = w.fields[:0]
			for _, f := range strings.Fields(rest) {
				w.fields = append(w.fields, w3cFieldName(f))
			}
		}
		return nil, true
	}
	if len(w.fields) == 0 {
		return nil, false
	}
	// Values never contain spaces: IIS writes them as "+".
	vals := strings.Split(line, " ")
	if len(vals) != len(w.fields) {
		return nil, false
	}
	f := make(map[string]string, len(vals)+4)
	var alt map[string]string
	for i, name := range w.fields {
		v := vals[i]
		if v == "-" {
			v = ""
		}
		f[name] = v
		// IIS writes spaces as "+" in these headers. SigmaHQ rules use
		// both spellings (the HAFNIUM rule matches "Mozilla/5.0+(compatible;+..."),
		// so the decoded form is offered as an alternative.
		switch name {
		case "cs-user-agent", "cs-referer", "cs-cookie":
			if strings.Contains(v, "+") {
				if alt == nil {
					alt = map[string]string{}
				}
				alt[name] = strings.ReplaceAll(v, "+", " ")
			}
		}
	}
	ts, ok := w3cTime(f["date"], f["time"])
	if !ok {
		return nil, false
	}
	// Same request fields as the Apache and nginx parsers, so that the
	// SigmaHQ web server rules apply unchanged: cs-uri-query carries the
	// full target (path and query), as Sigma backends map it for these logs.
	stem, query := f["cs-uri-stem"], f["cs-uri-query"]
	if stem == "" && f["cs-uri"] != "" { // HTTP.sys logs the full target
		stem, query, _ = strings.Cut(f["cs-uri"], "?")
	}
	if stem != "" || query != "" {
		target := stem
		if query != "" {
			target += "?" + query
			f["uri-query-string"] = query
		}
		f["cs-uri-stem"], f["cs-uri"], f["cs-uri-query"] = stem, target, target
		f["request"] = strings.TrimSpace(f["cs-method"] + " " + target + " " + f["cs-version"])
	}
	// W3C logs are always written in UTC, whatever the rollover setting.
	return &Event{TS: ts, TZKnown: true, Offset: 0, Fields: f, Alt: alt}, false
}

// w3cFieldName maps a W3C column to the Sigma web server taxonomy:
// cs(User-Agent) → cs-user-agent, cs(Referer) → cs-referer...
func w3cFieldName(f string) string {
	f = strings.ToLower(f)
	if i := strings.IndexByte(f, '('); i > 0 && strings.HasSuffix(f, ")") {
		return f[:i] + "-" + f[i+1:len(f)-1]
	}
	return f
}

func w3cTime(date, clock string) (time.Time, bool) {
	if date == "" || clock == "" {
		return time.Time{}, false
	}
	t, err := time.Parse("2006-01-02 15:04:05", date+" "+clock)
	if err != nil {
		if t, err = time.Parse("2006-01-02 15:04:05.000", date+" "+clock); err != nil {
			return time.Time{}, false
		}
	}
	return t.UTC(), true
}
