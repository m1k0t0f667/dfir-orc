package analysis

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hbriffaux/dfir-orc/backend/internal/weblogs"
)

type memFindings struct{ items []Finding }

func (m *memFindings) add(f Finding) error { m.items = append(m.items, f); return nil }

type memEvents struct{ n int }

func (m *memEvents) add(*time.Time, string, string, []byte) error { m.n++; return nil }
func (m *memEvents) full() bool                                   { return false }

func writeLog(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Reproduces the CMNSMS pattern on a RHEL 7.6 / httpd 2.4 / rh-php73 host:
// POST / answered 500 in ssl_access_log (local time +01:00), then the PHP
// fatal error "in Unknown on line 0" in ssl_error_log (local time, no
// offset). The error time must be recalibrated to UTC and both lines
// correlated into a high severity finding.
func TestWebLogsPHP2Shell(t *testing.T) {
	root := t.TempDir()
	writeLog(t, root, "uploads/file/var/log/httpd/ssl_access_log", strings.Join([]string{
		`10.20.30.40 - - [14/Nov/2026:21:30:00 +0100] "GET / HTTP/1.1" 200 5120 "-" "Mozilla/5.0"`,
		`10.20.30.40 - - [14/Nov/2026:21:36:31 +0100] "POST / HTTP/1.1" 500 251 "-" "python-requests/2.31"`,
		`10.20.30.41 - - [14/Nov/2026:23:59:00 +0100] "POST /login.php HTTP/1.1" 500 251 "-" "Mozilla/5.0"`,
	}, "\n")+"\n")
	writeLog(t, root, "uploads/file/var/log/httpd/ssl_error_log", strings.Join([]string{
		`[Fri Nov 14 21:30:01.000001 2026] [ssl:warn] [pid 1201] AH01909: server certificate does NOT include an ID which matches the server name`,
		`[Fri Nov 14 21:36:32.418821 2026] [php7:error] [pid 2211] [client 10.20.30.40:51514] PHP Fatal error:  Allowed memory size of 134217728 bytes exhausted (tried to allocate 20480 bytes) in Unknown on line 0`,
		`[Fri Nov 14 23:10:00.000001 2026] [php7:error] [pid 2290] [client 10.20.30.42:4000] PHP Fatal error:  Allowed memory size of 134217728 bytes exhausted (tried to allocate 20480 bytes) in Unknown on line 0`,
	}, "\n")+"\n")
	writeLog(t, root, "uploads/file/var/log/messages", "not a web log\n")

	ev, fd := &memEvents{}, &memFindings{}
	var log strings.Builder
	stats, skip, err := runWebLogs(context.Background(), nil, nil, root, "s94-cmnsms-p001", ev, fd, &log)
	if err != nil || skip != "" {
		t.Fatalf("err=%v skip=%q", err, skip)
	}
	// 6 lines; the routine "GET / 200" is evaluated but not copied to the
	// timeline (POST 500 lines and every error line are).
	if ev.n != 5 || stats["routine_access"] != 1 {
		t.Fatalf("timeline events: %d routine=%v\n%s", ev.n, stats["routine_access"], log.String())
	}
	var standalone, correlated []Finding
	for _, f := range fd.items {
		switch {
		case strings.HasPrefix(f.RuleTitle, "Épuisement mémoire PHP « in Unknown on line 0 »"):
			standalone = append(standalone, f)
		case strings.HasPrefix(f.RuleTitle, "Exploitation probable PHP2Shell"):
			correlated = append(correlated, f)
		default:
			t.Errorf("unexpected finding %q (POST 500 base rule must stay silent)", f.RuleTitle)
		}
	}
	if len(standalone) != 2 {
		t.Fatalf("standalone findings: %d", len(standalone))
	}
	// 21:36:32 local (+01:00) -> 20:36:32 UTC.
	want := time.Date(2026, 11, 14, 20, 36, 32, 418821000, time.UTC)
	if standalone[0].Severity != "medium" || !standalone[0].TS.Equal(want) {
		t.Fatalf("standalone: %s %v", standalone[0].Severity, standalone[0].TS)
	}
	if !strings.Contains(standalone[0].Target, "ssl_error_log:2") {
		t.Fatalf("target %q", standalone[0].Target)
	}
	// Only the 21:36 pair correlates: the 23:10 error has no POST 500 within
	// a minute, and the 23:59 POST 500 has no error.
	if len(correlated) != 1 || correlated[0].Severity != "high" {
		t.Fatalf("correlated: %+v", correlated)
	}
	var data map[string]any
	_ = json.Unmarshal(correlated[0].Data, &data)
	if evs, _ := data["events"].([]any); len(evs) != 2 {
		t.Fatalf("correlation events: %v", data["events"])
	}
	if stats["error_log_time"] != "décalage +01:00 déduit des journaux d'accès" {
		t.Fatalf("tz note: %v", stats["error_log_time"])
	}
}

func TestRoutineAccess(t *testing.T) {
	cases := map[string]bool{
		`10.0.0.1 - - [14/Nov/2026:10:00:00 +0100] "GET / HTTP/1.1" 200 10`:    true,
		`10.0.0.1 - - [14/Nov/2026:10:00:00 +0100] "HEAD / HTTP/1.1" 304 -`:    true,
		`10.0.0.1 - - [14/Nov/2026:10:00:00 +0100] "GET /x HTTP/1.1" 404 10`:   false,
		`10.0.0.1 - - [14/Nov/2026:10:00:00 +0100] "POST / HTTP/1.1" 200 10`:   false,
		`10.0.0.1 - - [14/Nov/2026:10:00:00 +0100] "OPTIONS * HTTP/1.1" 200 -`: false,
		// ssl_request_log: no HTTP status.
		`[14/Nov/2026:10:00:00 +0100] 10.0.0.9 TLSv1.2 ECDHE-RSA-AES256-GCM-SHA384 "GET /index.php HTTP/1.1" 5120`: true,
		`[14/Nov/2026:10:00:00 +0100] 10.0.0.9 TLSv1.2 ECDHE-RSA-AES256-GCM-SHA384 "POST /index.php HTTP/1.1" 251`: false,
	}
	for line, want := range cases {
		ev := weblogs.ParseAccess(line)
		if ev == nil {
			t.Fatalf("unparsed: %s", line)
		}
		if got := routineAccess(*ev); got != want {
			t.Errorf("%s: routine=%v, want %v", line, got, want)
		}
	}
}

func TestWebLogsSkipWithoutLogs(t *testing.T) {
	root := t.TempDir()
	writeLog(t, root, "results/Linux.Sys.Users.json", "{}\n")
	_, skip, err := runWebLogs(context.Background(), nil, nil, root, "h", &memEvents{}, &memFindings{}, &strings.Builder{})
	if err != nil || skip == "" {
		t.Fatalf("skip=%q err=%v", skip, err)
	}
}

// Loads the real SigmaHQ web rules when available:
// DFIRLAB_SIGMA_DIR=/path/to/sigma go test ./internal/analysis -run TestSigmaHQWebRules -v
func TestSigmaHQWebRules(t *testing.T) {
	dir := os.Getenv("DFIRLAB_SIGMA_DIR")
	if dir == "" {
		t.Skip("DFIRLAB_SIGMA_DIR not set")
	}
	rs, err := loadWebRulesFromDirs(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("chargées : %d (accès %d, erreurs %d, corrélations %d) ; ignorées : %d",
		rs.loaded(), len(rs.access), len(rs.errors), len(rs.correlations), len(rs.unsupported))
	for _, u := range rs.unsupported {
		t.Logf("  ignorée : %s", u)
	}
	if len(rs.access) < 50 {
		t.Fatalf("too few webserver rules loaded: %d", len(rs.access))
	}
	matches := func(line string) []string {
		ev := weblogs.ParseAccess(line)
		if ev == nil {
			t.Fatalf("unparsed: %s", line)
		}
		f := map[string]string{}
		for k, v := range ev.Fields {
			f[strings.ToLower(k)] = v
		}
		var out []string
		for _, r := range rs.access {
			if !rs.suppressed[r] && r.Match(webEvent{fields: f, raw: line}) {
				out = append(out, r.Title)
			}
		}
		return out
	}
	for _, benign := range []string{
		`10.0.0.1 - - [14/Nov/2026:10:00:00 +0100] "GET / HTTP/1.1" 200 5120 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"`,
		`10.0.0.1 - - [14/Nov/2026:10:00:01 +0100] "GET /css/site.css?v=3 HTTP/1.1" 304 - "https://intranet/" "Mozilla/5.0"`,
		`10.0.0.1 - - [14/Nov/2026:10:00:02 +0100] "POST /login.php HTTP/1.1" 302 0 "https://intranet/" "Mozilla/5.0"`,
	} {
		if m := matches(benign); len(m) > 0 {
			t.Errorf("benign line matched %v: %s", m, benign)
		}
	}
	attack := `10.0.0.66 - - [14/Nov/2026:10:00:03 +0100] "GET /cgi-bin/../../../../etc/passwd HTTP/1.1" 400 226 "-" "curl/8.1"`
	m := matches(attack)
	if len(m) == 0 {
		t.Fatal("path traversal not detected by any SigmaHQ rule")
	}
	t.Logf("traversée détectée par : %v", m)
}
