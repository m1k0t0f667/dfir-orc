package weblogs

import (
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseAccess(t *testing.T) {
	ev := ParseAccess(`10.1.2.3 - - [14/Nov/2026:21:36:31 +0100] "POST / HTTP/1.1" 500 251 "-" "Mozilla/5.0 (X11)"`)
	if ev == nil {
		t.Fatal("combined not parsed")
	}
	want := time.Date(2026, 11, 14, 20, 36, 31, 0, time.UTC)
	if !ev.TS.Equal(want) || ev.Offset != 3600 || !ev.TZKnown {
		t.Fatalf("ts=%v off=%d", ev.TS, ev.Offset)
	}
	f := ev.Fields
	if f["cs-method"] != "POST" || f["cs-uri-stem"] != "/" || f["sc-status"] != "500" || f["c-ip"] != "10.1.2.3" || f["cs-user-agent"] != "Mozilla/5.0 (X11)" {
		t.Fatalf("fields %v", f)
	}
	q := ParseAccess(`1.1.1.1 - bob [01/Jan/2026:00:00:00 +0000] "GET /a.php?cmd=id HTTP/1.0" 200 -`)
	if q == nil || q.Fields["cs-uri-query"] != "/a.php?cmd=id" || q.Fields["cs-uri-stem"] != "/a.php" || q.Fields["cs-username"] != "bob" {
		t.Fatalf("common log: %+v", q)
	}
	ssl := ParseAccess(`[13/Nov/2026:15:01:02 +0100] 10.0.0.9 TLSv1.2 ECDHE-RSA-AES256-GCM-SHA384 "POST / HTTP/1.1" 251`)
	if ssl == nil || ssl.Fields["cs-method"] != "POST" || ssl.Fields["c-ip"] != "10.0.0.9" {
		t.Fatalf("ssl_request_log: %+v", ssl)
	}
	if ParseAccess("garbage line") != nil {
		t.Fatal("garbage accepted")
	}
}

func TestParseError(t *testing.T) {
	a24 := ParseError(`[Fri Nov 14 21:36:32.123456 2026] [php7:error] [pid 2211] [client 10.1.2.3:51514] PHP Fatal error:  Allowed memory size of 134217728 bytes exhausted (tried to allocate 20480 bytes) in Unknown on line 0, referer: https://x/`)
	if a24 == nil {
		t.Fatal("apache 2.4 not parsed")
	}
	if a24.TZKnown || a24.TS != time.Date(2026, 11, 14, 21, 36, 32, 123456000, time.UTC) {
		t.Fatalf("ts %v", a24.TS)
	}
	f := a24.Fields
	if f["module"] != "php7" || f["level"] != "error" || f["client"] != "10.1.2.3" || f["referer"] != "https://x/" ||
		f["message"] != "PHP Fatal error:  Allowed memory size of 134217728 bytes exhausted (tried to allocate 20480 bytes) in Unknown on line 0" {
		t.Fatalf("fields %#v", f)
	}
	a22 := ParseError(`[Thu Nov 13 15:01:03 2026] [error] [client 10.0.0.9] PHP Warning:  foo in /var/www/a.php on line 3`)
	if a22 == nil || a22.Fields["client"] != "10.0.0.9" || a22.Fields["level"] != "error" {
		t.Fatalf("apache 2.2: %+v", a22)
	}
	php := ParseError(`[13-Nov-2026 15:01:03 Europe/Paris] PHP Fatal error:  Allowed memory size of 1 bytes exhausted in Unknown on line 0`)
	if php == nil || !php.TZKnown || php.TS != time.Date(2026, 11, 13, 14, 1, 3, 0, time.UTC) || php.Fields["level"] != "fatal error" {
		t.Fatalf("php: %+v", php)
	}
	ngx := ParseError(`2026/11/13 15:01:03 [error] 811#0: *42 FastCGI sent in stderr: "PHP message: x", client: 10.0.0.9, server: _, request: "POST / HTTP/1.1"`)
	if ngx == nil || ngx.Fields["client"] != "10.0.0.9" || ngx.Fields["request"] != "POST / HTTP/1.1" {
		t.Fatalf("nginx: %+v", ngx)
	}
}

func TestDiscoverDeduplicatesSymlinkedCopies(t *testing.T) {
	root := t.TempDir()
	write := func(rel, content string) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(content), 0o644)
	}
	same := `10.0.0.1 - - [14/Nov/2026:21:36:31 +0100] "POST / HTTP/1.1" 500 251` + "\n"
	// /etc/httpd/logs -> /var/log/httpd on RHEL: both copies are collected.
	write("uploads/file/etc/httpd/logs/ssl_access_log", same)
	write("uploads/file/var/log/httpd/ssl_access_log", same)
	// Same size, different content: both kept.
	write("uploads/file/var/log/httpd/access_log", strings.Replace(same, "POST", "HEAD", 1))
	files, dups, err := Discover(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 || len(dups) != 1 {
		t.Fatalf("files=%v dups=%v", files, dups)
	}
	if dups[0].Rel != "uploads/file/etc/httpd/logs/ssl_access_log" || dups[0].SameAs != "uploads/file/var/log/httpd/ssl_access_log" {
		t.Fatalf("the /var/log copy must be kept: %+v", dups[0])
	}
}

func TestParseStripsNUL(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "var/log/httpd/ssl_access_log")
	os.MkdirAll(filepath.Dir(p), 0o755)
	os.WriteFile(p, []byte("10.0.0.1 - - [14/Nov/2026:21:36:31 +0100] \"GET /\x00\x00 HTTP/1.1\" 200 1\n"), 0o644)
	var got []Event
	_, _, err := Parse(context.Background(), LogFile{Path: p, Rel: "x", Kind: KindAccess}, 0, func(e Event) error { got = append(got, e); return nil })
	if err != nil || len(got) != 1 || strings.Contains(got[0].Raw, "\x00") || strings.Contains(got[0].Fields["cs-uri"], "\x00") {
		t.Fatalf("NUL not stripped: %+v %v", got, err)
	}
}

func TestDiscoverAndGzip(t *testing.T) {
	root := t.TempDir()
	mk := func(rel, content string) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		os.MkdirAll(filepath.Dir(p), 0o755)
		// Distinct content per file, otherwise identical copies are merged.
		os.WriteFile(p, []byte(content+rel), 0o644)
	}
	mk("uploads/file/var/log/httpd/ssl_access_log", "")
	mk("uploads/file/var/log/httpd/ssl_error_log-20261116", "")
	mk("uploads/file/var/log/httpd/access_log", "")
	mk("uploads/file/var/log/nginx/error.log", "")
	mk("uploads/file/var/log/messages", "")          // not a web log
	mk("uploads/file/etc/httpd/conf/httpd.conf", "") // not a log
	mk("uploads/file/var/opt/rh/rh-php73/log/php-fpm/error.log", "")

	gzPath := filepath.Join(root, "uploads/file/var/log/httpd/access_log-20261110.gz")
	f, _ := os.Create(gzPath)
	zw := gzip.NewWriter(f)
	zw.Write([]byte(`10.0.0.1 - - [10/Nov/2026:10:00:00 +0100] "GET / HTTP/1.1" 200 10` + "\n"))
	zw.Close()
	f.Close()

	files, _, err := Discover(root)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]string{}
	for _, lf := range files {
		kinds[lf.Rel] = lf.Kind
	}
	want := map[string]string{
		"uploads/file/var/log/httpd/ssl_access_log":              KindAccess,
		"uploads/file/var/log/httpd/ssl_error_log-20261116":      KindError,
		"uploads/file/var/log/httpd/access_log":                  KindAccess,
		"uploads/file/var/log/httpd/access_log-20261110.gz":      KindAccess,
		"uploads/file/var/log/nginx/error.log":                   KindError,
		"uploads/file/var/opt/rh/rh-php73/log/php-fpm/error.log": KindError,
	}
	if len(kinds) != len(want) {
		t.Fatalf("got %v", kinds)
	}
	for k, v := range want {
		if kinds[k] != v {
			t.Errorf("%s: %q want %q", k, kinds[k], v)
		}
	}
	n := 0
	for _, lf := range files {
		if lf.Rel == "uploads/file/var/log/httpd/access_log-20261110.gz" {
			_, _, err := Parse(context.Background(), lf, 0, func(Event) error { n++; return nil })
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	if n != 1 {
		t.Fatalf("gzip lines: %d", n)
	}
}
