package analysis

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestPickTimestamp(t *testing.T) {
	row := map[string]any{
		"Name":         "evil.exe",
		"Mtime":        "2024-03-01T10:00:00Z",
		"EventTime":    "2024-03-02T11:22:33.123Z",
		"SomethingRaw": 12,
	}
	ts, key := pickTimestamp(row)
	if ts == nil || key != "EventTime" || ts.Format(time.RFC3339) != "2024-03-02T11:22:33Z" {
		t.Fatalf("got %v %q", ts, key)
	}
	// Epoch seconds in a time-named column.
	ts, key = pickTimestamp(map[string]any{"CreateTime": float64(1700000000)})
	if ts == nil || key != "CreateTime" || ts.Year() != 2023 {
		t.Fatalf("epoch: %v %q", ts, key)
	}
	// Implausible dates are ignored.
	if ts, _ := pickTimestamp(map[string]any{"Time": "1601-01-01T00:00:00Z"}); ts != nil {
		t.Fatalf("1601 accepted: %v", ts)
	}
	// ORC style "YYYY-MM-DD HH:MM:SS.mmm".
	if ts, _ := pickTimestamp(map[string]any{"LastModificationDate": "2021-05-04 03:02:01.250"}); ts == nil {
		t.Fatal("ORC date not parsed")
	}
}

func TestSummarizePrefersMeaningfulFields(t *testing.T) {
	s := summarize(map[string]any{"zzz": "x", "Name": "svchost.exe", "CommandLine": "a b", "_Source": "skip"}, "")
	if !strings.HasPrefix(s, "Name: svchost.exe") || strings.Contains(s, "_Source") {
		t.Fatalf("summary: %q", s)
	}
}

func TestParseYaraLine(t *testing.T) {
	rule, meta, file, ok := parseYaraLine(`APT_Foo [description="Detects \"foo\", bar",score=80,author="x"] /data/c/1/files/uploads/a b.exe`)
	if !ok || rule != "APT_Foo" || file != "/data/c/1/files/uploads/a b.exe" {
		t.Fatalf("%v %q %q", ok, rule, file)
	}
	if meta["description"] != `Detects "foo", bar` || meta["score"] != "80" {
		t.Fatalf("meta: %#v", meta)
	}
	if yaraSeverity(meta) != "high" {
		t.Fatal(yaraSeverity(meta))
	}
	// Exact output of yara 4.5 for an integer meta (note the space).
	_, meta, _, ok = parseYaraLine(`APHP_PHP2Shell [author="APHP DFIR",date="2026-11-23",score =60] /w/ssl_error_log`)
	if !ok || meta["score"] != "60" || yaraSeverity(meta) != "medium" {
		t.Fatalf("integer meta: %#v", meta)
	}
	_, meta, _, _ = parseYaraLine(`R [score =90] /x`)
	if yaraSeverity(meta) != "critical" {
		t.Fatalf("score 90: %#v", meta)
	}
	rule, _, file, ok = parseYaraLine("Simple /tmp/x")
	if !ok || rule != "Simple" || file != "/tmp/x" {
		t.Fatal("simple line")
	}
}

func TestClipKeepsValidUTF8(t *testing.T) {
	// "→" is 3 bytes (e2 86 92): cutting inside it produced the
	// "invalid byte sequence 0xe2 0x86" PostgreSQL error.
	s := strings.Repeat("a", 9) + "→ 200"
	for n := 0; n <= len(s); n++ {
		got := clip(s, n)
		if !utf8.ValidString(got) || len(got) > n {
			t.Fatalf("clip(%d) = %q", n, got)
		}
	}
	if clip(s, 10) != strings.Repeat("a", 9) {
		t.Fatalf("must drop the partial rune: %q", clip(s, 10))
	}
	if got := summarize(map[string]any{"Name": strings.Repeat("é", 200)}, ""); !utf8.ValidString(got) {
		t.Fatal("summary not valid UTF-8")
	}
}

func TestNormSeverity(t *testing.T) {
	for in, want := range map[string]string{"crit": "critical", "med": "medium", "info": "informational", "HIGH": "high", "emerg": "critical"} {
		if got := normSeverity(in); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
}

type memSink struct{ n int }

func (m *memSink) add(*time.Time, string, string, []byte) error { m.n++; return nil }
func (m *memSink) full() bool                                   { return false }

func TestTimelineVelociraptor(t *testing.T) {
	dir := t.TempDir()
	res := filepath.Join(dir, "results")
	if err := os.MkdirAll(res, 0o755); err != nil {
		t.Fatal(err)
	}
	body := `{"Name":"root","Uid":0,"Mtime":"2024-01-01T00:00:00Z"}
{"Name":"bob","Uid":1000}
`
	if err := os.WriteFile(filepath.Join(res, "Linux.Sys.Users.json"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(res, "Generic.Client.Info%2FBasicInformation.json"), []byte(`{"Hostname":"h"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !isVelociraptor(dir) {
		t.Fatal("not detected")
	}
	sink := &memSink{}
	stats, err := timelineVelociraptor(context.Background(), dir, sink, &strings.Builder{})
	if err != nil {
		t.Fatal(err)
	}
	if sink.n != 3 || stats["Linux.Sys.Users"] != 2 || stats["Generic.Client.Info/BasicInformation"] != 1 {
		t.Fatalf("n=%d stats=%v", sink.n, stats)
	}
}

// Linux Velociraptor rows (cmdline, utmp…) carry NUL characters, rejected by
// PostgreSQL text columns ("invalid byte sequence for encoding UTF8: 0x00").
func TestNULBytesAreStripped(t *testing.T) {
	if got := pgText("a\x00b\xff"); got != "ab?" {
		t.Fatalf("pgText = %q", got)
	}
	if got := clip("ab\x00cd", 3); got != "abc" {
		t.Fatalf("clip = %q", got)
	}
	row := map[string]any{"CommandLine": "/bin/sh\x00-c\x00id"}
	if got := summarize(row, ""); strings.IndexByte(got, 0) >= 0 {
		t.Fatalf("summary still has NUL: %q", got)
	}
	for in, want := range map[string]string{
		`{"a":"x\u0000y","k\u0000":[1,"\u0000"],"n":12345678901234567890}`: `{"a":"xy","k":[1,""],"n":12345678901234567890}`,
		// An escaped backslash before "u0000" is not a NUL: keep it.
		`{"p":"C:\\u0000\\x","q":"\u0000"}`: `{"p":"C:\\u0000\\x","q":""}`,
		`{"ok":"plain"}`:                    `{"ok":"plain"}`,
		"not json \x00":                     `{"raw":"not json "}`,
	} {
		if got := string(sanitizeJSON([]byte(in))); got != want {
			t.Errorf("sanitizeJSON(%s) = %s, want %s", in, got, want)
		}
	}
}
