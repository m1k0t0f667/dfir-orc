// Package collreport builds the collection report: what each tool was asked
// to collect, and whether it was collected, not found or failed
// (ADR 0029). It reads the files the collectors leave next to their
// results: the DFIR-ORC outcome and GetThis statistics, uac.log, and
// Velociraptor's collection_context.json.
package collreport

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/text/encoding/unicode"
	"golang.org/x/text/transform"
)

// Status of one item of the report.
const (
	Collected   = "collected"   // ran and brought back data
	Partial     = "partial"     // ran, but part of it was not collected
	NotFound    = "not_found"   // ran without error, nothing matched
	Failed      = "failed"      // error, or non-zero exit code
	Interrupted = "interrupted" // started but never finished (timeout, killed)
	Skipped     = "skipped"     // not applicable to the system
	Unknown     = "unknown"     // result not readable (protected archive...)
)

// Report is the collection report of one collection.
type Report struct {
	Format string   `json:"format"`
	Tool   string   `json:"tool,omitempty"` // tool version when known
	Start  string   `json:"start,omitempty"`
	End    string   `json:"end,omitempty"`
	Totals []Total  `json:"totals"`
	Groups []Group  `json:"groups"`
	Notes  []string `json:"notes"`
	// Sources lists the files the report was built from, relative to the
	// collection root.
	Sources []string `json:"sources"`
}

// Total counts the items of one kind by status.
type Total struct {
	Label  string         `json:"label"`
	Counts map[string]int `json:"counts"`
}

// Group gathers items: a DFIR-ORC archive, a UAC category...
type Group struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Start  string `json:"start,omitempty"`
	End    string `json:"end,omitempty"`
	Items  []Item `json:"items"`
}

// Item is one command, artifact or search rule.
type Item struct {
	Name     string   `json:"name"`
	Tool     string   `json:"tool,omitempty"`
	Status   string   `json:"status"`
	Detail   string   `json:"detail,omitempty"`
	ExitCode string   `json:"exit_code,omitempty"`
	Seconds  *float64 `json:"seconds,omitempty"`
	Files    *int64   `json:"files,omitempty"`
	Rows     *int64   `json:"rows,omitempty"`
	Messages []string `json:"messages,omitempty"`
	Children []Item   `json:"children,omitempty"`
}

// Build reads the collection extracted under dir. protected lists the
// archives left aside at import (relative paths), whose content cannot be
// read. It returns nil when the format has no report.
func Build(dir, format string, protected []string) (*Report, error) {
	switch format {
	case "orc":
		return buildORC(dir, protected)
	case "uac":
		return buildUAC(dir)
	case "velociraptor":
		return buildVelociraptor(dir)
	}
	return nil, nil
}

const (
	maxMessages   = 20
	maxMessageLen = 400
)

func addMessage(it *Item, msg string) {
	if len(it.Messages) >= maxMessages {
		return
	}
	msg = strings.TrimSpace(msg)
	if len(msg) > maxMessageLen {
		msg = msg[:maxMessageLen] + "…"
	}
	it.Messages = append(it.Messages, msg)
}

func tally(label string, items []Item) Total {
	t := Total{Label: label, Counts: map[string]int{}}
	for _, it := range items {
		t.Counts[it.Status]++
	}
	return t
}

// worst returns the status of a group from those of its items.
func worst(items []Item) string {
	rank := map[string]int{Collected: 0, Skipped: 0, NotFound: 1, Unknown: 2, Partial: 3, Interrupted: 4, Failed: 5}
	out, best := Collected, -1
	all := map[string]bool{}
	for _, it := range items {
		all[it.Status] = true
		if r := rank[it.Status]; r > best {
			best, out = r, it.Status
		}
	}
	if len(items) == 0 {
		return Unknown
	}
	switch {
	case out == NotFound && all[Collected]:
		return Partial
	case out == Collected && len(all) == 1 && all[Skipped]:
		return Skipped
	}
	return out
}

// readText reads a text file of at most limit bytes, UTF-16 (with BOM) or UTF-8.
func readText(path string, limit int64) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	return decodeText(f, limit)
}

// readTextIn reads rel under root without ever leaving it: names taken
// from the collection itself (the DFIR-ORC outcome) cannot reach other
// files of the server through "..", absolute paths or symbolic links.
func readTextIn(root, rel string, limit int64) (string, error) {
	r, err := os.OpenRoot(root)
	if err != nil {
		return "", err
	}
	defer r.Close()
	f, err := r.Open(filepath.FromSlash(rel))
	if err != nil {
		return "", err
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return "", os.ErrNotExist
	}
	return decodeText(f, limit)
}

func decodeText(f *os.File, limit int64) (string, error) {
	head := make([]byte, 2)
	n, _ := io.ReadFull(f, head)
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	var r io.Reader = io.LimitReader(f, limit)
	if n == 2 && (head[0] == 0xFF && head[1] == 0xFE || head[0] == 0xFE && head[1] == 0xFF) {
		r = transform.NewReader(r, unicode.UTF16(unicode.LittleEndian, unicode.UseBOM).NewDecoder())
	} else {
		r = transform.NewReader(r, unicode.UTF8BOM.NewDecoder())
	}
	b, err := io.ReadAll(r)
	return string(b), err
}

// lines splits text, tolerating CRLF and very long lines.
func lines(s string) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader([]byte(s)))
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		out = append(out, strings.TrimRight(sc.Text(), "\r"))
	}
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func i64(v int64) *int64 { return &v }
