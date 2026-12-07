package analysis

import (
	"bufio"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/text/encoding/unicode"
	"golang.org/x/text/transform"
)

const (
	maxRowsPerFile  = 250_000
	maxRowsTotal    = 3_000_000
	maxMessageChars = 400
)

// Preferred timestamp columns, most meaningful first.
var tsKeys = []string{
	"EventTime", "TimeCreated", "Timestamp", "Time", "EventTimestamp", "StartTime", "CreateTime", "CreationTime",
	"LastRunTime", "LastWriteTime", "LastModified", "Mtime", "Modified", "LastModificationDate", "CreationDate",
	"FileNameLastModificationDate", "Btime", "Created", "Ctime", "LastAccessDate", "Atime", "LastAccessed",
	"InstallDate", "LastLogin", "Date",
}

var tsKeyIndex = func() map[string]int {
	m := map[string]int{}
	for i, k := range tsKeys {
		m[strings.ToLower(k)] = i
	}
	return m
}()

var timeLayouts = []string{
	time.RFC3339Nano, "2006-01-02T15:04:05.999999999", "2006-01-02 15:04:05.999999999Z07:00",
	"2006-01-02 15:04:05.999999999", "2006-01-02 15:04:05.999 MST", "2006/01/02 15:04:05.999",
	"01/02/2006 15:04:05", "2006-01-02",
}

func parseTime(v any, numericAllowed bool) (time.Time, bool) {
	var t time.Time
	switch x := v.(type) {
	case string:
		s := strings.TrimSpace(x)
		if len(s) < 8 || len(s) > 40 {
			return t, false
		}
		for _, l := range timeLayouts {
			if tt, err := time.Parse(l, s); err == nil {
				t = tt
				break
			}
		}
		if t.IsZero() {
			return t, false
		}
	case float64:
		if !numericAllowed || x <= 0 || math.IsInf(x, 0) {
			return t, false
		}
		switch {
		case x > 1e17: // nanoseconds
			t = time.Unix(0, int64(x))
		case x > 1e14: // microseconds
			t = time.UnixMicro(int64(x))
		case x > 1e11: // milliseconds
			t = time.UnixMilli(int64(x))
		default:
			t = time.Unix(int64(x), 0)
		}
	default:
		return t, false
	}
	if y := t.Year(); y < 1980 || y > 2100 {
		return time.Time{}, false
	}
	return t.UTC(), true
}

// pickTimestamp returns the most relevant timestamp of a row and its key.
func pickTimestamp(row map[string]any) (*time.Time, string) {
	best, bestKey := -1, ""
	var bestT time.Time
	for k, v := range row {
		lk := strings.ToLower(k)
		rank, known := tsKeyIndex[lk]
		if !known {
			if !strings.Contains(lk, "time") && !strings.Contains(lk, "date") {
				continue
			}
			rank = len(tsKeys) + 1
		}
		if best != -1 && rank >= best {
			continue
		}
		if t, ok := parseTime(v, true); ok {
			best, bestKey, bestT = rank, k, t
		}
	}
	if best == -1 {
		return nil, ""
	}
	return &bestT, bestKey
}

func summarize(row map[string]any, skip string) string {
	keys := make([]string, 0, len(row))
	for k := range row {
		if k != skip && !strings.HasPrefix(k, "_") {
			keys = append(keys, k)
		}
	}
	sort.SliceStable(keys, func(i, j int) bool { return keyWeight(keys[i]) < keyWeight(keys[j]) })
	var b strings.Builder
	n := 0
	for _, k := range keys {
		var s string
		switch v := row[k].(type) {
		case string:
			s = v
		case float64, bool:
			s = fmt.Sprint(v)
		default:
			continue
		}
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if len(s) > 160 {
			s = clip(s, 160) + "…"
		}
		if b.Len() > 0 {
			b.WriteString(" | ")
		}
		b.WriteString(k + ": " + s)
		n++
		if n >= 8 || b.Len() > maxMessageChars {
			break
		}
	}
	return strings.ToValidUTF8(b.String(), "?")
}

// Fields that usually carry the meaning of a row come first.
func keyWeight(k string) int {
	lk := strings.ToLower(k)
	for i, w := range []string{"name", "path", "fullpath", "filename", "commandline", "cmdline", "exe", "image",
		"user", "username", "eventid", "channel", "message", "description", "url", "key", "value", "pid", "hash"} {
		if lk == w {
			return i
		}
	}
	for _, w := range []string{"path", "name", "command", "user", "url"} {
		if strings.Contains(lk, w) {
			return 30
		}
	}
	return 100
}

type eventSink interface {
	add(ts *time.Time, artifact, message string, data []byte) error
	full() bool
}

// timelineVelociraptor indexes every result set of a Velociraptor collection.
func timelineVelociraptor(ctx context.Context, dir string, sink eventSink, log io.Writer) (map[string]int, error) {
	stats := map[string]int{}
	resDir := filepath.Join(dir, "results")
	entries, err := os.ReadDir(resDir)
	if err != nil {
		return stats, nil
	}
	for _, e := range entries {
		if ctx.Err() != nil {
			return stats, ctx.Err()
		}
		name := e.Name()
		ext := strings.ToLower(filepath.Ext(name))
		if e.IsDir() || (ext != ".json" && ext != ".csv") {
			continue
		}
		artifact, err := url.PathUnescape(strings.TrimSuffix(name, filepath.Ext(name)))
		if err != nil {
			artifact = strings.TrimSuffix(name, filepath.Ext(name))
		}
		path := filepath.Join(resDir, name)
		var n int
		if ext == ".json" {
			n, err = indexJSONL(ctx, path, artifact, sink)
		} else {
			n, err = indexCSV(ctx, path, artifact, sink)
		}
		if err != nil {
			fmt.Fprintf(log, "%s : %v\n", name, err)
		}
		stats[artifact] = n
		if sink.full() {
			fmt.Fprintf(log, "limite de %d événements atteinte\n", maxRowsTotal)
			break
		}
	}
	return stats, nil
}

// timelineFiles indexes the CSV outputs of a DFIR-ORC (or generic) collection.
func timelineFiles(ctx context.Context, dir string, sink eventSink, log io.Writer) (map[string]int, error) {
	return timelineCSV(ctx, dir, nil, sink, log)
}

// timelineCSV indexes every CSV under dir, except in the skipped top-level
// directories.
func timelineCSV(ctx context.Context, dir string, skip map[string]bool, sink eventSink, log io.Writer) (map[string]int, error) {
	stats := map[string]int{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() && skip[d.Name()] && filepath.Dir(p) == dir {
			return fs.SkipDir
		}
		if err != nil || d.IsDir() || ctx.Err() != nil {
			return ctx.Err()
		}
		if !strings.EqualFold(filepath.Ext(p), ".csv") {
			return nil
		}
		rel, _ := filepath.Rel(dir, p)
		artifact := filepath.ToSlash(rel)
		n, err := indexCSV(ctx, p, artifact, sink)
		if err != nil {
			fmt.Fprintf(log, "%s : %v\n", rel, err)
		}
		stats[artifact] = n
		if sink.full() {
			fmt.Fprintf(log, "limite de %d événements atteinte\n", maxRowsTotal)
			return fs.SkipAll
		}
		return nil
	})
	return stats, err
}

func indexJSONL(ctx context.Context, path, artifact string, sink eventSink) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 64<<20)
	n := 0
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var row map[string]any
		if err := json.Unmarshal(line, &row); err != nil {
			continue
		}
		ts, key := pickTimestamp(row)
		if err := sink.add(ts, artifact, summarize(row, key), append([]byte(nil), line...)); err != nil {
			return n, err
		}
		n++
		if n >= maxRowsPerFile || sink.full() || (n%10000 == 0 && ctx.Err() != nil) {
			break
		}
	}
	return n, sc.Err()
}

// csvReader handles UTF-8 (with or without BOM) and UTF-16 (ORC) files.
func csvReader(f *os.File) (*csv.Reader, error) {
	head := make([]byte, 2)
	nr, _ := io.ReadFull(f, head)
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	var r io.Reader = f
	if nr == 2 && (head[0] == 0xFF && head[1] == 0xFE || head[0] == 0xFE && head[1] == 0xFF) {
		r = transform.NewReader(f, unicode.UTF16(unicode.LittleEndian, unicode.UseBOM).NewDecoder())
	} else {
		r = transform.NewReader(f, unicode.UTF8BOM.NewDecoder())
	}
	cr := csv.NewReader(bufio.NewReaderSize(r, 1<<20))
	cr.LazyQuotes = true
	cr.FieldsPerRecord = -1
	cr.ReuseRecord = true
	return cr, nil
}

func indexCSV(ctx context.Context, path, artifact string, sink eventSink) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	cr, err := csvReader(f)
	if err != nil {
		return 0, err
	}
	header, err := cr.Read()
	if err != nil {
		if err == io.EOF {
			return 0, nil
		}
		return 0, err
	}
	header = append([]string(nil), header...)
	n := 0
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			continue
		}
		row := make(map[string]any, len(header))
		for i, h := range header {
			if i < len(rec) && rec[i] != "" {
				row[h] = rec[i]
			}
		}
		ts, key := pickTimestamp(row)
		data, _ := json.Marshal(row)
		if err := sink.add(ts, artifact, summarize(row, key), data); err != nil {
			return n, err
		}
		n++
		if n >= maxRowsPerFile || sink.full() || (n%10000 == 0 && ctx.Err() != nil) {
			break
		}
	}
	return n, nil
}
