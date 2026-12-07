// Package logfiles holds what the text-log engines (web server logs, Linux
// system logs) share: transparent .gz reading, line sanitising and removal
// of identical copies of a log collected under several paths.
package logfiles

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"io/fs"
	"os"
	"sort"
	"strings"
)

// Open opens a log file, decompressing rotated .gz files on the fly.
func Open(path string) (io.ReadCloser, error) {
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

// Lines streams the non-empty lines of a log file with their 1-based line
// number. Lines are made storable: NUL bytes (PostgreSQL text cannot hold
// them, seen in real logs) are removed and invalid UTF-8 replaced.
func Lines(ctx context.Context, path string, fn func(n int, line string) error) error {
	rc, err := Open(path)
	if err != nil {
		return err
	}
	defer rc.Close()
	sc := bufio.NewScanner(rc)
	sc.Buffer(make([]byte, 256<<10), 4<<20)
	n := 0
	for sc.Scan() {
		n++
		if n%5000 == 0 && ctx.Err() != nil {
			return ctx.Err()
		}
		line := strings.ToValidUTF8(strings.ReplaceAll(strings.TrimRight(sc.Text(), "\r"), "\x00", ""), "?")
		if strings.TrimSpace(line) == "" {
			continue
		}
		if err := fn(n, line); err != nil {
			return err
		}
	}
	return sc.Err()
}

// Duplicate reports a log file skipped because an identical copy exists.
type Duplicate struct {
	Rel, SameAs string
}

// Dedupe drops files whose content is identical to another one. Collectors
// often store the same log under several paths: on RHEL, /etc/httpd/logs is
// a symlink to /var/log/httpd and both are collected. The copy under
// /var/log is kept. path and rel return the absolute and the
// collection-relative path of a file. Kept files are sorted by rel.
func Dedupe[T any](files []T, path, rel func(T) string) ([]T, []Duplicate, error) {
	var dups []Duplicate
	sort.SliceStable(files, func(i, j int) bool { return pathRank(rel(files[i])) < pathRank(rel(files[j])) })
	// Only files of equal size can be identical: hash those alone.
	bySize := map[int64][]int{}
	for i, f := range files {
		st, err := os.Stat(path(f))
		if err != nil {
			return nil, nil, err
		}
		bySize[st.Size()] = append(bySize[st.Size()], i)
	}
	drop := map[int]bool{}
	for _, idx := range bySize {
		if len(idx) < 2 {
			continue
		}
		seen := map[string]int{}
		for _, i := range idx {
			h, err := fileHash(path(files[i]))
			if err != nil {
				return nil, nil, err
			}
			if first, dup := seen[h]; dup {
				drop[i] = true
				dups = append(dups, Duplicate{Rel: rel(files[i]), SameAs: rel(files[first])})
				continue
			}
			seen[h] = i
		}
	}
	var out []T
	for i, f := range files {
		if !drop[i] {
			out = append(out, f)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return rel(out[i]) < rel(out[j]) })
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

// RuleFile is a Sigma rule file embedded in the binary.
type RuleFile struct {
	Name string
	Data []byte
}

// EmbeddedRules lists the rules/*.yml files of an embedded file system,
// named "plateforme/<file>".
func EmbeddedRules(fsys fs.FS) []RuleFile {
	names, _ := fs.Glob(fsys, "rules/*.yml")
	sort.Strings(names)
	var out []RuleFile
	for _, n := range names {
		b, _ := fs.ReadFile(fsys, n)
		out = append(out, RuleFile{Name: "plateforme/" + strings.TrimPrefix(n, "rules/"), Data: b})
	}
	return out
}

// RulesVersion fingerprints a set of embedded rules.
func RulesVersion(files []RuleFile) string {
	h := sha256.New()
	for _, r := range files {
		h.Write([]byte(r.Name))
		h.Write(r.Data)
	}
	return hex.EncodeToString(h.Sum(nil))[:12]
}
