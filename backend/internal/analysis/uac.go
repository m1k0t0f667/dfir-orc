package analysis

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/hbriffaux/dfir-orc/backend/internal/active"
)

// UAC collections (ADR 0017): uac-<hostname>-<os>-<timestamp>.tar.gz (or .zip)
// holding [root]/… (copied files), live_response/, bodyfile/bodyfile.txt,
// hash_executables/ and uac.log.

const FormatUAC = "uac"

var (
	reUACArchive = regexp.MustCompile(`(?i)^uac-(.+)-(aix|esxi|freebsd|linux|macos|netbsd|netscaler|openbsd|solaris)-(\d{14})\.(tar\.gz|tgz|tar|zip)$`)
	reUACLogKV   = regexp.MustCompile(`\b(Hostname|Operating system|UAC version|System architecture): (.*)$`)
)

// isGzip reports whether a file starts with the gzip magic number.
func isGzip(p string) bool {
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	var b [2]byte
	_, err = io.ReadFull(f, b[:])
	return err == nil && b[0] == 0x1f && b[1] == 0x8b
}

// isTar reports whether a file is an uncompressed tar (ustar magic at 257).
func isTar(p string) bool {
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	b := make([]byte, 262)
	_, err = io.ReadFull(f, b)
	return err == nil && bytes.HasPrefix(b[257:], []byte("ustar"))
}

// extractTar unpacks a tar or tar.gz collection. Unlike the source installer,
// a bad entry does not abort the import: evidence archives may carry odd
// paths. Entries escaping dest, links and special files are skipped; a file
// that clashes with a directory is renamed.
func extractTar(ctx context.Context, archivePath, dest string, st *extractStats) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()
	var r io.Reader = bufio.NewReaderSize(f, 1<<20)
	if isGzip(archivePath) {
		gz, err := gzip.NewReader(r)
		if err != nil {
			return err
		}
		defer gz.Close()
		r = gz
	}
	tr := tar.NewReader(r)
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("archive tar : %w", err)
		}
		name := path.Clean("/" + strings.TrimPrefix(h.Name, "./"))[1:]
		if name == "" || name == "." {
			continue
		}
		target := filepath.Join(dest, filepath.FromSlash(name))
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				st.Renamed = append(st.Renamed, name+" (répertoire ignoré : "+err.Error()+")")
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				st.Renamed = append(st.Renamed, name+" (ignoré : "+err.Error()+")")
				continue
			}
			if fi, err := os.Stat(target); err == nil && fi.IsDir() {
				target += "_fichier"
				st.Renamed = append(st.Renamed, name+" → "+filepath.Base(target))
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
			if err != nil {
				st.Renamed = append(st.Renamed, name+" (ignoré : "+err.Error()+")")
				continue
			}
			_, err = io.Copy(out, active.Reader(ctx, tr))
			if cerr := out.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return fmt.Errorf("%s : %w", name, err)
			}
			if !h.ModTime.IsZero() {
				_ = os.Chtimes(target, h.ModTime, h.ModTime)
			}
		case tar.TypeSymlink, tar.TypeLink:
			st.SkippedDirLinks = append(st.SkippedDirLinks, name)
		}
	}
}

// isUAC reports whether an extracted tree is a UAC collection.
func isUAC(dir string) bool {
	return fileExists(filepath.Join(dir, "uac.log")) &&
		(dirExists(filepath.Join(dir, "[root]")) || dirExists(filepath.Join(dir, "live_response")) || dirExists(filepath.Join(dir, "bodyfile")))
}

// unwrapUAC handles an upload that holds the UAC output rather than being it:
// a zip with uac-….tar.gz and its .log. The inner archive is unpacked in
// place; the acquisition log is kept in the metadata.
func unwrapUAC(ctx context.Context, dir string, st *extractStats, meta map[string]any) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var inner string
	for _, e := range entries {
		if e.Type().IsRegular() && reUACArchive.MatchString(e.Name()) && !strings.HasSuffix(strings.ToLower(e.Name()), ".zip") {
			if inner != "" {
				return nil // several collections: leave as is
			}
			inner = e.Name()
		}
	}
	if inner == "" {
		return nil
	}
	p := filepath.Join(dir, inner)
	if err := extractTar(ctx, p, dir, st); err != nil {
		return fmt.Errorf("extraction de %s : %w", inner, err)
	}
	_ = os.Remove(p)
	meta["uac_archive"] = inner
	logName := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(inner, ".gz"), ".tgz"), ".tar") + ".log"
	if b, err := os.ReadFile(filepath.Join(dir, logName)); err == nil {
		meta["uac_acquisition"] = parseAcquisitionLog(string(b))
	}
	return nil
}

// parseAcquisitionLog keeps the "Key: value" lines of UAC's acquisition log
// (case information, system, dates, hashes of the output file).
func parseAcquisitionLog(s string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(s, "\n") {
		k, v, ok := strings.Cut(line, ": ")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if ok && k != "" && v != "" && len(k) < 40 && !strings.HasPrefix(k, "[") {
			out[k] = v
		}
	}
	return out
}

// detectUAC reads hostname and OS from uac.log, falling back on the archive name.
func detectUAC(dir, uploadName string) *detected {
	det := &detected{Format: FormatUAC, Meta: map[string]any{}}
	info := map[string]string{}
	if f, err := os.Open(filepath.Join(dir, "uac.log")); err == nil {
		sc := bufio.NewScanner(io.LimitReader(f, 4<<20))
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			if m := reUACLogKV.FindStringSubmatch(sc.Text()); m != nil {
				if _, seen := info[m[1]]; !seen {
					info[m[1]] = strings.TrimSpace(m[2])
				}
			}
		}
		f.Close()
	}
	det.Hostname, det.OS = info["Hostname"], info["Operating system"]
	if m := reUACArchive.FindStringSubmatch(filepath.Base(uploadName)); m != nil {
		if det.Hostname == "" {
			det.Hostname = m[1]
		}
		if det.OS == "" {
			det.OS = strings.ToLower(m[2])
		}
	}
	if det.OS == "macos" {
		det.OS = "darwin"
	}
	if len(info) > 0 {
		det.Meta["uac"] = info
	}
	return det
}

// ------------------------------------------------------------------ timeline

// timelineUAC indexes the CSV outputs of UAC, the hashes of executables (so that the
// IOC engine finds known-bad hashes) and the bodyfile (one event per file,
// at its modification time). The bodyfile comes last: it is by far the
// largest and must not crowd out the rest under the event cap.
func timelineUAC(ctx context.Context, dir string, sink eventSink, log io.Writer) (map[string]int, error) {
	// [root] holds files copied from the system, not collector output.
	stats, err := timelineCSV(ctx, dir, map[string]bool{"[root]": true}, sink, log)
	if err != nil {
		return stats, err
	}
	hashes, _ := filepath.Glob(filepath.Join(dir, "hash_executables", "*"))
	for _, p := range hashes {
		algo := strings.TrimPrefix(filepath.Ext(p), ".")
		if algo != "md5" && algo != "sha1" && algo != "sha256" {
			continue
		}
		n, err := indexHashList(ctx, p, algo, sink)
		if err != nil {
			fmt.Fprintf(log, "%s : %v\n", filepath.Base(p), err)
		}
		stats["UAC.HashExecutables"] += n
	}
	if bf := filepath.Join(dir, "bodyfile", "bodyfile.txt"); fileExists(bf) && !sink.full() {
		n, bad, err := indexBodyfile(ctx, bf, sink)
		if err != nil {
			fmt.Fprintf(log, "bodyfile : %v\n", err)
		}
		if bad > 0 {
			fmt.Fprintf(log, "bodyfile : %d lignes illisibles ignorées\n", bad)
		}
		stats["UAC.Bodyfile"] = n
	}
	if sink.full() {
		fmt.Fprintf(log, "limite de %d événements atteinte\n", maxRowsTotal)
	}
	return stats, nil
}

// reBSDHash: "MD5 (/bin/ls) = d41d8cd98f00b204e9800998ecf8427e".
var reBSDHash = regexp.MustCompile(`^[A-Z0-9-]+ \((.*)\) = ([0-9a-fA-F]+)$`)

// parseHashLine reads "hash  path" (GNU) or "ALGO (path) = hash" (BSD).
func parseHashLine(line string) (hash, file string, ok bool) {
	if m := reBSDHash.FindStringSubmatch(line); m != nil {
		return strings.ToLower(m[2]), m[1], true
	}
	h, f, found := strings.Cut(line, " ")
	if !found || !reHex.MatchString(strings.ToLower(h)) {
		return "", "", false
	}
	f = strings.TrimLeft(f, " *")
	if f == "" {
		return "", "", false
	}
	return strings.ToLower(h), f, true
}

func indexHashList(ctx context.Context, p, algo string, sink eventSink) (int, error) {
	f, err := os.Open(p)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	n := 0
	for sc.Scan() {
		if n%10000 == 0 && ctx.Err() != nil {
			return n, ctx.Err()
		}
		hash, file, ok := parseHashLine(strings.TrimSpace(sc.Text()))
		if !ok {
			continue
		}
		data, _ := json.Marshal(map[string]string{"path": file, algo: hash})
		if err := sink.add(nil, "UAC.HashExecutables", algo+" "+hash+" "+file, data); err != nil {
			return n, err
		}
		n++
		if sink.full() {
			break
		}
	}
	return n, sc.Err()
}

// bodyEntry is a line of a TSK 3.x bodyfile:
// MD5|name|inode|mode_as_string|UID|GID|size|atime|mtime|ctime|crtime
type bodyEntry struct {
	MD5, Name, Inode, Mode, UID, GID string
	Size                             int64
	Times                            [4]int64 // atime, mtime, ctime, crtime (epoch seconds, 0 = unknown)
}

var errBodyLine = errors.New("ligne de bodyfile invalide")

func parseBodyLine(line string) (bodyEntry, error) {
	var e bodyEntry
	f := strings.Split(line, "|")
	if len(f) < 11 {
		return e, errBodyLine
	}
	// The name may itself contain "|": the 9 other fields are fixed.
	n := len(f)
	e.MD5 = f[0]
	e.Name = strings.Join(f[1:n-9], "|")
	e.Inode, e.Mode, e.UID, e.GID = f[n-9], f[n-8], f[n-7], f[n-6]
	var err error
	if e.Size, err = strconv.ParseInt(f[n-5], 10, 64); err != nil {
		return e, errBodyLine
	}
	for i := 0; i < 4; i++ {
		v, err := strconv.ParseFloat(f[n-4+i], 64)
		if err != nil {
			return e, errBodyLine
		}
		e.Times[i] = int64(v)
	}
	if e.Name == "" {
		return e, errBodyLine
	}
	return e, nil
}

func epoch(s int64) any {
	if s <= 0 {
		return nil
	}
	return time.Unix(s, 0).UTC().Format(time.RFC3339)
}

func indexBodyfile(ctx context.Context, p string, sink eventSink) (n, bad int, err error) {
	f, err := os.Open(p)
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		if n%10000 == 0 && ctx.Err() != nil {
			return n, bad, ctx.Err()
		}
		line := sc.Text()
		if line == "" {
			continue
		}
		e, perr := parseBodyLine(line)
		if perr != nil {
			bad++
			continue
		}
		var ts *time.Time
		// Modification time first; otherwise the first known one.
		for _, i := range []int{1, 2, 0, 3} {
			if e.Times[i] > 0 {
				t := time.Unix(e.Times[i], 0).UTC()
				ts = &t
				break
			}
		}
		md5 := e.MD5
		if strings.Trim(md5, "0") == "" {
			md5 = "" // not computed by the stat collector
		}
		data, _ := json.Marshal(map[string]any{
			"path": e.Name, "mode": e.Mode, "uid": e.UID, "gid": e.GID, "size": e.Size, "inode": e.Inode,
			"md5": md5, "atime": epoch(e.Times[0]), "mtime": epoch(e.Times[1]),
			"ctime": epoch(e.Times[2]), "btime": epoch(e.Times[3]),
		})
		msg := fmt.Sprintf("%s %s (%d octets, uid %s)", e.Mode, e.Name, e.Size, e.UID)
		if err := sink.add(ts, "UAC.Bodyfile", msg, data); err != nil {
			return n, bad, err
		}
		n++
		if sink.full() {
			break
		}
	}
	return n, bad, sc.Err()
}
