package analysis

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/alexmullins/zip"

	"github.com/hbriffaux/dfir-orc/backend/internal/execx"
	"github.com/hbriffaux/dfir-orc/backend/internal/orc"
	"github.com/hbriffaux/dfir-orc/backend/internal/sealing"
)

const (
	FormatVelociraptor = "velociraptor"
	FormatORC          = "orc"
	FormatGeneric      = "generic"
)

var reORCArchive = regexp.MustCompile(`(?i)^ORC_([^_]+)_(.+)_([A-Za-z0-9]+)\.7z$`)
var reORCCapsule = regexp.MustCompile(`(?i)^Capsule#([^#]+)#([^#]+)#.*\.txt$`)

// extractStats accumulates what extraction had to work around.
type extractStats struct {
	SkippedDirLinks []string
	Renamed         []string
	Protected       []string // paths relative to the files directory
}

// record stores the workarounds in the collection metadata (shown in the UI).
func (st *extractStats) record(meta map[string]any) {
	if n := len(st.SkippedDirLinks); n > 0 {
		meta["skipped_dir_links"] = n
		sample := st.SkippedDirLinks
		if len(sample) > 50 {
			sample = sample[:50]
		}
		meta["skipped_dir_links_paths"] = sample
	}
	if len(st.Renamed) > 0 {
		meta["renamed_conflicts"] = st.Renamed
	}
	if len(st.Protected) > 0 {
		meta["protected_archives"] = st.Protected
	}
}

func (st *extractStats) add(r *ZipReport) {
	if st == nil || r == nil {
		return
	}
	st.SkippedDirLinks = append(st.SkippedDirLinks, r.SkippedDirLinks...)
	st.Renamed = append(st.Renamed, r.Renamed...)
}

// extract unpacks an archive. Zip files (including Velociraptor's AES
// containers) are handled in Go so that file/directory clashes can be
// resolved entry by entry; other formats (7z from DFIR-ORC...) and zips
// using an encryption the Go reader lacks go through 7-Zip.
func extract(ctx context.Context, archivePath, dest, password string, st *extractStats) error {
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return err
	}
	rep, err := extractZip(ctx, archivePath, dest, password)
	switch {
	case err == nil:
		st.add(rep)
		return sanitizeTree(dest)
	case errors.Is(err, errNotZip), errors.Is(err, zip.ErrAlgorithm):
		// fall through to 7-Zip
	default:
		return err
	}
	bin, err := orc.SevenZip()
	if err != nil {
		return err
	}
	pw := "-p" + password // an empty -p makes 7z fail instead of prompting
	_, err = execx.Run(ctx, execx.Opts{}, bin, "x", "-y", "-bd", pw, "-o"+dest, archivePath)
	if err != nil {
		return err
	}
	return sanitizeTree(dest)
}

// protectedORCArchive reports whether a nested ORC archive is
// password-protected and 7-Zip rejected the supplied password. DFIR-ORC
// encrypts some containers with their own password (GetThis_Protected.7z,
// GetSamples.7z with the default configuration...): they are set aside so
// the rest of the collection stays usable, and can be unlocked later. The
// outer ORC_<SystemType>_<Computer>_<Keyword>.7z archives hold the whole
// collection: a wrong password there stays an import error.
func protectedORCArchive(name string, err error) bool {
	if err == nil || reORCArchive.MatchString(name) {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "wrong password") ||
		strings.Contains(msg, "password is incorrect") ||
		strings.Contains(msg, "can not open encrypted archive")
}

// sanitizeTree removes symlinks and anything else that is not a regular
// file or directory from extracted content.
func sanitizeTree(root string) error {
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && !d.Type().IsRegular() {
			return os.Remove(p)
		}
		return nil
	})
}

type detected struct {
	Format   string
	Hostname string
	OS       string
	Meta     map[string]any
}

// sealedPassword reads metadata.json from a Velociraptor container sealed
// with a certificate and recovers its session password. It returns "" when
// the archive is not sealed.
func sealedPassword(upload string, keys []sealing.Key) (string, string, error) {
	zr, err := zip.OpenReader(upload)
	if err != nil {
		return "", "", nil // not a zip (7z...): not a sealed Velociraptor container
	}
	defer zr.Close()
	for _, f := range zr.File {
		if f.Name != "metadata.json" {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return "", "", nil
		}
		b, err := io.ReadAll(io.LimitReader(rc, 1<<20))
		rc.Close()
		if err != nil || !strings.Contains(string(b), "EncryptedPass") {
			return "", "", nil
		}
		pass, key, err := sealing.SessionPassword(b, keys)
		if err != nil {
			return "", "", fmt.Errorf("collecte scellée par certificat : %w", err)
		}
		return pass, key, nil
	}
	return "", "", nil
}

// unpack extracts an uploaded collection into dir and identifies it.
func unpack(ctx context.Context, upload, dir, password string, keys []sealing.Key) (*detected, error) {
	// Collections sealed with a certificate carry, in metadata.json, the
	// session password (encrypted with that certificate) protecting data.zip.
	pass, sealedWith, err := sealedPassword(upload, keys)
	if err != nil {
		return nil, err
	}
	if pass == "" {
		pass = password
	}
	if kind := memoryKind(upload); kind != "" {
		return importMemoryImage(upload, dir, kind)
	}
	st := &extractStats{}
	if isGzip(upload) || isTar(upload) {
		// UAC output (uac-<host>-<os>-<timestamp>.tar.gz) or another tarball.
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
		if err := extractTar(ctx, upload, dir, st); err != nil {
			return nil, fmt.Errorf("extraction : %w", err)
		}
	} else if err := extract(ctx, upload, dir, pass, st); err != nil {
		return nil, fmt.Errorf("extraction : %w", err)
	}
	// Encrypted containers hold the real collection in data.zip.
	if dz := filepath.Join(dir, "data.zip"); fileExists(dz) {
		if err := extract(ctx, dz, dir, pass, st); err != nil {
			return nil, fmt.Errorf("extraction de data.zip : %w", err)
		}
		_ = os.Remove(dz)
		_ = os.Remove(filepath.Join(dir, "metadata.json"))
	}
	uacMeta := map[string]any{}
	if err := unwrapUAC(ctx, dir, st, uacMeta); err != nil {
		return nil, err
	}
	if isUAC(dir) {
		// Checked before the DFIR-ORC pass, which would unpack every .7z
		// collected from the system.
		det := detectUAC(dir, upload)
		for k, v := range uacMeta {
			det.Meta[k] = v
		}
		st.record(det.Meta)
		return det, nil
	}
	if isVelociraptor(dir) {
		det := detectVelociraptor(dir)
		if sealedWith != "" {
			det.Meta["sealed_with"] = sealedWith
		}
		st.record(det.Meta)
		return det, nil
	}
	// DFIR-ORC: outer archives ORC_<SystemType>_<Computer>_<Keyword>.7z, each
	// containing nested .7z archives. Unpack them recursively in place.
	det := &detected{Format: FormatGeneric, Meta: map[string]any{}}
	if systemType, hostname, ok := detectORCCapsule(dir); ok {
		det.Format = FormatORC
		det.OS = "windows"
		det.Hostname = hostname
		det.Meta["system_type"] = systemType
	}
	var orcArchives []string
	protected := map[string]bool{}
	for depth := 0; depth < 4; depth++ {
		var nested []string
		_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err == nil && d.Type().IsRegular() && strings.EqualFold(filepath.Ext(p), ".7z") && !protected[p] {
				nested = append(nested, p)
			}
			return nil
		})
		if len(nested) == 0 {
			break
		}
		for _, n := range nested {
			base := filepath.Base(n)
			if m := reORCArchive.FindStringSubmatch(base); m != nil {
				det.Format = FormatORC
				det.OS = "windows"
				det.Hostname = m[2]
				det.Meta["system_type"] = m[1]
				orcArchives = append(orcArchives, base)
			}
			target := strings.TrimSuffix(n, filepath.Ext(n))
			if err := extract(ctx, n, target, password, st); err != nil {
				if protectedORCArchive(base, err) {
					protected[n] = true
					rel, _ := filepath.Rel(dir, n)
					st.Protected = append(st.Protected, filepath.ToSlash(rel))
					_ = os.RemoveAll(target) // discard any partial output from 7-Zip
					continue
				}
				return nil, fmt.Errorf("extraction de %s : %w", base, err)
			}
			_ = os.Remove(n)
		}
	}
	if det.Format == FormatORC && len(orcArchives) > 0 {
		det.Meta["orc_archives"] = orcArchives
	}
	st.record(det.Meta)
	if det.OS == "" && hasEVTX(dir) {
		det.OS = "windows"
	}
	return det, nil
}

func detectORCCapsule(dir string) (systemType, hostname string, ok bool) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", "", false
	}
	for _, entry := range entries {
		if entry.Type().IsRegular() {
			if m := reORCCapsule.FindStringSubmatch(entry.Name()); m != nil {
				return m[1], m[2], true
			}
		}
	}
	return "", "", false
}

func isVelociraptor(dir string) bool {
	return fileExists(filepath.Join(dir, "collection_context.json")) ||
		fileExists(filepath.Join(dir, "client_info.json")) ||
		dirExists(filepath.Join(dir, "results"))
}

func detectVelociraptor(dir string) *detected {
	det := &detected{Format: FormatVelociraptor, Meta: map[string]any{}}
	if b, err := os.ReadFile(filepath.Join(dir, "client_info.json")); err == nil {
		var ci map[string]any
		if json.Unmarshal(b, &ci) == nil {
			det.Hostname = firstString(ci, "Hostname", "hostname", "Fqdn", "fqdn")
			det.OS = normalizeOS(firstString(ci, "OS", "os", "Platform", "system"))
			det.Meta["client_info"] = ci
		}
	}
	if b, err := os.ReadFile(filepath.Join(dir, "collection_context.json")); err == nil {
		var cc map[string]any
		if json.Unmarshal(b, &cc) == nil {
			keep := map[string]any{}
			for _, k := range []string{"artifacts_with_results", "total_collected_rows", "total_uploaded_files",
				"total_uploaded_bytes", "create_time", "active_time", "state", "status"} {
				if v, ok := cc[k]; ok {
					keep[k] = v
				}
			}
			det.Meta["collection"] = keep
		}
	}
	if det.OS == "" && hasEVTX(dir) {
		det.OS = "windows"
	}
	return det
}

func normalizeOS(s string) string {
	s = strings.ToLower(s)
	switch {
	case strings.Contains(s, "windows"):
		return "windows"
	case strings.Contains(s, "darwin"), strings.Contains(s, "mac"):
		return "darwin"
	case strings.Contains(s, "linux"):
		return "linux"
	}
	return s
}

func firstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k].(string); ok && v != "" {
			return v
		}
	}
	return ""
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}

func dirExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

// importMemoryImage makes a bare memory image (not an archive) the content
// of a collection. A hard link avoids copying tens of gigabytes; the upload
// stays in place so the collection can be re-imported.
func importMemoryImage(upload, dir, kind string) (*detected, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	dst := filepath.Join(dir, filepath.Base(upload))
	if err := os.Link(upload, dst); err != nil {
		if err := copyFile(upload, dst); err != nil {
			return nil, fmt.Errorf("copie de l'image mémoire : %w", err)
		}
	}
	meta := map[string]any{"memory_image": filepath.Base(upload), "memory_format": kind}
	if st, err := os.Stat(dst); err == nil {
		meta["memory_size"] = st.Size()
	}
	return &detected{Format: FormatMemory, Meta: meta}, nil
}
