package analysis

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/alexmullins/zip" // AES-capable fork of archive/zip, used by Velociraptor itself

	"github.com/hbriffaux/dfir-orc/backend/internal/active"
	"github.com/hbriffaux/dfir-orc/backend/internal/archive"
)

// ZipReport summarises a zip extraction.
type ZipReport struct {
	Files int
	// Zero-byte entries whose path is also a directory of other entries.
	// Velociraptor stores a symlink to a directory this way (e.g. RHEL's
	// /etc/httpd/modules -> ../../usr/lib64/httpd/modules) and then the
	// files reached through it under the same path.
	SkippedDirLinks []string
	// Non-empty entries clashing with a directory: kept under a new name.
	Renamed []string
}

var errNotZip = errors.New("not a zip archive")

// extractZip extracts a (possibly AES-encrypted) zip archive. Entries are
// written in a way that tolerates Velociraptor's file/directory clashes;
// every other problem (wrong password, corrupt data, I/O error, unsafe
// path) is fatal.
func extractZip(ctx context.Context, src, dest, password string) (*ZipReport, error) {
	zr, err := zip.OpenReader(src)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errNotZip, err)
	}
	defer zr.Close()
	// Raw access to the archive, to authenticate AES entries (verifyAES).
	raw, err := os.Open(src)
	if err != nil {
		return nil, err
	}
	defer raw.Close()

	// Normalised entry names and every directory implied by them.
	norm := func(n string) string {
		n = strings.ReplaceAll(n, "\\", "/")
		return strings.TrimPrefix(path.Clean("/"+n), "/")
	}
	dirs := map[string]bool{}
	for _, f := range zr.File {
		n := norm(f.Name)
		if strings.HasSuffix(f.Name, "/") {
			dirs[n] = true
		}
		for d := path.Dir(n); d != "." && d != "/" && d != ""; d = path.Dir(d) {
			dirs[d] = true
		}
	}

	rep := &ZipReport{}
	for i, f := range zr.File {
		if i%200 == 0 && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		name := norm(f.Name)
		if name == "" || strings.HasSuffix(f.Name, "/") || f.FileInfo().IsDir() {
			if name != "" {
				if p, err := archive.SafeJoin(dest, name); err == nil {
					if err := os.MkdirAll(p, 0o755); err != nil {
						return nil, err
					}
				}
			}
			continue
		}
		if f.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if dirs[name] {
			if f.UncompressedSize64 == 0 {
				rep.SkippedDirLinks = append(rep.SkippedDirLinks, name)
				continue
			}
			rep.Renamed = append(rep.Renamed, name)
			name += ".__fichier"
		}
		target, err := archive.SafeJoin(dest, name)
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return nil, fmt.Errorf("%s : %w", name, err)
		}
		if f.IsEncrypted() {
			if password == "" {
				return nil, fmt.Errorf("%s : archive chiffrée, mot de passe requis", f.Name)
			}
			if err := verifyAES(ctx, raw, f, password); err != nil {
				return nil, fmt.Errorf("%s : %w", f.Name, err)
			}
			// Already authenticated: the library's default would buffer the
			// whole entry in memory (OOM on a multi-GB memory image).
			f.SetPassword(password)
			f.DeferAuth = true
		}
		if err := writeEntry(ctx, f, target); err != nil {
			return nil, fmt.Errorf("%s : %w", f.Name, err)
		}
		rep.Files++
	}
	sort.Strings(rep.SkippedDirLinks)
	return rep, nil
}

func writeEntry(ctx context.Context, f *zip.File, target string) error {
	rc, err := f.Open()
	if err != nil {
		return err
	}
	defer rc.Close()
	out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	// Reading to EOF also verifies the CRC / AES authentication code.
	if _, err := io.Copy(out, active.Reader(ctx, rc)); err != nil {
		out.Close()
		os.Remove(target)
		if strings.Contains(err.Error(), "authentication") || strings.Contains(err.Error(), "password") {
			return fmt.Errorf("mot de passe incorrect ou données altérées (%v)", err)
		}
		return err
	}
	return out.Close()
}
