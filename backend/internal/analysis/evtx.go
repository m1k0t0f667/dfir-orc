package analysis

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// DFIR-ORC GetThis keeps the original filename inside a collision-proof
// .data name. The payload is still an EVTX file and can be presented to
// Hayabusa and Chainsaw under its embedded name.
var reORCEVTX = regexp.MustCompile(`(?i)^[0-9a-f]{16}_[0-9a-f]+_[0-9a-f]+_[0-9]+_(.+\.evtx)_\{[0-9a-f-]{36}\}\.data$`)

func evtxName(path string) (string, bool) {
	base := filepath.Base(path)
	if strings.EqualFold(filepath.Ext(base), ".evtx") {
		return base, true
	}
	m := reORCEVTX.FindStringSubmatch(base)
	if m == nil {
		return "", false
	}
	return m[1], true
}

func hasEVTX(dir string) bool {
	found := false
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if found || err != nil {
			return fs.SkipAll
		}
		if d.Type().IsRegular() {
			_, found = evtxName(p)
			if found {
				return fs.SkipAll
			}
		}
		return nil
	})
	return found
}

// prepareEVTXView creates an engine-only directory of hard links named with
// an .evtx suffix. It leaves the extracted evidence tree untouched and falls
// back to a copy only when the filesystem cannot create a hard link.
func prepareEVTXView(src, dest string) (int, error) {
	if err := os.MkdirAll(dest, 0o750); err != nil {
		return 0, err
	}
	count := 0
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.Type().IsRegular() {
			return nil
		}
		name, ok := evtxName(p)
		if !ok {
			return nil
		}
		count++
		target := filepath.Join(dest, fmt.Sprintf("%06d_%s", count, name))
		if err := os.Link(p, target); err == nil {
			return nil
		}
		return copyFile(p, target)
	})
	return count, err
}

func copyFile(src, dest string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}
