package analysis

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/hbriffaux/dfir-orc/backend/internal/active"
)

// UnlockPasswordFile holds, for the duration of one unlock job, the password
// of the protected archives (ADR 0014). It sits next to the upload, mode
// 0600, and is removed as soon as the job reads it: the password is never
// stored in the database nor in the job payload.
const UnlockPasswordFile = ".unlock-password"

// UnlockPayload asks for the extraction of the password-protected archives
// that ingestion had to leave aside (GetThis_Protected.7z, GetSamples.7z...).
type UnlockPayload struct {
	CollectionID int64  `json:"collection_id"`
	UserID       *int64 `json:"user_id,omitempty"`
}

// ErrWrongPassword means 7-Zip rejected the password.
var ErrWrongPassword = errors.New("mot de passe refusé par l'archive")

// extractor unpacks one archive; replaced in tests (no 7-Zip needed).
type extractor func(ctx context.Context, archive, dest, password string, st *extractStats) error

// ProtectedArchives lists the archives still locked, from collection meta.
func ProtectedArchives(meta map[string]any) []string {
	raw, _ := meta["protected_archives"].([]any)
	var out []string
	for _, v := range raw {
		if s, ok := v.(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}

// resolveArchive maps a recorded archive to its path under files. Older
// collections recorded only the file name: it is then searched for, and
// must be unique. Paths escaping the files directory are rejected.
func resolveArchive(files, rel string) (string, error) {
	clean := filepath.Clean(filepath.FromSlash(rel))
	if filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("chemin d'archive invalide : %s", rel)
	}
	p := filepath.Join(files, clean)
	if fileExists(p) {
		return p, nil
	}
	if strings.ContainsRune(rel, '/') {
		return "", fmt.Errorf("archive introuvable : %s", rel)
	}
	var found []string
	_ = filepath.WalkDir(files, func(q string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() && strings.EqualFold(d.Name(), rel) {
			found = append(found, q)
		}
		return nil
	})
	if len(found) != 1 {
		return "", fmt.Errorf("archive introuvable : %s", rel)
	}
	return found[0], nil
}

// unlockArchives extracts each protected archive in place (next to it,
// without its extension), then any archive it contains, with the same
// password. It stops at the first failure and removes partial output; a
// rejected password is reported as ErrWrongPassword. It returns the
// archives unlocked before the failure.
func unlockArchives(ctx context.Context, files string, rels []string, password string, ex extractor, st *extractStats) ([]string, error) {
	var done []string
	for _, rel := range rels {
		p, err := resolveArchive(files, rel)
		if err != nil {
			return done, err
		}
		target := strings.TrimSuffix(p, filepath.Ext(p))
		if err := ex(ctx, p, target, password, st); err != nil {
			_ = os.RemoveAll(target)
			if protectedORCArchive(filepath.Base(p), err) {
				return done, ErrWrongPassword
			}
			return done, fmt.Errorf("extraction de %s : %w", filepath.Base(p), err)
		}
		if err := extractNested(ctx, target, password, ex, st); err != nil {
			_ = os.RemoveAll(target)
			return done, err
		}
		_ = os.Remove(p)
		done = append(done, rel)
	}
	return done, nil
}

// extractNested unpacks the 7z archives found under dir, a few levels deep.
func extractNested(ctx context.Context, dir, password string, ex extractor, st *extractStats) error {
	for depth := 0; depth < 3; depth++ {
		var nested []string
		_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err == nil && d.Type().IsRegular() && strings.EqualFold(filepath.Ext(p), ".7z") {
				nested = append(nested, p)
			}
			return nil
		})
		if len(nested) == 0 {
			return nil
		}
		for _, n := range nested {
			target := strings.TrimSuffix(n, filepath.Ext(n))
			if err := ex(ctx, n, target, password, st); err != nil {
				return fmt.Errorf("extraction de %s : %w", filepath.Base(n), err)
			}
			_ = os.Remove(n)
		}
	}
	return nil
}

// Unlock extracts the protected archives of a collection with the password
// left by the API, records the outcome in the collection metadata and, on
// success, runs every analysis again so the new artefacts are covered.
func (s *Service) Unlock(ctx context.Context, raw json.RawMessage) error {
	return s.unlock(ctx, raw, extract)
}

func (s *Service) unlock(ctx context.Context, raw json.RawMessage, ex extractor) error {
	var p UnlockPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return err
	}
	ctx, end := s.Active.Begin(ctx, active.Collection(p.CollectionID))
	defer end()
	c, err := s.collectionCase(ctx, p.CollectionID)
	if err != nil || c == nil {
		return err
	}
	pwFile := filepath.Join(c.UploadDir(p.CollectionID), UnlockPasswordFile)
	pw, readErr := os.ReadFile(pwFile)
	_ = os.Remove(pwFile)

	var metaRaw []byte
	if err := c.DB.QueryRow(ctx, `SELECT meta FROM collections WHERE id=$1`, p.CollectionID).Scan(&metaRaw); err != nil {
		return err
	}
	meta := map[string]any{}
	_ = json.Unmarshal(metaRaw, &meta)
	locked := ProtectedArchives(meta)

	var done []string
	switch {
	case readErr != nil:
		err = errors.New("mot de passe absent : relancez le déverrouillage")
	case len(locked) == 0:
		err = errors.New("aucune archive protégée")
	default:
		if err = s.diskGuard(); err == nil {
			done, err = unlockArchives(ctx, c.FilesDir(p.CollectionID), locked, string(pw), ex, &extractStats{})
		}
	}
	applyUnlock(meta, locked, done, err)

	b, _ := json.Marshal(meta)
	if _, uerr := c.DB.Exec(context.WithoutCancel(ctx), `UPDATE collections SET status='ready', meta=$2 WHERE id=$1`, p.CollectionID, b); uerr != nil {
		return uerr
	}
	// The archives that waited for a password are counted with the case.
	s.Cases.Touch(c.ID)
	if len(done) == 0 {
		return nil // outcome shown on the collection; retrying would not help
	}
	_, serr := s.Start(ctx, c, p.CollectionID, PrimaryEngines, p.UserID)
	return serr
}

// applyUnlock moves the unlocked archives from protected_archives to
// unlocked_archives and records (or clears) the error.
func applyUnlock(meta map[string]any, locked, done []string, err error) {
	isDone := map[string]bool{}
	for _, d := range done {
		isDone[d] = true
	}
	var still []string
	for _, l := range locked {
		if !isDone[l] {
			still = append(still, l)
		}
	}
	if len(still) > 0 {
		meta["protected_archives"] = still
	} else {
		delete(meta, "protected_archives")
	}
	if len(done) > 0 {
		prev, _ := meta["unlocked_archives"].([]any)
		for _, d := range done {
			prev = append(prev, d)
		}
		meta["unlocked_archives"] = prev
	}
	if err != nil {
		meta["unlock_error"] = err.Error()
	} else {
		delete(meta, "unlock_error")
	}
}
