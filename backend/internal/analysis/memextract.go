package analysis

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/hbriffaux/dfir-orc/backend/internal/active"
	"github.com/hbriffaux/dfir-orc/backend/internal/cases"
	"github.com/hbriffaux/dfir-orc/backend/internal/sources"
)

// Extraction from a memory image, at an analyst's request (ADR 0034).

// Kinds of extraction.
const (
	ExtractExe      = "exe"      // the executable of the process
	ExtractInjected = "injected" // the regions malfind reports in the process
	ExtractFiles    = "files"    // the files the process maps
)

// MemExtractPayload designates an extraction: its number is only unique
// within a case, which the collection designates.
type MemExtractPayload struct {
	CollectionID int64 `json:"collection_id"`
	ExtractID    int64 `json:"extract_id"`
}

// ExtractedFile is one file taken out of the image.
type ExtractedFile struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	// Source is where the content comes from, when the plugin says it: the
	// path of the file a mapping is backed by.
	Source string `json:"source,omitempty"`
}

// extractPlan is the Volatility plugin of an extraction: its current name
// first, then older ones, and the options that follow the process number.
type extractPlan struct {
	Names []string
	Opts  []string
	// OnlyFirst keeps the file of the lowest address only: among the ELF
	// files a process maps, its executable.
	OnlyFirst bool
}

var extractPlans = map[string]map[string]extractPlan{
	"windows": {
		ExtractExe:      {Names: []string{"windows.pslist.PsList"}, Opts: []string{"--dump"}},
		ExtractInjected: {Names: []string{"windows.malware.malfind.Malfind", "windows.malfind.Malfind"}, Opts: []string{"--dump"}},
		ExtractFiles:    {Names: []string{"windows.dumpfiles.DumpFiles"}},
	},
	"linux": {
		// Not linux.pslist --dump: it looks for the ELF header where the code
		// starts, and finds none in a position-independent executable, whose
		// header sits in the mapping before (every distribution builds them so).
		ExtractExe:      {Names: []string{"linux.elfs.Elfs"}, Opts: []string{"--dump"}, OnlyFirst: true},
		ExtractInjected: {Names: []string{"linux.malware.malfind.Malfind", "linux.malfind.Malfind"}, Opts: []string{"--dump-regions"}},
		ExtractFiles:    {Names: []string{"linux.elfs.Elfs"}, Opts: []string{"--dump"}},
	},
}

// ExtractSupported reports whether a kind of extraction exists for an OS.
func ExtractSupported(osName, kind string) bool {
	_, ok := extractPlans[osName][kind]
	return ok
}

// What one extraction may write. The files a process maps reach hundreds of
// megabytes; beyond these limits the result is discarded.
const (
	maxExtractFiles = 5000
	maxExtractBytes = 4 << 30
)

// MemExtractDir is where the files of an extraction are kept: next to the
// files of the collection, not among them, so that no analysis engine takes
// a dumped region for an artefact of the machine. The token is the one of
// the extraction (its number changes when the collection changes case).
func MemExtractDir(c *cases.Case, collID int64, token string) string {
	return filepath.Join(c.CollectionDir(collID), "memory-extracts", filepath.Base(token))
}

// MemoryImages lists the images the last completed memory run analysed,
// with the OS it found in each.
func MemoryImages(ctx context.Context, c *cases.Case, collID int64) ([]imageResult, error) {
	var raw []byte
	err := c.DB.QueryRow(ctx, `SELECT stats FROM analysis_runs WHERE collection_id=$1 AND engine=$2 AND status='done'
		ORDER BY id DESC LIMIT 1`, collID, EngineMemory).Scan(&raw)
	if err != nil {
		return nil, err
	}
	var stats struct {
		Images []imageResult `json:"images"`
	}
	_ = json.Unmarshal(raw, &stats)
	return stats.Images, nil
}

// MemoryExtract runs one extraction.
func (s *Service) MemoryExtract(ctx context.Context, raw json.RawMessage) error {
	var p MemExtractPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return err
	}
	ctx, end := s.Active.Begin(ctx, active.Collection(p.CollectionID))
	defer end()
	c, err := s.collectionCase(ctx, p.CollectionID)
	if err != nil || c == nil {
		return err
	}
	var image, osName, kind, token string
	var pid int64
	// "running" already: the server stopped during this extraction and the
	// queue hands it out again.
	tag, err := c.DB.Exec(ctx, `UPDATE memory_extracts SET status='running' WHERE id=$1 AND collection_id=$2 AND status IN ('queued','running')`,
		p.ExtractID, p.CollectionID)
	if err != nil || tag.RowsAffected() == 0 {
		return err // removed meanwhile
	}
	if err := c.DB.QueryRow(ctx, `SELECT image, os, kind, pid, token FROM memory_extracts WHERE id=$1`, p.ExtractID).Scan(&image, &osName, &kind, &pid, &token); err != nil {
		return err
	}
	out := MemExtractDir(c, p.CollectionID, token)
	files, note, runErr := s.memoryExtract(ctx, c, p.CollectionID, image, osName, kind, pid, out)
	if runErr != nil {
		files = nil
	}
	if len(files) == 0 {
		_ = cases.RemoveTree(out)
		files = []ExtractedFile{}
	}
	b, _ := json.Marshal(files)
	// A finished extraction may carry a note: what could not be written.
	status, msg := "done", note
	if runErr != nil {
		status, msg = "failed", clip(runErr.Error(), 2000)
		if ctx.Err() != nil {
			msg = "extraction interrompue : arrêt du serveur, ou collecte en cours de suppression ou de déplacement"
		}
	}
	// The result is recorded even when the job is being stopped.
	if _, err := c.DB.Exec(context.WithoutCancel(ctx), `UPDATE memory_extracts SET status=$2, error=$3, files=$4, finished_at=now() WHERE id=$1`,
		p.ExtractID, status, msg, b); err != nil {
		return err
	}
	s.Cases.Touch(c.ID)
	return nil
}

func (s *Service) memoryExtract(ctx context.Context, c *cases.Case, collID int64, image, osName, kind string, pid int64, out string) ([]ExtractedFile, string, error) {
	plan, ok := extractPlans[osName][kind]
	if !ok {
		return nil, "", fmt.Errorf("extraction « %s » non prise en charge pour %s", kind, osName)
	}
	// The image must be one the collection holds: the name comes from a request.
	dir := c.FilesDir(collID)
	img := ""
	for _, p := range findMemoryImages(dir) {
		if rel, _ := filepath.Rel(dir, p); rel == image {
			img = p
		}
	}
	if img == "" {
		return nil, "", errors.New("image mémoire introuvable dans la collecte")
	}
	if err := s.diskGuard(); err != nil {
		return nil, "", err
	}
	vol, err := s.Reg.Primary(ctx, sources.RoleVolatility)
	if err != nil {
		return nil, "", err
	}
	var symbolDirs []string
	if syms, _ := s.Reg.ByRole(ctx, sources.RoleVolatilitySymbols); len(syms) > 0 {
		for _, x := range syms {
			symbolDirs = append(symbolDirs, x.Dir)
		}
	}
	if s.Vol.CacheDir != "" {
		_ = os.MkdirAll(s.Vol.CacheDir, 0o755)
	}
	work, err := os.MkdirTemp(c.CollectionDir(collID), "extract-")
	if err != nil {
		return nil, "", err
	}
	defer os.RemoveAll(work)
	// Nothing of an attempt cut short by a restart must be counted.
	if err := cases.RemoveTree(out); err != nil {
		return nil, "", err
	}
	if err := os.MkdirAll(out, 0o700); err != nil {
		return nil, "", err
	}
	return runExtract(ctx, newVolRunner(vol, symbolDirs, s.Vol, work, "-o", out), img, plan, pid, out)
}

// runExtract runs the plugin of a plan and lists what it wrote in out. The
// note says what the plugin could not write, when it wrote something else.
func runExtract(ctx context.Context, run volRunner, img string, plan extractPlan, pid int64, out string) ([]ExtractedFile, string, error) {
	opts := append([]string{"--pid", strconv.FormatInt(pid, 10)}, plan.Opts...)
	var stdout []byte
	var lastErr error
	for i, name := range plan.Names {
		b, stderr, err := run(ctx, img, name, opts...)
		if err == nil {
			stdout, lastErr = b, nil
			break
		}
		if ctx.Err() != nil {
			return nil, "", ctx.Err()
		}
		lastErr = fmt.Errorf("%s : %s", name, firstNonEmpty(lastLine(stderr), err.Error()))
		// Only an unknown plugin name is worth trying under its older name.
		if i == len(plan.Names)-1 || !isInvalidPlugin(stderr) {
			break
		}
	}
	if lastErr != nil {
		return nil, "", lastErr
	}
	told := dumpRows(stdout)
	entries, err := os.ReadDir(out)
	if err != nil {
		return nil, "", err
	}
	var files []ExtractedFile
	var total int64
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if plan.OnlyFirst && e.Name() != told.first {
			// Not one the plugin named: nothing says it is the executable.
			_ = os.Remove(filepath.Join(out, e.Name()))
			continue
		}
		total += info.Size()
		if len(files) >= maxExtractFiles || total > maxExtractBytes {
			return nil, "", fmt.Errorf("extraction trop volumineuse (plus de %d fichiers ou de %d Gio) : rien n'est gardé", maxExtractFiles, maxExtractBytes>>30)
		}
		sum, err := fileSHA256(filepath.Join(out, e.Name()))
		if err != nil {
			return nil, "", err
		}
		files = append(files, ExtractedFile{Name: e.Name(), Size: info.Size(), SHA256: sum, Source: clip(told.source[e.Name()], 1024)})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })
	switch {
	case told.failed > 0 && len(files) == 0:
		return nil, "", fmt.Errorf("Volatility n'a rien pu écrire (%d en erreur) : pages absentes de l'image, ou en-tête introuvable", told.failed)
	case told.failed > 0 && !plan.OnlyFirst:
		return files, fmt.Sprintf("%d autre(s) n'ont pas pu être écrits par Volatility (pages absentes de l'image)", told.failed), nil
	}
	return files, "", nil
}

// dumped is what a dump plugin says of the files it wrote.
type dumped struct {
	// source gives, for a file written, where its content comes from.
	source map[string]string
	// first is the file of the lowest start address, among those that have one.
	first string
	// failed counts what the plugin could not write.
	failed int
}

// dumpRows reads the table a dump plugin prints: one row per thing it was
// asked to write, with the name of the file or an error in its place.
func dumpRows(stdout []byte) dumped {
	d := dumped{source: map[string]string{}}
	var top []map[string]any
	dec := json.NewDecoder(bytes.NewReader(stdout))
	dec.UseNumber()
	if dec.Decode(&top) != nil {
		return d
	}
	var lowest uint64
	var walk func(rows []map[string]any)
	walk = func(rows []map[string]any) {
		for _, r := range rows {
			name := firstNonEmpty(memStr(r, "File output"), memStr(r, "File Output"), memStr(r, "Result"))
			switch {
			case strings.HasPrefix(name, "Error"):
				d.failed++
			case name != "" && name != "Disabled" && name == filepath.Base(name):
				d.source[name] = firstNonEmpty(memStr(r, "File Path"), memStr(r, "FileName"), memStr(r, "Path"))
				if n, ok := r["Start"].(json.Number); ok {
					if start, err := strconv.ParseUint(n.String(), 10, 64); err == nil && (d.first == "" || start < lowest) {
						d.first, lowest = name, start
					}
				}
			}
			var sub []map[string]any
			kids, _ := r["__children"].([]any)
			for _, k := range kids {
				if m, ok := k.(map[string]any); ok {
					sub = append(sub, m)
				}
			}
			walk(sub)
		}
	}
	walk(top)
	return d
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return clip(strings.TrimSpace(lines[len(lines)-1]), 500)
}

func fileSHA256(p string) (string, error) {
	f, err := os.Open(p)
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

// AbandonMemoryExtract marks as failed an extraction whose job the queue
// gave up (see jobs.AbandonFunc).
func (s *Service) AbandonMemoryExtract(ctx context.Context, raw json.RawMessage, reason string) {
	var p MemExtractPayload
	if json.Unmarshal(raw, &p) != nil {
		return
	}
	c, err := s.collectionCase(ctx, p.CollectionID)
	if err != nil || c == nil {
		return
	}
	var token string
	if err := c.DB.QueryRow(ctx, `UPDATE memory_extracts SET status='failed', error=$2, finished_at=now()
		WHERE id=$1 AND collection_id=$3 AND status IN ('queued','running') RETURNING token`,
		p.ExtractID, clip(reason, 2000), p.CollectionID).Scan(&token); err != nil {
		return
	}
	_ = cases.RemoveTree(MemExtractDir(c, p.CollectionID, token))
}
