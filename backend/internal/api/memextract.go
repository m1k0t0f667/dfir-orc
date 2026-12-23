package api

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/alexmullins/zip"
	"github.com/jackc/pgx/v5"

	"github.com/hbriffaux/dfir-orc/backend/internal/analysis"
	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/cases"
	"github.com/hbriffaux/dfir-orc/backend/internal/httpx"
	"github.com/hbriffaux/dfir-orc/backend/internal/jobs"
)

// Files taken out of a memory image at an analyst's request (ADR 0034).

// MemExtractPassword protects the archive of extracted files. They may be
// malware: the usual password keeps an antivirus from deleting the download
// and a double click from running its content.
const MemExtractPassword = "infected"

// What one collection may hold: each extraction keeps Volatility busy for
// seconds to minutes and leaves files on the disk.
var (
	maxMemExtractsWaiting = 8
	maxMemExtractsKept    = 200
)

type memExtract struct {
	ID          int64                    `json:"id"`
	Image       string                   `json:"image"`
	OS          string                   `json:"os"`
	Kind        string                   `json:"kind"`
	PID         int64                    `json:"pid"`
	Process     string                   `json:"process"`
	Status      string                   `json:"status"`
	Error       string                   `json:"error,omitempty"`
	Files       []analysis.ExtractedFile `json:"files"`
	Size        int64                    `json:"size"`
	RequestedBy string                   `json:"requested_by"`
	RequestedAt time.Time                `json:"requested_at"`
	FinishedAt  *time.Time               `json:"finished_at"`
	// token names the directory of the files; it stays on the server.
	token string
}

type memImage struct {
	File string `json:"file"`
	OS   string `json:"os"`
	// Kinds of extraction available for this OS.
	Kinds []string `json:"kinds"`
}

const memExtractCols = `id, image, os, kind, pid, process, status, error, files, requested_by_name, requested_at, finished_at, token`

func scanMemExtract(row pgx.Row) (memExtract, error) {
	var e memExtract
	var files []byte
	if err := row.Scan(&e.ID, &e.Image, &e.OS, &e.Kind, &e.PID, &e.Process, &e.Status, &e.Error, &files, &e.RequestedBy, &e.RequestedAt, &e.FinishedAt, &e.token); err != nil {
		return e, err
	}
	_ = json.Unmarshal(files, &e.Files)
	if e.Files == nil {
		e.Files = []analysis.ExtractedFile{}
	}
	for _, f := range e.Files {
		e.Size += f.Size
	}
	return e, nil
}

// memImages lists the analysed images of a collection and what can be taken
// out of each.
func (s *Server) memImages(r *http.Request, c *cases.Case, id int64) ([]memImage, error) {
	res, err := analysis.MemoryImages(r.Context(), c, id)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	out := []memImage{}
	for _, im := range res {
		m := memImage{File: im.File, OS: im.OS, Kinds: []string{}}
		for _, k := range []string{analysis.ExtractExe, analysis.ExtractInjected, analysis.ExtractFiles} {
			if analysis.ExtractSupported(im.OS, k) {
				m.Kinds = append(m.Kinds, k)
			}
		}
		out = append(out, m)
	}
	return out, nil
}

func (s *Server) listMemExtracts(w http.ResponseWriter, r *http.Request) error {
	c, id, err := s.pathItem(r, cases.Collection)
	if err != nil {
		return err
	}
	images, err := s.memImages(r, c, id)
	if err != nil {
		return err
	}
	rows, err := c.DB.Query(r.Context(), `SELECT `+memExtractCols+` FROM memory_extracts WHERE collection_id=$1 ORDER BY id DESC LIMIT 500`, id)
	if err != nil {
		return err
	}
	defer rows.Close()
	list := []memExtract{}
	for rows.Next() {
		e, err := scanMemExtract(rows)
		if err != nil {
			return err
		}
		list = append(list, e)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"images": images, "extracts": list})
	return nil
}

func (s *Server) createMemExtract(w http.ResponseWriter, r *http.Request) error {
	c, id, err := s.pathItem(r, cases.Collection)
	if err != nil {
		return err
	}
	var in struct {
		PID     int64  `json:"pid"`
		Kind    string `json:"kind"`
		Image   string `json:"image"`
		Process string `json:"process"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if in.PID <= 0 {
		return httpx.Errorf(http.StatusBadRequest, "numéro de processus requis")
	}
	images, err := s.memImages(r, c, id)
	if err != nil {
		return err
	}
	if len(images) == 0 {
		return httpx.Errorf(http.StatusConflict, "aucune image mémoire analysée dans cette collecte")
	}
	// A collection usually holds one image; with several, say which.
	var img *memImage
	for i := range images {
		if images[i].File == in.Image || (in.Image == "" && len(images) == 1) {
			img = &images[i]
		}
	}
	if img == nil {
		return httpx.Errorf(http.StatusBadRequest, "image mémoire à préciser parmi celles de la collecte")
	}
	if !analysis.ExtractSupported(img.OS, in.Kind) {
		return httpx.Errorf(http.StatusBadRequest, "extraction non prise en charge pour cette image")
	}
	ctx := r.Context()
	// Not while the collection is extracted again, moved or deleted (the
	// database refuses the last two at the insertion, whatever happens between).
	var status string
	if err := c.DB.QueryRow(ctx, `SELECT status FROM collections WHERE id=$1 AND deleting_at IS NULL`, id).Scan(&status); err != nil {
		return err
	}
	if status != "ready" {
		return httpx.Errorf(http.StatusConflict, "la collecte n'est pas prête")
	}
	var busy bool
	var waiting, kept int
	if err := c.DB.QueryRow(ctx, `SELECT COALESCE(bool_or(image=$2 AND kind=$3 AND pid=$4 AND status IN ('queued','running')), false),
		count(*) FILTER (WHERE status IN ('queued','running')), count(*) FROM memory_extracts WHERE collection_id=$1`,
		id, img.File, in.Kind, in.PID).Scan(&busy, &waiting, &kept); err != nil {
		return err
	}
	switch {
	case busy:
		return httpx.Errorf(http.StatusConflict, "cette extraction est déjà en cours")
	case waiting >= maxMemExtractsWaiting:
		return httpx.Errorf(http.StatusConflict, fmt.Sprintf("%d extractions sont déjà en attente ou en cours pour cette collecte : attendez leur fin", waiting))
	case kept >= maxMemExtractsKept:
		return httpx.Errorf(http.StatusConflict, fmt.Sprintf("cette collecte garde déjà %d extractions : supprimez-en avant d'en demander d'autres", kept))
	}
	u := auth.FromContext(ctx)
	token := make([]byte, 16)
	if _, err := rand.Read(token); err != nil {
		return err
	}
	row := c.DB.QueryRow(ctx, `INSERT INTO memory_extracts (collection_id, token, image, os, kind, pid, process, requested_by, requested_by_name)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING `+memExtractCols, id, hex.EncodeToString(token), img.File, img.OS, in.Kind, in.PID,
		clipString(in.Process, 255), u.ID, u.Username)
	e, err := scanMemExtract(row)
	if err != nil {
		return err
	}
	if _, err := s.Q.Enqueue(ctx, jobs.KindMemoryExtract, analysis.MemExtractPayload{CollectionID: id, ExtractID: e.ID}); err != nil {
		_, _ = c.DB.Exec(ctx, `DELETE FROM memory_extracts WHERE id=$1`, e.ID)
		return err
	}
	s.Cases.Audit(ctx, c, "collection.memory_extract", img.File, map[string]any{"id": id, "extract": e.ID, "pid": in.PID, "kind": in.Kind})
	httpx.JSON(w, http.StatusAccepted, e)
	return nil
}

// clipString keeps the first n bytes of s, without cutting a character.
func clipString(s string, n int) string {
	s = strings.ToValidUTF8(s, "")
	if len(s) > n {
		s = strings.ToValidUTF8(s[:n], "")
	}
	return strings.ReplaceAll(s, "\x00", "")
}

// pathMemExtract returns the extraction named by the path, of the
// collection named by the path.
func (s *Server) pathMemExtract(r *http.Request) (*cases.Case, int64, memExtract, error) {
	c, id, err := s.pathItem(r, cases.Collection)
	if err != nil {
		return nil, 0, memExtract{}, err
	}
	eid, err := httpx.PathID(r, "extract")
	if err != nil {
		return nil, 0, memExtract{}, err
	}
	e, err := scanMemExtract(c.DB.QueryRow(r.Context(), `SELECT `+memExtractCols+` FROM memory_extracts WHERE id=$1 AND collection_id=$2`, eid, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, 0, e, httpx.ErrNotFound
	}
	return c, id, e, err
}

// downloadMemExtract serves the files of an extraction as one zip archive,
// encrypted with MemExtractPassword.
func (s *Server) downloadMemExtract(w http.ResponseWriter, r *http.Request) error {
	c, id, e, err := s.pathMemExtract(r)
	if err != nil {
		return err
	}
	if e.Status != "done" || len(e.Files) == 0 {
		return httpx.Errorf(http.StatusConflict, "rien à télécharger pour cette extraction")
	}
	dir := analysis.MemExtractDir(c, id, e.token)
	// Every file must be there before the first byte is sent.
	for _, f := range e.Files {
		if st, err := os.Stat(filepath.Join(dir, filepath.Base(f.Name))); err != nil || !st.Mode().IsRegular() {
			return httpx.ErrNotFound
		}
	}
	s.Cases.Audit(r.Context(), c, "collection.memory_extract_download", e.Image, map[string]any{"id": id, "extract": e.ID, "pid": e.PID, "kind": e.Kind, "files": len(e.Files)})
	name := fmt.Sprintf("memoire-%d-pid%d-%s.zip", id, e.PID, e.Kind)
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename=%q`, name))
	zw := zip.NewWriter(w)
	for _, f := range e.Files {
		if err := addEncrypted(zw, filepath.Join(dir, filepath.Base(f.Name)), filepath.Base(f.Name)); err != nil {
			// The response has started: all that is left is to cut it short.
			panic(http.ErrAbortHandler)
		}
	}
	if err := zw.Close(); err != nil {
		panic(http.ErrAbortHandler)
	}
	return nil
}

func addEncrypted(zw *zip.Writer, path, name string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	fw, err := zw.Encrypt(name, MemExtractPassword)
	if err != nil {
		return err
	}
	_, err = io.Copy(fw, f)
	return err
}

func (s *Server) deleteMemExtract(w http.ResponseWriter, r *http.Request) error {
	c, id, e, err := s.pathMemExtract(r)
	if err != nil {
		return err
	}
	if e.Status == "queued" || e.Status == "running" {
		return httpx.Errorf(http.StatusConflict, "extraction en cours : attendez sa fin")
	}
	if err := cases.RemoveTree(analysis.MemExtractDir(c, id, e.token)); err != nil {
		return err
	}
	if _, err := c.DB.Exec(r.Context(), `DELETE FROM memory_extracts WHERE id=$1 AND collection_id=$2`, e.ID, id); err != nil {
		return err
	}
	s.Cases.Audit(r.Context(), c, "collection.memory_extract_delete", e.Image, map[string]any{"id": id, "extract": e.ID, "pid": e.PID, "kind": e.Kind})
	w.WriteHeader(http.StatusNoContent)
	return nil
}
