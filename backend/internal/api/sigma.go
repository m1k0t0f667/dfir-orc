package api

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/hbriffaux/dfir-orc/backend/internal/analysis"
	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/httpx"
)

// Analyst Sigma rules (ADR 0020): written in the UI or imported as .yml
// files or zip archives of .yml files, then evaluated by the web log, Linux
// log and Chainsaw engines next to the platform rules and Sigma sources.

const (
	maxSigmaRuleBytes   = 2 << 20
	maxSigmaImportBytes = 32 << 20
	maxSigmaImportFiles = 2000
	// maxSigmaImportExpanded caps the bytes decompressed from zip archives
	// in one upload, so that a zip bomb cannot exhaust memory.
	maxSigmaImportExpanded = 64 << 20
)

type sigmaRule struct {
	ID          int64                    `json:"id"`
	Name        string                   `json:"name"`
	Description string                   `json:"description"`
	Content     string                   `json:"content"`
	Enabled     bool                     `json:"enabled"`
	Rules       []analysis.SigmaRuleInfo `json:"rules"`
	Error       string                   `json:"error,omitempty"`
	CreatedBy   string                   `json:"created_by"`
	CreatedAt   time.Time                `json:"created_at"`
	UpdatedAt   time.Time                `json:"updated_at"`
}

func (s *Server) listSigma(w http.ResponseWriter, r *http.Request) error {
	rows, err := s.DB.Query(r.Context(), `SELECT y.id, y.name, y.description, y.content, y.enabled, COALESCE(u.username,''), y.created_at, y.updated_at
		FROM sigma_rules y LEFT JOIN users u ON u.id=y.created_by ORDER BY y.name`)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []sigmaRule{}
	for rows.Next() {
		var y sigmaRule
		if err := rows.Scan(&y.ID, &y.Name, &y.Description, &y.Content, &y.Enabled, &y.CreatedBy, &y.CreatedAt, &y.UpdatedAt); err != nil {
			return err
		}
		info, verr := analysis.ValidateSigma(y.Content)
		y.Rules = info
		if verr != nil {
			y.Error = verr.Error()
		}
		if y.Rules == nil {
			y.Rules = []analysis.SigmaRuleInfo{}
		}
		out = append(out, y)
	}
	httpx.JSON(w, http.StatusOK, out)
	return rows.Err()
}

type sigmaInput struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Content     string `json:"content"`
	Enabled     *bool  `json:"enabled"`
}

// checkSigmaInput validates a rule and fills an empty name with the title
// of its first rule.
func checkSigmaInput(in *sigmaInput) ([]analysis.SigmaRuleInfo, error) {
	if len(in.Content) > maxSigmaRuleBytes {
		return nil, httpx.Errorf(http.StatusBadRequest, "règle trop volumineuse (2 Mo max)")
	}
	info, err := analysis.ValidateSigma(in.Content)
	if err != nil {
		return nil, httpx.Errorf(http.StatusBadRequest, "règle invalide : "+err.Error())
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		in.Name = info[0].Title
	}
	if in.Description == "" && len(info) > 1 {
		in.Description = fmt.Sprintf("%d règles", len(info))
	}
	return info, nil
}

func (s *Server) createSigma(w http.ResponseWriter, r *http.Request) error {
	var in sigmaInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if _, err := checkSigmaInput(&in); err != nil {
		return err
	}
	enabled := in.Enabled == nil || *in.Enabled
	var id int64
	err := s.DB.QueryRow(r.Context(), `INSERT INTO sigma_rules (name, description, content, enabled, created_by)
		VALUES ($1,$2,$3,$4,$5) RETURNING id`, in.Name, in.Description, in.Content, enabled, auth.FromContext(r.Context()).ID).Scan(&id)
	if err != nil {
		return dupErr(err, "une règle porte déjà ce nom")
	}
	auth.Audit(r.Context(), s.DB, "sigma.create", in.Name, nil)
	httpx.JSON(w, http.StatusCreated, map[string]int64{"id": id})
	return nil
}

func (s *Server) updateSigma(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		return err
	}
	var in sigmaInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if _, err := checkSigmaInput(&in); err != nil {
		return err
	}
	tag, err := s.DB.Exec(r.Context(), `UPDATE sigma_rules SET name=$2, description=$3, content=$4, enabled=COALESCE($5, enabled),
		updated_at=now() WHERE id=$1`, id, in.Name, in.Description, in.Content, in.Enabled)
	if err != nil {
		return dupErr(err, "une règle porte déjà ce nom")
	}
	if tag.RowsAffected() == 0 {
		return httpx.ErrNotFound
	}
	auth.Audit(r.Context(), s.DB, "sigma.update", in.Name, nil)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) toggleSigma(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		Enabled bool `json:"enabled"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	tag, err := s.DB.Exec(r.Context(), `UPDATE sigma_rules SET enabled=$2, updated_at=now() WHERE id=$1`, id, in.Enabled)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return httpx.ErrNotFound
	}
	auth.Audit(r.Context(), s.DB, "sigma.toggle", "", map[string]any{"id": id, "enabled": in.Enabled})
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) deleteSigma(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		return err
	}
	if _, err := s.DB.Exec(r.Context(), `DELETE FROM sigma_rules WHERE id=$1`, id); err != nil {
		return err
	}
	auth.Audit(r.Context(), s.DB, "sigma.delete", "", map[string]any{"id": id})
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) validateSigma(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Content string `json:"content"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	info, err := analysis.ValidateSigma(in.Content)
	if err != nil {
		httpx.JSON(w, http.StatusOK, map[string]any{"valid": false, "error": err.Error()})
		return nil
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"valid": true, "rules": info})
	return nil
}

// sigmaImportItem is the outcome for one imported file.
type sigmaImportItem struct {
	File   string `json:"file"`
	Name   string `json:"name,omitempty"`
	Status string `json:"status"` // created | updated | unchanged | error
	Error  string `json:"error,omitempty"`
	Rules  int    `json:"rules,omitempty"`
}

type sigmaFile struct {
	name string
	data []byte
}

// readSigmaUpload collects the .yml/.yaml files of a multipart upload,
// opening zip archives.
func readSigmaUpload(w http.ResponseWriter, r *http.Request) ([]sigmaFile, error) {
	r.Body = http.MaxBytesReader(w, r.Body, maxSigmaImportBytes)
	mr, err := r.MultipartReader()
	if err != nil {
		return nil, httpx.Errorf(http.StatusBadRequest, "envoi multipart attendu")
	}
	var files []sigmaFile
	expanded := 0
	tooMany := httpx.Errorf(http.StatusBadRequest, fmt.Sprintf("trop de fichiers (%d max)", maxSigmaImportFiles))
	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, httpx.Errorf(http.StatusBadRequest, "envoi interrompu ou trop volumineux (32 Mo max)")
		}
		if part.FileName() == "" {
			continue
		}
		data, err := io.ReadAll(part)
		if err != nil {
			return nil, httpx.Errorf(http.StatusBadRequest, "envoi interrompu ou trop volumineux (32 Mo max)")
		}
		name := path.Base(strings.ReplaceAll(part.FileName(), `\`, "/"))
		switch strings.ToLower(path.Ext(name)) {
		case ".yml", ".yaml":
			files = append(files, sigmaFile{name, data})
		case ".zip":
			zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
			if err != nil {
				return nil, httpx.Errorf(http.StatusBadRequest, name+" : archive zip illisible")
			}
			if len(files)+len(zr.File) > 4*maxSigmaImportFiles {
				return nil, tooMany // checked before reading any entry
			}
			for _, f := range zr.File {
				ext := strings.ToLower(path.Ext(f.Name))
				if f.FileInfo().IsDir() || (ext != ".yml" && ext != ".yaml") || strings.Contains(f.Name, "__MACOSX/") || strings.HasPrefix(path.Base(f.Name), "._") {
					continue
				}
				if len(files) >= maxSigmaImportFiles {
					return nil, tooMany
				}
				if f.UncompressedSize64 > maxSigmaRuleBytes {
					files = append(files, sigmaFile{name: name + "/" + f.Name})
					continue
				}
				rc, err := f.Open()
				if err != nil {
					return nil, httpx.Errorf(http.StatusBadRequest, name+" : "+f.Name+" illisible")
				}
				// The declared size may lie: limit what is actually read.
				b, err := io.ReadAll(io.LimitReader(rc, maxSigmaRuleBytes+1))
				rc.Close()
				if err != nil {
					return nil, httpx.Errorf(http.StatusBadRequest, name+" : "+f.Name+" illisible")
				}
				if expanded += len(b); expanded > maxSigmaImportExpanded {
					return nil, httpx.Errorf(http.StatusBadRequest, "archives trop volumineuses une fois décompressées (64 Mo max)")
				}
				if len(b) > maxSigmaRuleBytes {
					b = nil // reported as too large
				}
				files = append(files, sigmaFile{name + "/" + f.Name, b})
			}
		default:
			return nil, httpx.Errorf(http.StatusBadRequest, name+" : fichier .yml, .yaml ou .zip attendu")
		}
		if len(files) > maxSigmaImportFiles {
			return nil, tooMany
		}
	}
	if len(files) == 0 {
		return nil, httpx.Errorf(http.StatusBadRequest, "aucun fichier .yml dans l'envoi")
	}
	return files, nil
}

// importSigma imports Sigma files. A file whose rule name already exists
// replaces it when ?replace=1, and is reported as an error otherwise.
// Invalid files are reported and skipped; valid ones are imported.
func (s *Server) importSigma(w http.ResponseWriter, r *http.Request) error {
	files, err := readSigmaUpload(w, r)
	if err != nil {
		return err
	}
	replace := r.URL.Query().Get("replace") == "1"
	ctx := r.Context()
	user := auth.FromContext(ctx)
	report := []sigmaImportItem{}
	seen := map[string]bool{}
	created, updated := 0, 0
	for _, f := range files {
		item := sigmaImportItem{File: f.name}
		if f.data == nil || len(f.data) > maxSigmaRuleBytes {
			item.Status, item.Error = "error", "fichier trop volumineux (2 Mo max)"
			report = append(report, item)
			continue
		}
		in := sigmaInput{Content: string(f.data)}
		info, err := checkSigmaInput(&in)
		if err != nil {
			item.Status, item.Error = "error", strings.TrimPrefix(err.Error(), "règle invalide : ")
			report = append(report, item)
			continue
		}
		item.Name, item.Rules = in.Name, len(info)
		if seen[strings.ToLower(in.Name)] {
			item.Status, item.Error = "error", "même nom qu'un autre fichier de l'envoi"
			report = append(report, item)
			continue
		}
		seen[strings.ToLower(in.Name)] = true
		item.Status, err = s.upsertSigma(ctx, in, user.ID, replace)
		if err != nil {
			item.Status, item.Error = "error", err.Error()
		}
		switch item.Status {
		case "created":
			created++
		case "updated":
			updated++
		}
		report = append(report, item)
	}
	auth.Audit(ctx, s.DB, "sigma.import", "", map[string]any{"files": len(files), "created": created, "updated": updated})
	httpx.JSON(w, http.StatusOK, map[string]any{"created": created, "updated": updated, "items": report})
	return nil
}

func (s *Server) upsertSigma(ctx context.Context, in sigmaInput, userID int64, replace bool) (string, error) {
	var (
		id      int64
		content string
	)
	err := s.DB.QueryRow(ctx, `SELECT id, content FROM sigma_rules WHERE lower(name)=lower($1)`, in.Name).Scan(&id, &content)
	switch {
	case err == nil && content == in.Content:
		return "unchanged", nil
	case err == nil && !replace:
		return "error", errors.New("une règle porte déjà ce nom (cocher « remplacer » pour la mettre à jour)")
	case err == nil:
		_, err = s.DB.Exec(ctx, `UPDATE sigma_rules SET content=$2, description=CASE WHEN description='' THEN $3 ELSE description END,
			updated_at=now() WHERE id=$1`, id, in.Content, in.Description)
		return "updated", err
	}
	_, err = s.DB.Exec(ctx, `INSERT INTO sigma_rules (name, description, content, created_by) VALUES ($1,$2,$3,$4)`,
		in.Name, in.Description, in.Content, userID)
	if err != nil {
		return "error", dupErr(err, "une règle porte déjà ce nom")
	}
	return "created", nil
}

// exportSigma returns every analyst rule as a zip of .yml files, ready to be
// imported into another instance or a Sigma repository.
func (s *Server) exportSigma(w http.ResponseWriter, r *http.Request) error {
	rows, err := s.DB.Query(r.Context(), `SELECT id, name, content FROM sigma_rules ORDER BY name`)
	if err != nil {
		return err
	}
	defer rows.Close()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	used := map[string]bool{}
	n := 0
	for rows.Next() {
		var (
			id            int64
			name, content string
		)
		if err := rows.Scan(&id, &name, &content); err != nil {
			return err
		}
		file := reSafeName.ReplaceAllString(name, "_") + ".yml"
		if used[strings.ToLower(file)] {
			file = fmt.Sprintf("%s-%d.yml", reSafeName.ReplaceAllString(name, "_"), id)
		}
		used[strings.ToLower(file)] = true
		fw, err := zw.Create(file)
		if err != nil {
			return err
		}
		if _, err := io.WriteString(fw, content); err != nil {
			return err
		}
		n++
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	auth.Audit(r.Context(), s.DB, "sigma.export", "", map[string]any{"rules": n})
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="dfirlab-regles-sigma.zip"`)
	_, err = w.Write(buf.Bytes())
	return err
}
