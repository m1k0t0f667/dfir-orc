package api

import (
	"net/http"
	"strings"
	"time"

	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/httpx"
	"github.com/hbriffaux/dfir-orc/backend/internal/jobs"
)

type yaraRule struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Content     string    `json:"content"`
	Enabled     bool      `json:"enabled"`
	CreatedBy   string    `json:"created_by"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

func (s *Server) listYara(w http.ResponseWriter, r *http.Request) error {
	rows, err := s.DB.Query(r.Context(), `SELECT y.id, y.name, y.description, y.content, y.enabled, COALESCE(u.username,''), y.created_at, y.updated_at
		FROM yara_rules y LEFT JOIN users u ON u.id=y.created_by ORDER BY y.name`)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []yaraRule{}
	for rows.Next() {
		var y yaraRule
		if err := rows.Scan(&y.ID, &y.Name, &y.Description, &y.Content, &y.Enabled, &y.CreatedBy, &y.CreatedAt, &y.UpdatedAt); err != nil {
			return err
		}
		out = append(out, y)
	}
	httpx.JSON(w, http.StatusOK, out)
	return rows.Err()
}

type yaraInput struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Content     string `json:"content"`
	Enabled     *bool  `json:"enabled"`
}

func (s *Server) checkYaraInput(r *http.Request, in *yaraInput) error {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		return httpx.Errorf(http.StatusBadRequest, "nom requis")
	}
	if len(in.Content) > 2<<20 {
		return httpx.Errorf(http.StatusBadRequest, "règle trop volumineuse (2 Mo max)")
	}
	if err := s.Analysis.Yara.Validate(r.Context(), in.Content); err != nil {
		return httpx.Errorf(http.StatusBadRequest, "règle invalide : "+err.Error())
	}
	return nil
}

func (s *Server) createYara(w http.ResponseWriter, r *http.Request) error {
	var in yaraInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if err := s.checkYaraInput(r, &in); err != nil {
		return err
	}
	enabled := in.Enabled == nil || *in.Enabled
	var id int64
	err := s.DB.QueryRow(r.Context(), `INSERT INTO yara_rules (name, description, content, enabled, created_by)
		VALUES ($1,$2,$3,$4,$5) RETURNING id`, in.Name, in.Description, in.Content, enabled, auth.FromContext(r.Context()).ID).Scan(&id)
	if err != nil {
		if strings.Contains(err.Error(), "duplicate") {
			return httpx.Errorf(http.StatusConflict, "une règle porte déjà ce nom")
		}
		return err
	}
	auth.Audit(r.Context(), s.DB, "yara.create", in.Name, nil)
	_, _ = s.Q.EnqueueUnique(r.Context(), jobs.KindYaraCompile, map[string]any{})
	httpx.JSON(w, http.StatusCreated, map[string]int64{"id": id})
	return nil
}

func (s *Server) updateYara(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		return err
	}
	var in yaraInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if err := s.checkYaraInput(r, &in); err != nil {
		return err
	}
	tag, err := s.DB.Exec(r.Context(), `UPDATE yara_rules SET name=$2, description=$3, content=$4, enabled=COALESCE($5, enabled),
		updated_at=now() WHERE id=$1`, id, in.Name, in.Description, in.Content, in.Enabled)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return httpx.ErrNotFound
	}
	auth.Audit(r.Context(), s.DB, "yara.update", in.Name, nil)
	_, _ = s.Q.EnqueueUnique(r.Context(), jobs.KindYaraCompile, map[string]any{})
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) deleteYara(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		return err
	}
	if _, err := s.DB.Exec(r.Context(), `DELETE FROM yara_rules WHERE id=$1`, id); err != nil {
		return err
	}
	auth.Audit(r.Context(), s.DB, "yara.delete", "", map[string]any{"id": id})
	_, _ = s.Q.EnqueueUnique(r.Context(), jobs.KindYaraCompile, map[string]any{})
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) validateYara(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Content string `json:"content"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if err := s.Analysis.Yara.Validate(r.Context(), in.Content); err != nil {
		httpx.JSON(w, http.StatusOK, map[string]any{"valid": false, "error": err.Error()})
		return nil
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"valid": true})
	return nil
}

func (s *Server) yaraRuleset(w http.ResponseWriter, r *http.Request) error {
	rs := s.Analysis.Yara.Current()
	want, err := s.Analysis.Yara.Versions(r.Context())
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"ruleset": rs, "inputs": want})
	return nil
}
