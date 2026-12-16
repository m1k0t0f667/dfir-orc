package api

import (
	"fmt"
	"net/http"

	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/cases"
	"github.com/hbriffaux/dfir-orc/backend/internal/httpx"
	"github.com/hbriffaux/dfir-orc/backend/internal/purge"
)

// Verified deletions (ADR 0021).

func (s *Server) requestDeletion(w http.ResponseWriter, r *http.Request, kind, confirm string) error {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		return err
	}
	u := auth.FromContext(r.Context())
	var c *cases.Case
	if kind == purge.KindCase {
		if _, err := s.Cases.Info(r.Context(), id); err != nil {
			return err
		}
	} else {
		if c, err = s.Cases.ForItem(r.Context(), kind, id); err != nil {
			return err
		}
	}
	d, err := s.Purge.Request(r.Context(), kind, id, confirm, u.ID, u.Username)
	if err != nil {
		return err
	}
	details := map[string]any{"id": id, "deletion": d.ID}
	if c != nil {
		s.Cases.Audit(r.Context(), c, kind+".delete", "", details)
	} else {
		auth.Audit(r.Context(), s.DB, kind+".delete", "", details)
	}
	httpx.JSON(w, http.StatusAccepted, d)
	return nil
}

func (s *Server) deleteCase(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Name string `json:"name"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return httpx.Errorf(http.StatusBadRequest, "saisissez le nom du dossier pour confirmer")
	}
	return s.requestDeletion(w, r, purge.KindCase, in.Name)
}

func (s *Server) deleteCollection(w http.ResponseWriter, r *http.Request) error {
	return s.requestDeletion(w, r, purge.KindCollection, "")
}

func (s *Server) deleteCollector(w http.ResponseWriter, r *http.Request) error {
	return s.requestDeletion(w, r, purge.KindCollector, "")
}

func (s *Server) listDeletions(w http.ResponseWriter, r *http.Request) error {
	items, err := s.Purge.List(r.Context(), httpx.QueryInt(r, "limit", 20, 200))
	if err != nil {
		return err
	}
	orphans, err := s.Purge.Orphans(r.Context())
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"items": items, "orphans": orphans})
	return nil
}

func (s *Server) retryDeletion(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		return err
	}
	d, err := s.Purge.Retry(r.Context(), id)
	if err != nil {
		return err
	}
	auth.Audit(r.Context(), s.DB, "deletion.retry", "", map[string]any{"id": id})
	httpx.JSON(w, http.StatusAccepted, d)
	return nil
}

func (s *Server) deletionReport(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		return err
	}
	d, err := s.Purge.Get(r.Context(), id)
	if err != nil {
		return err
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="suppression-%d.md"`, d.ID))
	_, err = w.Write([]byte(purge.Certificate(d)))
	return err
}

func (s *Server) eraseOrphans(w http.ResponseWriter, r *http.Request) error {
	done, err := s.Purge.EraseOrphans(r.Context())
	if len(done) > 0 {
		auth.Audit(r.Context(), s.DB, "deletion.orphans", "", map[string]any{"dirs": done})
	}
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"erased": done})
	return nil
}
