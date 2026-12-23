package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/httpx"
	"github.com/hbriffaux/dfir-orc/backend/internal/jobs"
	"github.com/hbriffaux/dfir-orc/backend/internal/settings"
	"github.com/hbriffaux/dfir-orc/backend/internal/sources"
)

type sourceView struct {
	sources.Source
	UpdateAvailable bool `json:"update_available"`
	Updating        bool `json:"updating"`
}

func (s *Server) listSources(w http.ResponseWriter, r *http.Request) error {
	list, err := s.Reg.List(r.Context())
	if err != nil {
		return err
	}
	pending := s.pendingSourceJobs(r.Context())
	out := []sourceView{}
	for _, src := range list {
		out = append(out, sourceView{Source: src, UpdateAvailable: src.UpdateAvailable(), Updating: pending[src.ID] || pending["*"]})
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"sources": out, "roles": sources.Roles})
	return nil
}

func (s *Server) pendingSourceJobs(ctx context.Context) map[string]bool {
	out := map[string]bool{}
	rows, err := s.DB.Query(ctx, `SELECT payload FROM jobs WHERE kind=$1 AND status IN ('queued','running')`, jobs.KindSourcesUpdate)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var p sourcesUpdatePayload
		var raw []byte
		if rows.Scan(&raw) == nil && json.Unmarshal(raw, &p) == nil {
			if p.SourceID == "" {
				out["*"] = true
			} else {
				out[p.SourceID] = true
			}
		}
	}
	return out
}

func (s *Server) createSource(w http.ResponseWriter, r *http.Request) error {
	var in sources.Source
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	in.Enabled = true
	src, err := s.Reg.Create(r.Context(), in)
	if err != nil {
		if strings.Contains(err.Error(), "duplicate") {
			return httpx.Errorf(http.StatusConflict, "une source avec cet identifiant existe déjà")
		}
		return httpx.Errorf(http.StatusBadRequest, err.Error())
	}
	auth.Audit(r.Context(), s.DB, "source.create", src.ID, map[string]any{"role": src.Role, "spec": src.Spec})
	if _, err := s.Q.Enqueue(r.Context(), jobs.KindSourcesUpdate, sourcesUpdatePayload{SourceID: src.ID}); err != nil {
		return err
	}
	httpx.JSON(w, http.StatusCreated, src)
	return nil
}

func (s *Server) patchSource(w http.ResponseWriter, r *http.Request) error {
	var p sources.Patch
	if err := httpx.Decode(r, &p); err != nil {
		return err
	}
	id := r.PathValue("id")
	src, err := s.Reg.Patch(r.Context(), id, p)
	if err != nil {
		return err
	}
	auth.Audit(r.Context(), s.DB, "source.update", id, map[string]any{"enabled": p.Enabled, "auto_update": p.AutoUpdate, "pinned": p.PinnedVersion})
	// A new pin or a re-enabled source that is not installed yet: install it.
	if (p.PinnedVersion != nil && *p.PinnedVersion != "" && *p.PinnedVersion != src.CurrentVersion) ||
		(p.Enabled != nil && *p.Enabled && src.CurrentVersion == "") {
		_, _ = s.Q.EnqueueUnique(r.Context(), jobs.KindSourcesUpdate, sourcesUpdatePayload{SourceID: id})
	}
	httpx.JSON(w, http.StatusOK, src)
	return nil
}

func (s *Server) deleteSource(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	if err := s.Reg.Delete(r.Context(), id); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return httpx.ErrNotFound
		}
		return httpx.Errorf(http.StatusBadRequest, err.Error())
	}
	auth.Audit(r.Context(), s.DB, "source.delete", id, nil)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) updateSource(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	if _, err := s.Reg.Get(r.Context(), id); err != nil {
		return err
	}
	force := r.URL.Query().Get("force") == "1"
	if _, err := s.Q.EnqueueUnique(r.Context(), jobs.KindSourcesUpdate, sourcesUpdatePayload{SourceID: id, Force: force}); err != nil {
		return err
	}
	auth.Audit(r.Context(), s.DB, "source.update_now", id, nil)
	w.WriteHeader(http.StatusAccepted)
	return nil
}

func (s *Server) checkSource(w http.ResponseWriter, r *http.Request) error {
	src, err := s.Reg.Check(r.Context(), r.PathValue("id"))
	if err != nil {
		return httpx.Errorf(http.StatusBadGateway, err.Error())
	}
	httpx.JSON(w, http.StatusOK, sourceView{Source: src, UpdateAvailable: src.UpdateAvailable()})
	return nil
}

func (s *Server) sourceVersions(w http.ResponseWriter, r *http.Request) error {
	v, err := s.Reg.Versions(r.Context(), r.PathValue("id"))
	if err != nil {
		return err
	}
	if v == nil {
		v = []sources.Version{}
	}
	httpx.JSON(w, http.StatusOK, v)
	return nil
}

func (s *Server) activateSource(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Version string `json:"version"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	id := r.PathValue("id")
	if err := s.Reg.Activate(r.Context(), id, in.Version); err != nil {
		return httpx.Errorf(http.StatusBadRequest, err.Error())
	}
	auth.Audit(r.Context(), s.DB, "source.rollback", id, map[string]any{"version": in.Version})
	s.afterSourcesChanged(r.Context(), []string{id})
	src, err := s.Reg.Get(r.Context(), id)
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusOK, src)
	return nil
}

func (s *Server) updateAllSources(w http.ResponseWriter, r *http.Request) error {
	if _, err := s.Q.EnqueueUnique(r.Context(), jobs.KindSourcesUpdate, sourcesUpdatePayload{}); err != nil {
		return err
	}
	auth.Audit(r.Context(), s.DB, "source.update_all", "", nil)
	w.WriteHeader(http.StatusAccepted)
	return nil
}

func (s *Server) checkAllSources(w http.ResponseWriter, r *http.Request) error {
	if _, err := s.Q.EnqueueUnique(r.Context(), jobs.KindSourcesCheck, map[string]any{}); err != nil {
		return err
	}
	w.WriteHeader(http.StatusAccepted)
	return nil
}

type sourcesUpdatePayload struct {
	SourceID string `json:"source_id,omitempty"` // empty: every enabled source
	Force    bool   `json:"force,omitempty"`
	Auto     bool   `json:"auto,omitempty"` // scheduler run: only auto_update sources
}

// UpdateSources is the job handler installing new source versions.
func (s *Server) UpdateSources(ctx context.Context, raw json.RawMessage) error {
	var p sourcesUpdatePayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return err
	}
	var ids []string
	if p.SourceID != "" {
		ids = []string{p.SourceID}
	} else {
		list, err := s.Reg.List(ctx)
		if err != nil {
			return err
		}
		for _, src := range list {
			if src.Enabled && (!p.Auto || src.AutoUpdate || src.CurrentVersion == "") {
				ids = append(ids, src.ID)
			}
		}
	}
	var changed []string
	var errs []string
	for _, id := range ids {
		ok, err := s.Reg.Update(ctx, id, p.Force)
		if err != nil {
			errs = append(errs, id+": "+err.Error())
			continue
		}
		if ok {
			changed = append(changed, id)
		}
	}
	if len(changed) > 0 {
		s.afterSourcesChanged(ctx, changed)
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "\n"))
	}
	return nil
}

// CheckSources is the job handler refreshing "latest version" information.
func (s *Server) CheckSources(ctx context.Context, _ json.RawMessage) error {
	list, err := s.Reg.List(ctx)
	if err != nil {
		return err
	}
	for _, src := range list {
		if src.Enabled {
			_, _ = s.Reg.Check(ctx, src.ID)
		}
	}
	return nil
}

// afterSourcesChanged triggers dependent work once per batch of updates:
// optional re-analysis of collections when detection content changed.
func (s *Server) afterSourcesChanged(ctx context.Context, ids []string) {
	st, err := s.Settings.Get(ctx)
	if err != nil || !st.AutoReanalyze {
		return
	}
	var roles []string
	for _, id := range ids {
		if src, err := s.Reg.Get(ctx, id); err == nil {
			roles = append(roles, src.Role)
		}
	}
	if err := s.Analysis.ReanalyzeAfterUpdate(ctx, roles); err != nil {
		slog.Error("auto re-analysis", "err", err)
	}
}

func (s *Server) getSettings(w http.ResponseWriter, r *http.Request) error {
	st, err := s.Settings.Get(r.Context())
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusOK, st)
	return nil
}

func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) error {
	var in settings.Settings
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	cur, err := s.Settings.Get(r.Context())
	if err != nil {
		return err
	}
	if in.UpdateIntervalHours < 1 || in.UpdateIntervalHours > 24*30 {
		return httpx.Errorf(http.StatusBadRequest, "intervalle entre 1 h et 30 jours")
	}
	in.LastAutoUpdate = cur.LastAutoUpdate
	if err := s.Settings.Put(r.Context(), in); err != nil {
		return err
	}
	auth.Audit(r.Context(), s.DB, "settings.update", "", map[string]any{"auto_update": in.AutoUpdate,
		"interval": in.UpdateIntervalHours, "auto_reanalyze": in.AutoReanalyze})
	httpx.JSON(w, http.StatusOK, in)
	return nil
}

func (s *Server) listJobs(w http.ResponseWriter, r *http.Request) error {
	list, err := s.Q.Recent(r.Context(), httpx.QueryInt(r, "limit", 100, 500))
	if err != nil {
		return err
	}
	list, err = s.visibleJobs(r.Context(), list)
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusOK, list)
	return nil
}

// Scheduler periodically enqueues automatic source updates.
func (s *Server) Scheduler(ctx context.Context) {
	tick := time.NewTicker(5 * time.Minute)
	defer tick.Stop()
	for {
		s.maybeAutoUpdate(ctx)
		s.Q.Cleanup(ctx, 30*24*time.Hour)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (s *Server) maybeAutoUpdate(ctx context.Context) {
	st, err := s.Settings.Get(ctx)
	if err != nil || !st.AutoUpdate {
		return
	}
	interval := time.Duration(st.UpdateIntervalHours) * time.Hour
	if st.LastAutoUpdate != nil && time.Since(*st.LastAutoUpdate) < interval {
		return
	}
	if _, err := s.Q.EnqueueUnique(ctx, jobs.KindSourcesUpdate, sourcesUpdatePayload{Auto: true}); err != nil {
		slog.Error("schedule auto update", "err", err)
		return
	}
	now := time.Now().UTC()
	st.LastAutoUpdate = &now
	_ = s.Settings.Put(ctx, st)
	slog.Info("automatic source update scheduled", "next_in", interval)
}
