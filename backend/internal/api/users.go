package api

import (
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/httpx"
)

func (s *Server) login(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	u, err := s.Auth.Login(r.Context(), w, in.Username, in.Password)
	if err != nil {
		auth.Audit(r.Context(), s.DB, "login.failed", in.Username, map[string]any{"ip": r.RemoteAddr})
		return err
	}
	httpx.JSON(w, http.StatusOK, u)
	return nil
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) error {
	s.Auth.Logout(r.Context(), w, r)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) error {
	httpx.JSON(w, http.StatusOK, auth.FromContext(r.Context()))
	return nil
}

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	u := auth.FromContext(r.Context())
	var hash string
	if err := s.DB.QueryRow(r.Context(), `SELECT password_hash FROM users WHERE id=$1`, u.ID).Scan(&hash); err != nil {
		return err
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(in.Current)) != nil {
		return httpx.Errorf(http.StatusBadRequest, "mot de passe actuel incorrect")
	}
	nh, err := auth.HashPassword(in.New)
	if err != nil {
		return err
	}
	if _, err := s.DB.Exec(r.Context(), `UPDATE users SET password_hash=$2 WHERE id=$1`, u.ID, nh); err != nil {
		return err
	}
	auth.Audit(r.Context(), s.DB, "user.password", u.Username, nil)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) error {
	rows, err := s.DB.Query(r.Context(), `SELECT id, username, role, disabled, created_at, last_login_at FROM users ORDER BY username`)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []auth.User{}
	for rows.Next() {
		var u auth.User
		if err := rows.Scan(&u.ID, &u.Username, &u.Role, &u.Disabled, &u.CreatedAt, &u.LastLoginAt); err != nil {
			return err
		}
		out = append(out, u)
	}
	httpx.JSON(w, http.StatusOK, out)
	return rows.Err()
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Role     string `json:"role"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	in.Username = strings.TrimSpace(in.Username)
	if len(in.Username) < 2 || len(in.Username) > 64 {
		return httpx.Errorf(http.StatusBadRequest, "nom d'utilisateur invalide")
	}
	if !auth.ValidRole(in.Role) {
		return httpx.Errorf(http.StatusBadRequest, "rôle invalide")
	}
	hash, err := auth.HashPassword(in.Password)
	if err != nil {
		return err
	}
	var u auth.User
	err = s.DB.QueryRow(r.Context(), `INSERT INTO users (username, password_hash, role) VALUES ($1,$2,$3)
		RETURNING id, username, role, disabled, created_at, last_login_at`, in.Username, hash, in.Role).
		Scan(&u.ID, &u.Username, &u.Role, &u.Disabled, &u.CreatedAt, &u.LastLoginAt)
	if err != nil {
		if strings.Contains(err.Error(), "duplicate") {
			return httpx.Errorf(http.StatusConflict, "cet utilisateur existe déjà")
		}
		return err
	}
	auth.Audit(r.Context(), s.DB, "user.create", u.Username, map[string]any{"role": u.Role})
	httpx.JSON(w, http.StatusCreated, u)
	return nil
}

func (s *Server) updateUser(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		Role     *string `json:"role"`
		Disabled *bool   `json:"disabled"`
		Password *string `json:"password"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	me := auth.FromContext(r.Context())
	if id == me.ID && ((in.Role != nil && *in.Role != auth.RoleAdmin) || (in.Disabled != nil && *in.Disabled)) {
		return httpx.Errorf(http.StatusBadRequest, "vous ne pouvez pas retirer vos propres droits d'administration")
	}
	if in.Role != nil && !auth.ValidRole(*in.Role) {
		return httpx.Errorf(http.StatusBadRequest, "rôle invalide")
	}
	var hash *string
	if in.Password != nil && *in.Password != "" {
		h, err := auth.HashPassword(*in.Password)
		if err != nil {
			return err
		}
		hash = &h
	}
	tag, err := s.DB.Exec(r.Context(), `UPDATE users SET role=COALESCE($2, role), disabled=COALESCE($3, disabled),
		password_hash=COALESCE($4, password_hash) WHERE id=$1`, id, in.Role, in.Disabled, hash)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return httpx.ErrNotFound
	}
	if (in.Disabled != nil && *in.Disabled) || hash != nil {
		_, _ = s.DB.Exec(r.Context(), `DELETE FROM sessions WHERE user_id=$1`, id)
	}
	auth.Audit(r.Context(), s.DB, "user.update", "", map[string]any{"id": id, "role": in.Role, "disabled": in.Disabled, "password_reset": hash != nil})
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		return err
	}
	if id == auth.FromContext(r.Context()).ID {
		return httpx.Errorf(http.StatusBadRequest, "vous ne pouvez pas supprimer votre propre compte")
	}
	if _, err := s.DB.Exec(r.Context(), `DELETE FROM users WHERE id=$1`, id); err != nil {
		return err
	}
	auth.Audit(r.Context(), s.DB, "user.delete", "", map[string]any{"id": id})
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) listAudit(w http.ResponseWriter, r *http.Request) error {
	rows, err := s.DB.Query(r.Context(), `SELECT a.id, COALESCE(u.username, ''), a.action, a.target, a.details, a.created_at
		FROM audit_log a LEFT JOIN users u ON u.id=a.user_id ORDER BY a.id DESC LIMIT $1`, httpx.QueryInt(r, "limit", 200, 1000))
	if err != nil {
		return err
	}
	defer rows.Close()
	type entry struct {
		ID        int64          `json:"id"`
		Username  string         `json:"username"`
		Action    string         `json:"action"`
		Target    string         `json:"target"`
		Details   map[string]any `json:"details"`
		CreatedAt time.Time      `json:"created_at"`
	}
	out := []entry{}
	for rows.Next() {
		var e entry
		if err := rows.Scan(&e.ID, &e.Username, &e.Action, &e.Target, &e.Details, &e.CreatedAt); err != nil {
			return err
		}
		out = append(out, e)
	}
	httpx.JSON(w, http.StatusOK, out)
	return rows.Err()
}
