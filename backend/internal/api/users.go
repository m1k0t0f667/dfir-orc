package api

import (
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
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

// authConfig tells the sign-in page which methods are offered.
func (s *Server) authConfig(w http.ResponseWriter, r *http.Request) error {
	out := map[string]any{"oidc": nil}
	if s.SSO != nil {
		out["oidc"] = map[string]string{"label": s.SSO.Cfg.Label, "login": "/api/auth/oidc/login"}
	}
	// Who signs in with a password: on, admin (break-glass) or off.
	out["local"] = s.Auth.LocalLogin
	if s.Auth.LocalLogin == "" {
		out["local"] = "on"
	}
	httpx.JSON(w, http.StatusOK, out)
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
	if u.TokenID() != 0 {
		return errTokenForbidden
	}
	var hash string
	if err := s.DB.QueryRow(r.Context(), `SELECT COALESCE(password_hash, '') FROM users WHERE id=$1`, u.ID).Scan(&hash); err != nil {
		return err
	}
	if hash == "" {
		return httpx.Errorf(http.StatusBadRequest, "ce compte se connecte par le fournisseur d'identité, sans mot de passe")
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
	rows, err := s.DB.Query(r.Context(), `SELECT `+auth.UserColumns+` FROM users u JOIN roles r ON r.name=u.role ORDER BY u.username`)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []auth.User{}
	for rows.Next() {
		var u auth.User
		if err := auth.ScanUser(rows, &u); err != nil {
			return err
		}
		u.Permissions = nil // the list shows roles, not permissions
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
	if err := s.grantableRole(r.Context(), in.Role); err != nil {
		return err
	}
	var taken bool
	if err := s.DB.QueryRow(r.Context(), `SELECT EXISTS (SELECT 1 FROM users WHERE lower(username) = lower($1))`, in.Username).Scan(&taken); err != nil {
		return err
	}
	if taken {
		return httpx.Errorf(http.StatusConflict, "cet utilisateur existe déjà")
	}
	hash, err := auth.HashPassword(in.Password)
	if err != nil {
		return err
	}
	var u auth.User
	err = s.DB.QueryRow(r.Context(), `WITH u AS (INSERT INTO users (username, password_hash, role) VALUES ($1,$2,$3)
		RETURNING id, username, role, disabled, created_at, last_login_at)
		SELECT u.id, u.username, u.role, r.label, u.disabled, u.created_at, u.last_login_at FROM u JOIN roles r ON r.name=u.role`,
		in.Username, hash, in.Role).
		Scan(&u.ID, &u.Username, &u.Role, &u.RoleLabel, &u.Disabled, &u.CreatedAt, &u.LastLoginAt)
	if err != nil {
		if strings.Contains(err.Error(), "duplicate") {
			return httpx.Errorf(http.StatusConflict, "cet utilisateur existe déjà")
		}
		return err
	}
	u.HasPassword = true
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
	if id == me.ID && ((in.Role != nil && *in.Role != me.Role) || (in.Disabled != nil && *in.Disabled)) {
		return httpx.Errorf(http.StatusBadRequest, "vous ne pouvez pas changer votre propre rôle ni désactiver votre compte")
	}
	if err := s.manageableUser(r.Context(), id); err != nil {
		return err
	}
	if in.Role != nil {
		if err := s.grantableRole(r.Context(), *in.Role); err != nil {
			return err
		}
		var fromGroups bool
		if err := s.DB.QueryRow(r.Context(), `SELECT EXISTS (SELECT 1 FROM user_identities WHERE user_id=$1)
			AND EXISTS (SELECT 1 FROM oidc_group_roles)`, id).Scan(&fromGroups); err != nil {
			return err
		}
		if fromGroups {
			return httpx.Errorf(http.StatusBadRequest, "le rôle de ce compte suit ses groupes Entra ID : changez la correspondance des groupes")
		}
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
	if err := s.manageableUser(r.Context(), id); err != nil {
		return err
	}
	if _, err := s.DB.Exec(r.Context(), `DELETE FROM users WHERE id=$1`, id); err != nil {
		return err
	}
	auth.Audit(r.Context(), s.DB, "user.delete", "", map[string]any{"id": id})
	w.WriteHeader(http.StatusNoContent)
	return nil
}

type auditRow struct {
	ID        int64          `json:"id"`
	Username  string         `json:"username"`
	Action    string         `json:"action"`
	Target    string         `json:"target"`
	Details   map[string]any `json:"details"`
	CreatedAt time.Time      `json:"created_at"`
}

// listAudit is the log of the platform. Actions on a case only show numbers
// here: their details are in the log of the case.
func (s *Server) listAudit(w http.ResponseWriter, r *http.Request) error {
	return writeAudit(w, r, s.DB, "users")
}

// caseAudit is the detailed log of a case, erased with it.
func (s *Server) caseAudit(w http.ResponseWriter, r *http.Request) error {
	c, err := s.pathCase(r)
	if err != nil {
		return err
	}
	return writeAudit(w, r, c.DB, "people")
}

func writeAudit(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, names string) error {
	rows, err := db.Query(r.Context(), `SELECT a.id, COALESCE(u.username, ''), a.action, a.target, a.details, a.created_at
		FROM audit_log a LEFT JOIN `+names+` u ON u.id=a.user_id ORDER BY a.id DESC LIMIT $1`, httpx.QueryInt(r, "limit", 200, 1000))
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []auditRow{}
	for rows.Next() {
		var e auditRow
		if err := rows.Scan(&e.ID, &e.Username, &e.Action, &e.Target, &e.Details, &e.CreatedAt); err != nil {
			return err
		}
		out = append(out, e)
	}
	httpx.JSON(w, http.StatusOK, out)
	return rows.Err()
}
