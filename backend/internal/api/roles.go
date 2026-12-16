package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/httpx"
)

// Roles are sets of permissions (ADR 0023). Built-in roles are rewritten at
// startup and cannot be edited here.

type role struct {
	Name           string    `json:"name"`
	Label          string    `json:"label"`
	Description    string    `json:"description"`
	Builtin        bool      `json:"builtin"`
	AllPermissions bool      `json:"all_permissions"`
	Permissions    []string  `json:"permissions"`
	Users          int       `json:"users"`
	Memberships    int       `json:"memberships"` // members of a case with this role
	UpdatedAt      time.Time `json:"updated_at"`
}

const roleColumns = `r.name, r.label, r.description, r.builtin, r.all_permissions, r.permissions, r.updated_at,
	(SELECT count(*) FROM users u WHERE u.role=r.name), (SELECT count(*) FROM case_members m WHERE m.role=r.name)`

func scanRole(row pgx.Row) (role, error) {
	var x role
	err := row.Scan(&x.Name, &x.Label, &x.Description, &x.Builtin, &x.AllPermissions, &x.Permissions, &x.UpdatedAt, &x.Users, &x.Memberships)
	if x.AllPermissions {
		x.Permissions = auth.AllPermissions()
	}
	return x, err
}

func (s *Server) listPermissions(w http.ResponseWriter, r *http.Request) error {
	httpx.JSON(w, http.StatusOK, auth.Permissions)
	return nil
}

func (s *Server) listRoles(w http.ResponseWriter, r *http.Request) error {
	rows, err := s.DB.Query(r.Context(), `SELECT `+roleColumns+` FROM roles r ORDER BY r.builtin DESC, r.label`)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []role{}
	for rows.Next() {
		x, err := scanRole(rows)
		if err != nil {
			return err
		}
		out = append(out, x)
	}
	httpx.JSON(w, http.StatusOK, out)
	return rows.Err()
}

type roleInput struct {
	Label       *string   `json:"label"`
	Description *string   `json:"description"`
	Permissions *[]string `json:"permissions"`
}

func (in *roleInput) check() error {
	if in.Label != nil {
		*in.Label = strings.TrimSpace(*in.Label)
		if len(*in.Label) < 2 || len(*in.Label) > 64 {
			return httpx.Errorf(http.StatusBadRequest, "nom de rôle invalide (2 à 64 caractères)")
		}
	}
	if in.Description != nil {
		*in.Description = strings.TrimSpace(*in.Description)
		if len(*in.Description) > 300 {
			return httpx.Errorf(http.StatusBadRequest, "description trop longue")
		}
	}
	if in.Permissions != nil {
		for _, p := range *in.Permissions {
			if !auth.ValidPermission(p) {
				return httpx.Errorf(http.StatusBadRequest, "permission inconnue : "+p)
			}
		}
		slices.Sort(*in.Permissions)
		*in.Permissions = slices.Compact(*in.Permissions)
	}
	return nil
}

func roleConflict(err error) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23505" {
		return httpx.Errorf(http.StatusConflict, "un rôle porte déjà ce nom")
	}
	return err
}

func (s *Server) createRole(w http.ResponseWriter, r *http.Request) error {
	var in roleInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if in.Label == nil {
		return httpx.Errorf(http.StatusBadRequest, "nom de rôle requis")
	}
	if in.Permissions == nil {
		in.Permissions = &[]string{}
	}
	if in.Description == nil {
		in.Description = new(string)
	}
	if err := in.check(); err != nil {
		return err
	}
	if !auth.FromContext(r.Context()).CanGrant(false, *in.Permissions) {
		return httpx.Errorf(http.StatusForbidden, "un rôle ne peut pas avoir de permission que vous n'avez pas")
	}
	buf := make([]byte, 5)
	_, _ = rand.Read(buf)
	x, err := scanRole(s.DB.QueryRow(r.Context(), `INSERT INTO roles AS r (name, label, description, permissions) VALUES ($1,$2,$3,$4)
		RETURNING `+roleColumns, "custom-"+hex.EncodeToString(buf), *in.Label, *in.Description, *in.Permissions))
	if err != nil {
		return roleConflict(err)
	}
	auth.Audit(r.Context(), s.DB, "role.create", x.Label, map[string]any{"name": x.Name, "permissions": x.Permissions})
	httpx.JSON(w, http.StatusCreated, x)
	return nil
}

// editableRole loads a custom role that the user may change: one that holds
// no permission the user lacks.
func (s *Server) editableRole(ctx context.Context, name string) (role, error) {
	x, err := scanRole(s.DB.QueryRow(ctx, `SELECT `+roleColumns+` FROM roles r WHERE r.name=$1`, name))
	if errors.Is(err, pgx.ErrNoRows) {
		return x, httpx.ErrNotFound
	}
	if err != nil {
		return x, err
	}
	if x.Builtin {
		return x, httpx.Errorf(http.StatusBadRequest, "un rôle intégré ne se modifie pas : dupliquez-le")
	}
	if !auth.FromContext(ctx).CanGrant(x.AllPermissions, x.Permissions) {
		return x, httpx.Errorf(http.StatusForbidden, "ce rôle a des permissions que vous n'avez pas")
	}
	return x, nil
}

func (s *Server) updateRole(w http.ResponseWriter, r *http.Request) error {
	var in roleInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if err := in.check(); err != nil {
		return err
	}
	ctx := r.Context()
	old, err := s.editableRole(ctx, r.PathValue("name"))
	if err != nil {
		return err
	}
	if in.Permissions != nil && !auth.FromContext(ctx).CanGrant(false, *in.Permissions) {
		return httpx.Errorf(http.StatusForbidden, "un rôle ne peut pas avoir de permission que vous n'avez pas")
	}
	x, err := scanRole(s.DB.QueryRow(ctx, `UPDATE roles r SET label=COALESCE($2, label), description=COALESCE($3, description),
		permissions=COALESCE($4, permissions), updated_at=now() WHERE name=$1 RETURNING `+roleColumns,
		old.Name, in.Label, in.Description, in.Permissions))
	if err != nil {
		return roleConflict(err)
	}
	auth.Audit(ctx, s.DB, "role.update", x.Label, map[string]any{"name": x.Name, "before": old.Permissions, "permissions": x.Permissions})
	httpx.JSON(w, http.StatusOK, x)
	return nil
}

func (s *Server) deleteRole(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	x, err := s.editableRole(ctx, r.PathValue("name"))
	if err != nil {
		return err
	}
	if x.Users > 0 || x.Memberships > 0 {
		return httpx.Errorf(http.StatusConflict, "ce rôle est attribué à des comptes ou à des membres de dossier : changez d'abord leur rôle")
	}
	if _, err := s.DB.Exec(ctx, `DELETE FROM roles WHERE name=$1 AND NOT builtin`, x.Name); err != nil {
		var pe *pgconn.PgError
		if errors.As(err, &pe) && pe.Code == "23503" {
			return httpx.Errorf(http.StatusConflict, "ce rôle est attribué à des comptes : changez d'abord leur rôle")
		}
		return err
	}
	auth.Audit(ctx, s.DB, "role.delete", x.Label, map[string]any{"name": x.Name})
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// grantableRole checks that the role exists and that the session user may
// give it.
func (s *Server) grantableRole(ctx context.Context, name string) error {
	var (
		all   bool
		perms []string
	)
	err := s.DB.QueryRow(ctx, `SELECT all_permissions, permissions FROM roles WHERE name=$1`, name).Scan(&all, &perms)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.Errorf(http.StatusBadRequest, "rôle invalide")
	}
	if err != nil {
		return err
	}
	if !auth.FromContext(ctx).CanGrant(all, perms) {
		return httpx.Errorf(http.StatusForbidden, "vous ne pouvez pas attribuer un rôle qui a des permissions que vous n'avez pas")
	}
	return nil
}

// manageableUser refuses to act on an account whose role holds permissions
// the session user lacks: a delegated manager cannot take over an admin.
func (s *Server) manageableUser(ctx context.Context, id int64) error {
	var (
		all   bool
		perms []string
	)
	err := s.DB.QueryRow(ctx, `SELECT r.all_permissions, r.permissions FROM users u JOIN roles r ON r.name=u.role WHERE u.id=$1`, id).Scan(&all, &perms)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.ErrNotFound
	}
	if err != nil {
		return err
	}
	if !auth.FromContext(ctx).CanGrant(all, perms) {
		return httpx.Errorf(http.StatusForbidden, "ce compte a des permissions que vous n'avez pas")
	}
	return nil
}
