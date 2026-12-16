package api

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/httpx"
)

// Groups of the identity provider mapped to roles of the platform (ADR
// 0024). A delegated manager of accounts reads them; only an administrator
// changes them. Once one exists, only the members of a mapped group sign in, and
// the first matching row gives their role at each sign-in.

type groupRole struct {
	ID        int64  `json:"id"`
	Value     string `json:"value"`
	Label     string `json:"label"`
	Role      string `json:"role"`
	RoleLabel string `json:"role_label"`
	Position  int    `json:"position"`
	Accounts  int    `json:"accounts"` // accounts seen in this group at their last sign-in
}

type seenGroup struct {
	Value    string `json:"value"`
	Accounts int    `json:"accounts"`
}

func (s *Server) listGroupRoles(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	rows, err := s.DB.Query(ctx, `SELECT g.id, g.value, g.label, g.role, r.label, g.position,
		(SELECT count(*) FROM user_identities i WHERE g.value = ANY(i.groups))
		FROM oidc_group_roles g JOIN roles r ON r.name = g.role ORDER BY g.position, g.id`)
	if err != nil {
		return err
	}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (groupRole, error) {
		var g groupRole
		err := row.Scan(&g.ID, &g.Value, &g.Label, &g.Role, &g.RoleLabel, &g.Position, &g.Accounts)
		return g, err
	})
	if err != nil {
		return err
	}
	// Groups seen at sign-in and not mapped yet: Entra ID gives object ids.
	rows, err = s.DB.Query(ctx, `SELECT g, count(*) FROM user_identities i, unnest(i.groups) g
		WHERE NOT EXISTS (SELECT 1 FROM oidc_group_roles m WHERE m.value = g) GROUP BY g ORDER BY count(*) DESC, g LIMIT 200`)
	if err != nil {
		return err
	}
	seen, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (seenGroup, error) {
		var g seenGroup
		err := row.Scan(&g.Value, &g.Accounts)
		return g, err
	})
	if err != nil {
		return err
	}
	claim := ""
	if s.SSO != nil {
		claim = s.SSO.Cfg.GroupsClaim
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"claim": claim, "mappings": list, "seen": seen})
	return nil
}

type groupRoleInput struct {
	Value *string `json:"value"`
	Label *string `json:"label"`
	Role  *string `json:"role"`
}

func (in *groupRoleInput) check() error {
	if in.Value != nil {
		if *in.Value = strings.TrimSpace(*in.Value); *in.Value == "" || len(*in.Value) > 256 {
			return httpx.Errorf(http.StatusBadRequest, "identifiant de groupe invalide")
		}
	}
	if in.Label != nil {
		if *in.Label = strings.TrimSpace(*in.Label); len(*in.Label) > 128 {
			return httpx.Errorf(http.StatusBadRequest, "libellé trop long")
		}
	}
	return nil
}

// groupsAdmin: a mapping gives roles to accounts of the directory, the
// strongest ones included (a new first mapping locks out everyone else, a
// new order changes who gets which role). Only a holder of every
// permission edits them, not a delegated manager of accounts.
func groupsAdmin(ctx context.Context) error {
	if !auth.FromContext(ctx).CanGrant(true, nil) {
		return httpx.Errorf(http.StatusForbidden, "seul un administrateur (toutes les permissions) gère les groupes du fournisseur d'identité")
	}
	return nil
}

func groupConflict(err error) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23505" {
		return httpx.Errorf(http.StatusConflict, "ce groupe a déjà une correspondance")
	}
	return err
}

// editableGroupRole refuses a mapping to a role holding permissions the
// user lacks: they could not have created it.
func (s *Server) editableGroupRole(ctx context.Context, id int64) (string, error) {
	var role string
	err := s.DB.QueryRow(ctx, `SELECT role FROM oidc_group_roles WHERE id=$1`, id).Scan(&role)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", httpx.ErrNotFound
	}
	if err != nil {
		return "", err
	}
	return role, groupsAdmin(ctx)
}

func (s *Server) createGroupRole(w http.ResponseWriter, r *http.Request) error {
	var in groupRoleInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if in.Value == nil || in.Role == nil {
		return httpx.Errorf(http.StatusBadRequest, "groupe et rôle requis")
	}
	if in.Label == nil {
		in.Label = new(string)
	}
	if err := in.check(); err != nil {
		return err
	}
	ctx := r.Context()
	if err := groupsAdmin(ctx); err != nil {
		return err
	}
	if err := s.grantableRole(ctx, *in.Role); err != nil {
		return err
	}
	var id int64
	if err := s.DB.QueryRow(ctx, `INSERT INTO oidc_group_roles (value, label, role, position)
		VALUES ($1, $2, $3, (SELECT COALESCE(max(position), 0) + 1 FROM oidc_group_roles)) RETURNING id`,
		*in.Value, *in.Label, *in.Role).Scan(&id); err != nil {
		return groupConflict(err)
	}
	auth.Audit(ctx, s.DB, "sso.group.create", *in.Label, map[string]any{"id": id, "group": *in.Value, "role": *in.Role})
	httpx.JSON(w, http.StatusCreated, map[string]any{"id": id})
	return nil
}

func (s *Server) updateGroupRole(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		return err
	}
	var in groupRoleInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if err := in.check(); err != nil {
		return err
	}
	ctx := r.Context()
	before, err := s.editableGroupRole(ctx, id)
	if err != nil {
		return err
	}
	if in.Role != nil {
		if err := s.grantableRole(ctx, *in.Role); err != nil {
			return err
		}
	}
	if _, err := s.DB.Exec(ctx, `UPDATE oidc_group_roles SET value=COALESCE($2, value), label=COALESCE($3, label), role=COALESCE($4, role)
		WHERE id=$1`, id, in.Value, in.Label, in.Role); err != nil {
		return groupConflict(err)
	}
	auth.Audit(ctx, s.DB, "sso.group.update", "", map[string]any{"id": id, "group": in.Value, "before": before, "role": in.Role})
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) deleteGroupRole(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	role, err := s.editableGroupRole(ctx, id)
	if err != nil {
		return err
	}
	if _, err := s.DB.Exec(ctx, `DELETE FROM oidc_group_roles WHERE id=$1`, id); err != nil {
		return err
	}
	auth.Audit(ctx, s.DB, "sso.group.delete", "", map[string]any{"id": id, "role": role})
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// orderGroupRoles sets the order in which the mappings are tried.
func (s *Server) orderGroupRoles(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		IDs []int64 `json:"ids"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	if err := groupsAdmin(ctx); err != nil {
		return err
	}
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM oidc_group_roles`).Scan(&n); err != nil {
		return err
	}
	if n != len(in.IDs) || len(slices.Compact(slices.Sorted(slices.Values(in.IDs)))) != n {
		return httpx.Errorf(http.StatusBadRequest, "donnez l'ordre de toutes les correspondances")
	}
	for i, id := range in.IDs {
		tag, err := tx.Exec(ctx, `UPDATE oidc_group_roles SET position=$2 WHERE id=$1`, id, i+1)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return httpx.Errorf(http.StatusBadRequest, "correspondance inconnue")
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	auth.Audit(ctx, s.DB, "sso.group.order", "", map[string]any{"ids": in.IDs})
	w.WriteHeader(http.StatusNoContent)
	return nil
}
