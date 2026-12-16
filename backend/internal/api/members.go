package api

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/cases"
	"github.com/hbriffaux/dfir-orc/backend/internal/httpx"
)

// Members of a case (ADR 0021, step 3). Nobody gives, in a case, more than
// they hold in it; a holder of cases.admin gives what their platform role
// allows, and may join any case, which the log of the case records.

type member struct {
	UserID    int64     `json:"user_id"`
	Username  string    `json:"username"`
	Disabled  bool      `json:"disabled"`
	Role      string    `json:"role"`
	RoleLabel string    `json:"role_label"`
	AddedBy   string    `json:"added_by"`
	AddedAt   time.Time `json:"added_at"`
}

type roleChoice struct {
	Name        string `json:"name"`
	Label       string `json:"label"`
	Description string `json:"description"`
}

// granter tells which roles the session user may give in a case.
type granter struct {
	admin bool     // cases.admin: the role on the platform decides
	perms []string // permissions of the user in the case
	user  *auth.User
}

func (s *Server) granter(ctx context.Context, caseID int64) (granter, error) {
	u := auth.FromContext(ctx)
	perms, err := s.Cases.Permissions(ctx, caseID, u.ID)
	return granter{admin: u.Can(auth.PermCasesAdmin), perms: perms, user: u}, err
}

func (g granter) allows(all bool, perms []string) bool {
	if g.admin && g.user.CanGrant(all, perms) {
		return true
	}
	return g.perms != nil && containsEvery(g.perms, auth.CasePermissions(all, perms))
}

func containsEvery(have, want []string) bool {
	for _, p := range want {
		if !slices.Contains(have, p) {
			return false
		}
	}
	return true
}

// grantableInCase loads a role and checks that g may give it.
func (s *Server) grantableInCase(ctx context.Context, g granter, name string) error {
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
	if !g.allows(all, perms) {
		return httpx.Errorf(http.StatusForbidden, "ce rôle donne dans le dossier des permissions que vous n'y avez pas")
	}
	return nil
}

// manageableMember checks that the member exists and holds nothing g lacks.
func (s *Server) manageableMember(ctx context.Context, g granter, caseID, userID int64) (string, error) {
	var (
		name  string
		all   bool
		perms []string
	)
	err := s.DB.QueryRow(ctx, `SELECT u.username, r.all_permissions, r.permissions FROM case_members cm
		JOIN users u ON u.id = cm.user_id JOIN roles r ON r.name = cm.role WHERE cm.case_id=$1 AND cm.user_id=$2`, caseID, userID).
		Scan(&name, &all, &perms)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", httpx.ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if !g.allows(all, perms) {
		return "", httpx.Errorf(http.StatusForbidden, "ce membre a dans le dossier des permissions que vous n'y avez pas")
	}
	return name, nil
}

func (s *Server) listMembers(w http.ResponseWriter, r *http.Request) error {
	c, err := s.pathCase(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	rows, err := s.DB.Query(ctx, `SELECT u.id, u.username, u.disabled, cm.role, r.label, COALESCE(a.username, ''), cm.added_at
		FROM case_members cm JOIN users u ON u.id = cm.user_id JOIN roles r ON r.name = cm.role
		LEFT JOIN users a ON a.id = cm.added_by WHERE cm.case_id = $1 ORDER BY u.username`, c.ID)
	if err != nil {
		return err
	}
	members, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (member, error) {
		var m member
		err := row.Scan(&m.UserID, &m.Username, &m.Disabled, &m.Role, &m.RoleLabel, &m.AddedBy, &m.AddedAt)
		return m, err
	})
	if err != nil {
		return err
	}
	// The roles the user may give here, if they manage the members.
	choices := []roleChoice{}
	if s.Cases.Can(ctx, c.ID, auth.PermCaseMembers) {
		g, err := s.granter(ctx, c.ID)
		if err != nil {
			return err
		}
		rows, err := s.DB.Query(ctx, `SELECT name, label, description, all_permissions, permissions FROM roles ORDER BY builtin DESC, label`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				x     roleChoice
				all   bool
				perms []string
			)
			if err := rows.Scan(&x.Name, &x.Label, &x.Description, &all, &perms); err != nil {
				return err
			}
			if g.allows(all, perms) {
				choices = append(choices, x)
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"members": members, "roles": choices})
	return nil
}

func (s *Server) addMember(w http.ResponseWriter, r *http.Request) error {
	c, err := s.pathCase(r)
	if err != nil {
		return err
	}
	var in struct {
		UserID int64  `json:"user_id"`
		Role   string `json:"role"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	g, err := s.granter(ctx, c.ID)
	if err != nil {
		return err
	}
	if err := s.grantableInCase(ctx, g, in.Role); err != nil {
		return err
	}
	var name string
	if err := s.DB.QueryRow(ctx, `SELECT username FROM users WHERE id=$1 AND NOT disabled`, in.UserID).Scan(&name); errors.Is(err, pgx.ErrNoRows) {
		return httpx.Errorf(http.StatusBadRequest, "compte introuvable ou désactivé")
	} else if err != nil {
		return err
	}
	if _, err := s.manageableMember(ctx, g, c.ID, in.UserID); err != nil && !errors.Is(err, httpx.ErrNotFound) {
		return err // already a member, with more than the user holds
	}
	me := g.user.ID
	if err := s.Cases.AddMember(ctx, c.ID, in.UserID, in.Role, &me); err != nil {
		return err
	}
	s.Cases.Audit(ctx, c, "member.add", name, map[string]any{"user_id": in.UserID, "role": in.Role})
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) updateMember(w http.ResponseWriter, r *http.Request) error {
	c, err := s.pathCase(r)
	if err != nil {
		return err
	}
	uid, err := httpx.PathID(r, "user")
	if err != nil {
		return err
	}
	var in struct {
		Role string `json:"role"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	g, err := s.granter(ctx, c.ID)
	if err != nil {
		return err
	}
	if uid == g.user.ID {
		return httpx.Errorf(http.StatusBadRequest, "vous ne pouvez pas changer votre propre rôle dans le dossier")
	}
	name, err := s.manageableMember(ctx, g, c.ID, uid)
	if err != nil {
		return err
	}
	if err := s.grantableInCase(ctx, g, in.Role); err != nil {
		return err
	}
	if _, err := s.DB.Exec(ctx, `UPDATE case_members SET role=$3 WHERE case_id=$1 AND user_id=$2`, c.ID, uid, in.Role); err != nil {
		return err
	}
	s.Cases.Audit(ctx, c, "member.update", name, map[string]any{"user_id": uid, "role": in.Role})
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) removeMember(w http.ResponseWriter, r *http.Request) error {
	uid, err := httpx.PathID(r, "user")
	if err != nil {
		return err
	}
	ctx := r.Context()
	me := auth.FromContext(ctx)
	var c *cases.Case
	if uid == me.ID {
		// Anyone may leave a case.
		if c, err = s.Cases.Open(cases.System(ctx), mustPathID(r, "case")); err != nil {
			return err
		}
		if perms, err := s.Cases.Permissions(ctx, c.ID, me.ID); err != nil || perms == nil {
			return httpx.ErrNotFound
		}
	} else {
		if c, err = s.pathCase(r); err != nil {
			return err
		}
		g, err := s.granter(ctx, c.ID)
		if err != nil {
			return err
		}
		if _, err := s.manageableMember(ctx, g, c.ID, uid); err != nil {
			return err
		}
	}
	var name string
	if err := s.DB.QueryRow(ctx, `DELETE FROM case_members cm USING users u WHERE u.id = cm.user_id AND cm.case_id=$1 AND cm.user_id=$2
		RETURNING u.username`, c.ID, uid).Scan(&name); errors.Is(err, pgx.ErrNoRows) {
		return httpx.ErrNotFound
	} else if err != nil {
		return err
	}
	s.Cases.Audit(ctx, c, "member.remove", name, map[string]any{"user_id": uid})
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func mustPathID(r *http.Request, name string) int64 {
	id, _ := httpx.PathID(r, name)
	return id
}

// joinCase adds a holder of cases.admin to a case they do not belong to.
// The members see it in the log of the case.
func (s *Server) joinCase(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.PathID(r, "case")
	if err != nil {
		return err
	}
	var in struct {
		Role string `json:"role"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if in.Role == "" {
		in.Role = auth.RoleLead
	}
	ctx := r.Context()
	u := auth.FromContext(ctx)
	if _, err := s.Cases.Open(cases.System(ctx), id); err != nil {
		return err
	}
	if perms, err := s.Cases.Permissions(ctx, id, u.ID); err != nil {
		return err
	} else if perms != nil {
		return httpx.Errorf(http.StatusConflict, "vous êtes déjà membre de ce dossier")
	}
	if err := s.grantableInCase(ctx, granter{admin: true, user: u}, in.Role); err != nil {
		return err
	}
	if err := s.Cases.AddMember(ctx, id, u.ID, in.Role, &u.ID); err != nil {
		return err
	}
	c, err := s.Cases.Open(ctx, id)
	if err != nil {
		return err
	}
	s.Cases.Audit(ctx, c, "case.join", u.Username, map[string]any{"user_id": u.ID, "role": in.Role})
	return s.writeCase(w, r, http.StatusOK, id)
}
