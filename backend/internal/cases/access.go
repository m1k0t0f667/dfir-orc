package cases

import (
	"context"
	"net/http"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/httpx"
)

// Access to a case (ADR 0021, step 3): a session user reaches a case only as
// one of its members, with the permissions of their role in it. The route
// names the permission (auth.RequiredPerm); a route of the platform needs
// only case.read. Work without a session (jobs, startup) is not limited, nor
// work marked System.

var errNoPermission = httpx.Errorf(http.StatusForbidden, "votre rôle dans ce dossier ne le permet pas")

type systemKey struct{}

// System marks work done for the whole platform on behalf of a request: a
// hunt for a global IOC, counting what uses a profile. It reaches every
// case; its results stay behind the access to each case.
func System(ctx context.Context) context.Context { return context.WithValue(ctx, systemKey{}, true) }

// sessionUser is the user whose access is checked, nil when there is none.
func sessionUser(ctx context.Context) *auth.User {
	if v, _ := ctx.Value(systemKey{}).(bool); v {
		return nil
	}
	return auth.FromContext(ctx)
}

// needed is the permission the current request needs in a case.
func needed(ctx context.Context) string {
	if p := auth.RequiredPerm(ctx); auth.CaseScoped(p) {
		return p
	}
	return auth.PermCaseRead
}

// restrict applies the API token of the request, when the user asked about
// is the one of the request: a token limited to a role keeps only what the
// role holds, in every case too.
func restrict(ctx context.Context, userID int64, perms []string) []string {
	if u := auth.FromContext(ctx); u != nil && u.ID == userID {
		return u.Restrict(perms)
	}
	return perms
}

// Memberships gives the permissions of a user in each case they belong to.
func (m *Manager) Memberships(ctx context.Context, userID int64) (map[int64][]string, error) {
	rows, err := m.DB.Query(ctx, `SELECT cm.case_id, r.all_permissions, r.permissions
		FROM case_members cm JOIN roles r ON r.name = cm.role WHERE cm.user_id = $1`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][]string{}
	for rows.Next() {
		var (
			id    int64
			all   bool
			perms []string
		)
		if err := rows.Scan(&id, &all, &perms); err != nil {
			return nil, err
		}
		out[id] = restrict(ctx, userID, auth.CasePermissions(all, perms))
	}
	return out, rows.Err()
}

// Permissions gives the permissions of a user in a case; nil when they are
// not a member.
func (m *Manager) Permissions(ctx context.Context, caseID, userID int64) ([]string, error) {
	var (
		all   bool
		perms []string
	)
	err := m.DB.QueryRow(ctx, `SELECT r.all_permissions, r.permissions FROM case_members cm JOIN roles r ON r.name = cm.role
		WHERE cm.case_id = $1 AND cm.user_id = $2`, caseID, userID).Scan(&all, &perms)
	if err == pgx.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return restrict(ctx, userID, auth.CasePermissions(all, perms)), nil
}

// Can reports whether the session user holds perm in the case. Without a
// session, everything is allowed.
func (m *Manager) Can(ctx context.Context, caseID int64, perm string) bool {
	u := sessionUser(ctx)
	if u == nil {
		return true
	}
	perms, err := m.Permissions(ctx, caseID, u.ID)
	return err == nil && slices.Contains(perms, perm)
}

// check lets the session user into a case with the permission of the
// request. A case the user does not belong to does not exist for them.
func (m *Manager) check(ctx context.Context, caseID int64) error {
	u := sessionUser(ctx)
	if u == nil {
		return nil
	}
	perms, err := m.Permissions(ctx, caseID, u.ID)
	if err != nil {
		return err
	}
	if perms == nil {
		return pgx.ErrNoRows
	}
	if !slices.Contains(perms, needed(ctx)) {
		return errNoPermission
	}
	return nil
}

// visible keeps the cases the session user may enter with the permission of
// the request, and gives them their permissions in each.
func (m *Manager) visible(ctx context.Context, list []Info) ([]Info, error) {
	u := sessionUser(ctx)
	if u == nil {
		return list, nil
	}
	mine, err := m.Memberships(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	need := needed(ctx)
	out := list[:0:0]
	for _, i := range list {
		if perms, ok := mine[i.ID]; ok && slices.Contains(perms, need) {
			i.Member, i.Permissions = true, perms
			out = append(out, i)
		}
	}
	return out, nil
}

// AddMember makes a user a member of a case, or changes their role in it.
func (m *Manager) AddMember(ctx context.Context, caseID, userID int64, role string, by *int64) error {
	_, err := m.DB.Exec(ctx, `INSERT INTO case_members (case_id, user_id, role, added_by) VALUES ($1,$2,$3,$4)
		ON CONFLICT (case_id, user_id) DO UPDATE SET role = EXCLUDED.role`, caseID, userID, role, by)
	return err
}
