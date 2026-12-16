package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/httpx"
)

// API tokens (ADR 0025): the MCP client and scripts use them instead of a
// password, which an account of the identity provider does not have.

// errTokenForbidden: an API token neither makes other tokens nor changes the
// password. A stolen token must not outlive its revocation.
var errTokenForbidden = httpx.Errorf(http.StatusForbidden, "action impossible avec un jeton d'API : connectez-vous")

const maxTokensPerUser = 20

// sessionOnly refuses a request made with an API token: managing accounts,
// passwords, roles and groups would let a token, once revoked, leave a way
// back in (a new password, a new account, a stronger role).
func sessionOnly(fn httpx.HandlerFunc) httpx.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) error {
		if auth.FromContext(r.Context()).TokenID() != 0 {
			return errTokenForbidden
		}
		return fn(w, r)
	}
}

type apiToken struct {
	ID         int64      `json:"id"`
	UserID     int64      `json:"user_id"`
	Username   string     `json:"username"`
	Name       string     `json:"name"`
	Prefix     string     `json:"prefix"`
	Role       *string    `json:"role"`
	RoleLabel  *string    `json:"role_label"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
	Expired    bool       `json:"expired"`
}

func (s *Server) tokens(ctx context.Context, where string, args ...any) ([]apiToken, error) {
	rows, err := s.DB.Query(ctx, `SELECT t.id, t.user_id, u.username, t.name, t.prefix, t.role, l.label, t.created_at, t.expires_at,
		t.last_used_at, t.expires_at <= now()
		FROM api_tokens t JOIN users u ON u.id = t.user_id LEFT JOIN roles l ON l.name = t.role
		WHERE `+where+` ORDER BY t.created_at DESC`, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (apiToken, error) {
		var t apiToken
		err := row.Scan(&t.ID, &t.UserID, &t.Username, &t.Name, &t.Prefix, &t.Role, &t.RoleLabel, &t.CreatedAt, &t.ExpiresAt,
			&t.LastUsedAt, &t.Expired)
		return t, err
	})
}

// listMyTokens: the tokens of the signed-in account.
func (s *Server) listMyTokens(w http.ResponseWriter, r *http.Request) error {
	u := auth.FromContext(r.Context())
	if u.TokenID() != 0 {
		return errTokenForbidden
	}
	list, err := s.tokens(r.Context(), "t.user_id = $1", u.ID)
	if err != nil {
		return err
	}
	// Roles a token may be limited to: any, since a limit only removes rights.
	rows, err := s.DB.Query(r.Context(), `SELECT name, label FROM roles ORDER BY all_permissions, cardinality(permissions), label`)
	if err != nil {
		return err
	}
	type roleName struct {
		Name  string `json:"name"`
		Label string `json:"label"`
	}
	roles, err := pgx.CollectRows(rows, pgx.RowToStructByPos[roleName])
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"tokens": list, "max_days": s.Cfg.APITokenMaxDays, "roles": roles})
	return nil
}

// listAllTokens: every token, for the managers of accounts.
func (s *Server) listAllTokens(w http.ResponseWriter, r *http.Request) error {
	if auth.FromContext(r.Context()).TokenID() != 0 {
		return errTokenForbidden
	}
	list, err := s.tokens(r.Context(), "true")
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusOK, list)
	return nil
}

func (s *Server) createToken(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Name string  `json:"name"`
		Days int     `json:"days"`
		Role *string `json:"role"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	u := auth.FromContext(ctx)
	if u.TokenID() != 0 {
		return errTokenForbidden
	}
	if in.Name = strings.TrimSpace(in.Name); in.Name == "" || len(in.Name) > 128 {
		return httpx.Errorf(http.StatusBadRequest, "nom du jeton requis (128 caractères au plus)")
	}
	if in.Days < 1 || in.Days > s.Cfg.APITokenMaxDays {
		return httpx.Errorf(http.StatusBadRequest, fmt.Sprintf("durée de validité : de 1 à %d jours", s.Cfg.APITokenMaxDays))
	}
	if in.Role != nil && *in.Role == "" {
		in.Role = nil
	}
	if in.Role != nil {
		// A limit only removes rights: any role will do, as long as it exists.
		var ok bool
		if err := s.DB.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM roles WHERE name=$1)`, *in.Role).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return httpx.Errorf(http.StatusBadRequest, "rôle invalide")
		}
	}
	var n int
	if err := s.DB.QueryRow(ctx, `SELECT count(*) FROM api_tokens WHERE user_id=$1 AND expires_at > now()`, u.ID).Scan(&n); err != nil {
		return err
	}
	if n >= maxTokensPerUser {
		return httpx.Errorf(http.StatusConflict, fmt.Sprintf("%d jetons actifs au plus : révoquez-en un", maxTokensPerUser))
	}
	tok, hash, err := auth.NewAPIToken()
	if err != nil {
		return err
	}
	prefix := tok[:len(auth.APITokenPrefix)+6]
	var t apiToken
	if err := s.DB.QueryRow(ctx, `INSERT INTO api_tokens (user_id, name, prefix, token_hash, role, expires_at)
		VALUES ($1,$2,$3,$4,$5, now() + make_interval(days => $6)) RETURNING id`, u.ID, in.Name, prefix, hash, in.Role, in.Days).Scan(&t.ID); err != nil {
		return err
	}
	list, err := s.tokens(ctx, "t.id = $1", t.ID)
	if err != nil || len(list) != 1 {
		return errors.Join(err, errors.New("jeton introuvable après création"))
	}
	auth.Audit(ctx, s.DB, "token.create", in.Name, map[string]any{"id": t.ID, "prefix": prefix, "role": in.Role, "days": in.Days})
	// The value is given once: only its hash is kept.
	httpx.JSON(w, http.StatusCreated, map[string]any{"token": tok, "info": list[0]})
	return nil
}

// revokeToken: one's own token, or the token of an account one manages.
func (s *Server) revokeToken(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	u := auth.FromContext(ctx)
	if u.TokenID() != 0 {
		return errTokenForbidden
	}
	var owner int64
	err = s.DB.QueryRow(ctx, `SELECT user_id FROM api_tokens WHERE id=$1`, id).Scan(&owner)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.ErrNotFound
	}
	if err != nil {
		return err
	}
	if owner != u.ID {
		if !u.Can(auth.PermUsersManage) {
			return httpx.ErrNotFound
		}
		if err := s.manageableUser(ctx, owner); err != nil {
			return err
		}
	}
	if _, err := s.DB.Exec(ctx, `DELETE FROM api_tokens WHERE id=$1`, id); err != nil {
		return err
	}
	auth.Audit(ctx, s.DB, "token.revoke", "", map[string]any{"id": id, "user_id": owner})
	w.WriteHeader(http.StatusNoContent)
	return nil
}
