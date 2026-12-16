// Package auth implements users, roles, permissions, cookie sessions and
// API tokens.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"

	"github.com/hbriffaux/dfir-orc/backend/internal/httpx"
)

const (
	cookieName = "dfirlab_session"
	// CSRFHeader must be present on every state-changing request. Browsers
	// cannot add it cross-origin without a CORS preflight, which we never allow.
	CSRFHeader = "X-Requested-With"
)

type User struct {
	ID          int64      `json:"id"`
	Username    string     `json:"username"`
	Role        string     `json:"role"`
	RoleLabel   string     `json:"role_label"`
	Disabled    bool       `json:"disabled"`
	CreatedAt   time.Time  `json:"created_at"`
	LastLoginAt *time.Time `json:"last_login_at"`
	DisplayName string     `json:"display_name"`
	Email       string     `json:"email"`
	// HasPassword: the account signs in with a password; SSO: through the
	// identity provider. Both are possible.
	HasPassword bool `json:"has_password"`
	SSO         bool `json:"sso"`
	// RoleFromGroups: the groups of the identity provider set the role at
	// each sign-in; it is not edited by hand.
	RoleFromGroups bool `json:"role_from_groups"`
	// Permissions of the session user only: every permission when the
	// role has them all.
	Permissions []string `json:"permissions,omitempty"`
	all         bool
	// token: the request came with an API token rather than a session.
	token *tokenUse
}

type tokenUse struct {
	id int64
	// limit: the permissions of the role limiting the token, nil when it
	// is not limited.
	limit []string
}

// TokenID is the API token of the request, 0 for a session.
func (u *User) TokenID() int64 {
	if u == nil || u.token == nil {
		return 0
	}
	return u.token.id
}

// Restrict keeps the permissions an API token limited to a role may use;
// all of them for a session or an unlimited token. Permissions in a case go
// through it too (internal/cases).
func (u *User) Restrict(perms []string) []string {
	if u == nil || u.token == nil || u.token.limit == nil {
		return perms
	}
	out := []string{}
	for _, p := range perms {
		if slices.Contains(u.token.limit, p) {
			out = append(out, p)
		}
	}
	return out
}

// Can reports whether the user holds a permission of the platform. A
// permission of a case depends on the role in that case: ask internal/cases.
func (u *User) Can(perm string) bool {
	return u != nil && !CaseScoped(perm) && (u.all || slices.Contains(u.Permissions, perm))
}

// CanGrant reports whether the user may give a role with these permissions:
// nobody hands out more than they hold.
func (u *User) CanGrant(all bool, perms []string) bool {
	if u == nil {
		return false
	}
	if u.all {
		return true
	}
	return !all && containsAll(u.Permissions, perms)
}

// UserColumns selects a user and its role from "users u JOIN roles r".
const UserColumns = `u.id, u.username, u.role, r.label, u.disabled, u.created_at, u.last_login_at, u.display_name, u.email,
	u.password_hash IS NOT NULL, EXISTS (SELECT 1 FROM user_identities i WHERE i.user_id = u.id),
	EXISTS (SELECT 1 FROM user_identities i WHERE i.user_id = u.id) AND EXISTS (SELECT 1 FROM oidc_group_roles),
	r.all_permissions, r.permissions`

// ScanUser reads the columns of UserColumns.
func ScanUser(row pgx.Row, u *User) error {
	if err := row.Scan(&u.ID, &u.Username, &u.Role, &u.RoleLabel, &u.Disabled, &u.CreatedAt, &u.LastLoginAt, &u.DisplayName, &u.Email,
		&u.HasPassword, &u.SSO, &u.RoleFromGroups, &u.all, &u.Permissions); err != nil {
		return err
	}
	if u.all {
		u.Permissions = AllPermissions()
	}
	return nil
}

// limitTo applies the role limiting an API token: the account keeps only
// what the role also holds, on the platform and in every case.
func (u *User) limitTo(all bool, perms []string) {
	if all {
		u.token.limit = nil
		return
	}
	u.token.limit = perms
	if u.token.limit == nil {
		u.token.limit = []string{}
	}
	u.Permissions = u.Restrict(u.Permissions)
	u.all = false
}

// EnsureRoles writes the built-in roles, as defined by this version.
func (s *Service) EnsureRoles(ctx context.Context) error {
	for _, r := range BuiltinRoles {
		perms := r.Perms
		if perms == nil {
			perms = []string{}
		}
		if _, err := s.DB.Exec(ctx, `INSERT INTO roles (name, label, description, builtin, all_permissions, permissions)
			VALUES ($1,$2,$3,true,$4,$5)
			ON CONFLICT (name) DO UPDATE SET label=EXCLUDED.label, description=EXCLUDED.description, builtin=true,
				all_permissions=EXCLUDED.all_permissions, permissions=EXCLUDED.permissions, updated_at=now()`,
			r.Name, r.Label, r.Description, r.All, perms); err != nil {
			return err
		}
	}
	return nil
}

type Service struct {
	DB     *pgxpool.Pool
	TTL    time.Duration
	Secure bool
	// LocalLogin: who signs in with a password (config.LocalLogin); "" is "on".
	LocalLogin string
}

// passwordAllowed applies LocalLogin to an account whose password matched.
func (s *Service) passwordAllowed(u *User) error {
	switch s.LocalLogin {
	case "off":
		return httpx.Errorf(http.StatusForbidden, "la connexion par mot de passe est désactivée : utilisez le fournisseur d'identité")
	case "admin":
		if !u.all {
			return httpx.Errorf(http.StatusForbidden, "seul le compte administrateur de secours se connecte par mot de passe : utilisez le fournisseur d'identité")
		}
	}
	return nil
}

// ApplyLocalLogin closes the password sessions that LocalLogin no longer
// allows, when the policy becomes stricter.
func (s *Service) ApplyLocalLogin(ctx context.Context) error {
	var q string
	switch s.LocalLogin {
	case "off":
		q = `DELETE FROM sessions WHERE method='password'`
	case "admin":
		q = `DELETE FROM sessions s USING users u JOIN roles r ON r.name=u.role
			WHERE s.user_id=u.id AND s.method='password' AND NOT r.all_permissions`
	default:
		return nil
	}
	tag, err := s.DB.Exec(ctx, q)
	if err == nil && tag.RowsAffected() > 0 {
		slog.Info("password sessions closed by LOCAL_LOGIN", "policy", s.LocalLogin, "sessions", tag.RowsAffected())
	}
	return err
}

type ctxKey struct{}

func FromContext(ctx context.Context) *User {
	u, _ := ctx.Value(ctxKey{}).(*User)
	return u
}

func HashPassword(pw string) (string, error) {
	if len(pw) < 10 {
		return "", httpx.Errorf(http.StatusBadRequest, "le mot de passe doit contenir au moins 10 caractères")
	}
	b, err := bcrypt.GenerateFromPassword([]byte(pw), 12)
	return string(b), err
}

// EnsureAdmin creates the initial administrator when no user exists.
func (s *Service) EnsureAdmin(ctx context.Context, username, password string) error {
	var n int
	if err := s.DB.QueryRow(ctx, `SELECT count(*) FROM users`).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	generated := false
	if password == "" {
		buf := make([]byte, 15)
		_, _ = rand.Read(buf)
		password = base64.RawURLEncoding.EncodeToString(buf)
		generated = true
	}
	hash, err := HashPassword(password)
	if err != nil {
		return err
	}
	if _, err := s.DB.Exec(ctx, `INSERT INTO users (username, password_hash, role) VALUES ($1,$2,'admin')`, username, hash); err != nil {
		return err
	}
	if generated {
		slog.Warn("initial admin created with a generated password — change it after first login",
			"username", username, "password", password)
	} else {
		slog.Info("initial admin created", "username", username)
	}
	return nil
}

func tokenHash(tok string) []byte {
	h := sha256.Sum256([]byte(tok))
	return h[:]
}

// Login verifies credentials and sets the session cookie.
func (s *Service) Login(ctx context.Context, w http.ResponseWriter, username, password string) (*User, error) {
	var (
		u    User
		hash string
	)
	if s.LocalLogin == "off" {
		return nil, s.passwordAllowed(nil)
	}
	// An account of the identity provider has no password: it never matches.
	err := s.DB.QueryRow(ctx, `SELECT COALESCE(password_hash, '') FROM users WHERE username=$1`, strings.TrimSpace(username)).Scan(&hash)
	if err == nil {
		err = ScanUser(s.DB.QueryRow(ctx, `SELECT `+UserColumns+` FROM users u JOIN roles r ON r.name=u.role
			WHERE u.username=$1`, strings.TrimSpace(username)), &u)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		// Constant-ish time: still run bcrypt.
		_ = bcrypt.CompareHashAndPassword([]byte("$2a$12$0000000000000000000000000000000000000000000000000000."), []byte(password))
		time.Sleep(300 * time.Millisecond)
		return nil, httpx.Errorf(http.StatusUnauthorized, "identifiants invalides")
	}
	if err != nil {
		return nil, err
	}
	if hash == "" || bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil || u.Disabled {
		time.Sleep(300 * time.Millisecond)
		return nil, httpx.Errorf(http.StatusUnauthorized, "identifiants invalides")
	}
	if err := s.passwordAllowed(&u); err != nil {
		return nil, err
	}
	if err := s.StartSession(ctx, w, u.ID, "password"); err != nil {
		return nil, err
	}
	return &u, nil
}

// StartSession opens a session for the user and sets its cookie. method
// says how the user proved who they are (password, oidc).
//
// The cookie is SameSite=Strict. Set at the end of a sign-in with the
// identity provider, a cross-site top-level navigation, browsers still store
// it; they do not send it on the redirect that follows, but the page then
// asks /api/auth/me from its own origin, which carries it.
func (s *Service) StartSession(ctx context.Context, w http.ResponseWriter, userID int64, method string) error {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return err
	}
	tok := base64.RawURLEncoding.EncodeToString(buf)
	exp := time.Now().Add(s.TTL)
	if _, err := s.DB.Exec(ctx, `INSERT INTO sessions (token_hash, user_id, expires_at, method) VALUES ($1,$2,$3,$4)`, tokenHash(tok), userID, exp, method); err != nil {
		return err
	}
	_, _ = s.DB.Exec(ctx, `UPDATE users SET last_login_at=now() WHERE id=$1`, userID)
	_, _ = s.DB.Exec(ctx, `DELETE FROM sessions WHERE expires_at < now()`)
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: tok, Path: "/", Expires: exp,
		HttpOnly: true, Secure: s.Secure, SameSite: http.SameSiteStrictMode})
	return nil
}

func (s *Service) Logout(ctx context.Context, w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(cookieName); err == nil {
		_, _ = s.DB.Exec(ctx, `DELETE FROM sessions WHERE token_hash=$1`, tokenHash(c.Value))
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: s.Secure, SameSite: http.SameSiteStrictMode})
}

func (s *Service) userFromRequest(r *http.Request) (*User, error) {
	if h := r.Header.Get("Authorization"); h != "" {
		return s.userFromToken(r.Context(), h)
	}
	c, err := r.Cookie(cookieName)
	if err != nil || c.Value == "" {
		return nil, nil
	}
	var u User
	err = ScanUser(s.DB.QueryRow(r.Context(), `SELECT `+UserColumns+`
		FROM sessions s JOIN users u ON u.id=s.user_id JOIN roles r ON r.name=u.role
		WHERE s.token_hash=$1 AND s.expires_at > now() AND NOT u.disabled`, tokenHash(c.Value)), &u)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &u, err
}

// APITokenPrefix starts every API token, so that secret scanners find them.
const APITokenPrefix = "dfl_"

// NewAPIToken draws an API token: the value, given once, and its hash.
func NewAPIToken() (tok string, hash []byte, err error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", nil, err
	}
	tok = APITokenPrefix + base64.RawURLEncoding.EncodeToString(buf)
	return tok, tokenHash(tok), nil
}

// userFromToken: "Authorization: Bearer dfl_…". A header that is not a
// valid token gives no user, never the session of the cookie.
func (s *Service) userFromToken(ctx context.Context, header string) (*User, error) {
	tok, ok := strings.CutPrefix(header, "Bearer ")
	if !ok || !strings.HasPrefix(tok, APITokenPrefix) {
		return nil, nil
	}
	var (
		u        User
		id       int64
		limited  bool
		limitAll bool
		limit    []string
		used     *time.Time
	)
	err := s.DB.QueryRow(ctx, `SELECT `+UserColumns+`, t.id, t.role IS NOT NULL, COALESCE(l.all_permissions, false), l.permissions, t.last_used_at
		FROM api_tokens t JOIN users u ON u.id=t.user_id JOIN roles r ON r.name=u.role LEFT JOIN roles l ON l.name=t.role
		WHERE t.token_hash=$1 AND t.expires_at > now() AND NOT u.disabled`, tokenHash(tok)).Scan(
		&u.ID, &u.Username, &u.Role, &u.RoleLabel, &u.Disabled, &u.CreatedAt, &u.LastLoginAt, &u.DisplayName, &u.Email,
		&u.HasPassword, &u.SSO, &u.RoleFromGroups, &u.all, &u.Permissions, &id, &limited, &limitAll, &limit, &used)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if u.all {
		u.Permissions = AllPermissions()
	}
	u.token = &tokenUse{id: id}
	if limited {
		u.limitTo(limitAll, limit)
	}
	// Last use, to the minute: enough to spot a forgotten token.
	if used == nil || time.Since(*used) > time.Minute {
		_, _ = s.DB.Exec(ctx, `UPDATE api_tokens SET last_used_at=now() WHERE id=$1`, id)
	}
	return &u, nil
}

// Middleware attaches the session user (if any) and enforces the CSRF header
// on unsafe methods.
func (s *Service) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get(CSRFHeader) == "" {
			httpx.JSON(w, http.StatusForbidden, map[string]string{"error": "en-tête " + CSRFHeader + " manquant"})
			return
		}
		u, err := s.userFromRequest(r)
		if err != nil {
			httpx.Fail(w, r, err)
			return
		}
		if u != nil {
			r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, u))
		}
		next.ServeHTTP(w, r)
	})
}

type permKey struct{}

// RequiredPerm is the permission of the route being served: in a case, the
// role of the user in that case must hold it (internal/cases).
func RequiredPerm(ctx context.Context) string {
	p, _ := ctx.Value(permKey{}).(string)
	return p
}

// Require wraps a handler so it only runs for users holding perm; any
// signed-in user when perm is "". A permission of a case is checked when the
// handler opens the case, against the role of the user in it.
func Require(perm string, h httpx.HandlerFunc) http.Handler {
	return httpx.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		u := FromContext(r.Context())
		if u == nil {
			return httpx.ErrUnauthorized
		}
		if perm != "" && !CaseScoped(perm) && !u.Can(perm) {
			return httpx.ErrForbidden
		}
		return h(w, r.WithContext(context.WithValue(r.Context(), permKey{}, perm)))
	})
}

// Audit records a security-relevant action.
func Audit(ctx context.Context, db *pgxpool.Pool, action, target string, details map[string]any) {
	var uid *int64
	if details == nil {
		details = map[string]any{}
	}
	if u := FromContext(ctx); u != nil {
		uid = &u.ID
		// What a script did through a token is told apart from the person.
		if t := u.TokenID(); t != 0 {
			details["api_token"] = t
		}
	}
	_, _ = db.Exec(context.WithoutCancel(ctx), `INSERT INTO audit_log (user_id, action, target, details) VALUES ($1,$2,$3,$4)`,
		uid, action, target, details)
}
