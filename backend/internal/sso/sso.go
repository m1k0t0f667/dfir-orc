// Package sso signs users in through an OpenID Connect identity provider,
// Microsoft Entra ID first (ADR 0024): authorization code flow with PKCE,
// state bound to the browser, nonce checked in the ID token. An account is
// found by its identity (issuer, subject), never by its name or e-mail.
package sso

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/oauth2"

	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/config"
)

const (
	stateCookie = "dfirlab_oidc"
	callbackDir = "/api/auth/oidc/"
	loginTTL    = 10 * time.Minute
)

// Errors shown on the sign-in page, by code (see the frontend).
const (
	ErrDenied      = "denied"      // the provider or the user refused
	ErrExpired     = "expired"     // no sign-in under way in this browser, or too old
	ErrInvalid     = "invalid"     // answer of the provider that does not check out
	ErrCollision   = "collision"   // a local account already has this name
	ErrDisabled    = "disabled"    // the account is disabled
	ErrUnavailable = "unavailable" // provider unreachable
	ErrNotAllowed  = "not_allowed" // in no group mapped to a role
	ErrOverage     = "overage"     // too many groups for the token: configure the application
)

type Provider struct {
	Cfg    config.OIDC
	DB     *pgxpool.Pool
	Auth   *auth.Service
	Secure bool
	// HTTP talks to the provider; http.DefaultClient when nil.
	HTTP *http.Client

	mu       sync.Mutex
	oauth    *oauth2.Config
	verifier *oidc.IDTokenVerifier
}

func (p *Provider) ctx(ctx context.Context) context.Context {
	if p.HTTP != nil {
		return oidc.ClientContext(ctx, p.HTTP)
	}
	return ctx
}

// setup reads the discovery document once it can: the platform starts even
// when the provider is unreachable (offline lab), and retries at the next
// sign-in.
func (p *Provider) setup(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.oauth != nil {
		return nil
	}
	prov, err := oidc.NewProvider(p.ctx(ctx), p.Cfg.Issuer)
	if err != nil {
		return err
	}
	p.oauth = &oauth2.Config{ClientID: p.Cfg.ClientID, ClientSecret: p.Cfg.ClientSecret, RedirectURL: p.Cfg.RedirectURL,
		Endpoint: prov.Endpoint(), Scopes: p.Cfg.Scopes}
	p.verifier = prov.Verifier(&oidc.Config{ClientID: p.Cfg.ClientID})
	return nil
}

func random() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func hash(s string) []byte {
	h := sha256.Sum256([]byte(s))
	return h[:]
}

// Check verifies at startup what does not need the provider.
func (p *Provider) Check(ctx context.Context) error {
	var ok bool
	if err := p.DB.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM roles WHERE name=$1)`, p.Cfg.DefaultRole).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("OIDC_DEFAULT_ROLE : rôle %q inconnu", p.Cfg.DefaultRole)
	}
	return nil
}

// fail ends a sign-in on the sign-in page, with a code it explains.
func fail(w http.ResponseWriter, r *http.Request, code string) {
	http.Redirect(w, r, "/?sso_error="+url.QueryEscape(code), http.StatusSeeOther)
}

// Login sends the browser to the provider.
func (p *Provider) Login(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if err := p.setup(ctx); err != nil {
		slog.Error("OIDC discovery", "issuer", p.Cfg.Issuer, "err", err)
		fail(w, r, ErrUnavailable)
		return
	}
	state, nonce, verifier := random(), random(), oauth2.GenerateVerifier()
	if _, err := p.DB.Exec(ctx, `INSERT INTO oidc_logins (state_hash, nonce, verifier) VALUES ($1,$2,$3)`, hash(state), nonce, verifier); err != nil {
		slog.Error("OIDC login", "err", err)
		fail(w, r, ErrUnavailable)
		return
	}
	_, _ = p.DB.Exec(ctx, `DELETE FROM oidc_logins WHERE created_at < now() - $1::interval`, loginTTL.String())
	// Lax: the provider sends the browser back with a top-level GET from its
	// own site, and only Lax cookies come with it.
	http.SetCookie(w, &http.Cookie{Name: stateCookie, Value: state, Path: callbackDir, MaxAge: int(loginTTL.Seconds()),
		HttpOnly: true, Secure: p.Secure, SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, p.oauth.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)), http.StatusFound)
}

type claims struct {
	Subject           string `json:"sub"`
	Nonce             string `json:"nonce"`
	PreferredUsername string `json:"preferred_username"`
	Name              string `json:"name"`
	Email             string `json:"email"`
	UPN               string `json:"upn"`
	raw               map[string]any
}

// Callback receives the answer of the provider and opens a session.
func (p *Provider) Callback(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	// The state cookie is for one sign-in only.
	http.SetCookie(w, &http.Cookie{Name: stateCookie, Value: "", Path: callbackDir, MaxAge: -1,
		HttpOnly: true, Secure: p.Secure, SameSite: http.SameSiteLaxMode})
	if e := q.Get("error"); e != "" {
		slog.Warn("OIDC refused", "error", e, "description", q.Get("error_description"))
		fail(w, r, ErrDenied)
		return
	}
	c, err := r.Cookie(stateCookie)
	state := q.Get("state")
	if err != nil || c.Value == "" || state == "" || c.Value != state {
		fail(w, r, ErrExpired)
		return
	}
	var nonce, verifier string
	err = p.DB.QueryRow(ctx, `DELETE FROM oidc_logins WHERE state_hash=$1 AND created_at > now() - $2::interval RETURNING nonce, verifier`,
		hash(state), loginTTL.String()).Scan(&nonce, &verifier)
	if errors.Is(err, pgx.ErrNoRows) {
		fail(w, r, ErrExpired)
		return
	}
	if err != nil {
		slog.Error("OIDC callback", "err", err)
		fail(w, r, ErrUnavailable)
		return
	}
	if err := p.setup(ctx); err != nil {
		slog.Error("OIDC discovery", "issuer", p.Cfg.Issuer, "err", err)
		fail(w, r, ErrUnavailable)
		return
	}
	tok, err := p.oauth.Exchange(p.ctx(ctx), q.Get("code"), oauth2.VerifierOption(verifier))
	if err != nil {
		slog.Warn("OIDC code exchange", "err", err)
		fail(w, r, ErrInvalid)
		return
	}
	raw, _ := tok.Extra("id_token").(string)
	idt, err := p.verifier.Verify(p.ctx(ctx), raw)
	if err != nil {
		slog.Warn("OIDC ID token", "err", err)
		fail(w, r, ErrInvalid)
		return
	}
	var cl claims
	if err := idt.Claims(&cl); err != nil || idt.Subject == "" {
		fail(w, r, ErrInvalid)
		return
	}
	_ = idt.Claims(&cl.raw)
	if cl.Nonce != nonce {
		slog.Warn("OIDC nonce mismatch")
		fail(w, r, ErrInvalid)
		return
	}
	u, code, err := p.account(ctx, idt.Issuer, idt.Subject, cl)
	if err != nil {
		slog.Error("OIDC account", "err", err)
		fail(w, r, ErrUnavailable)
		return
	}
	if code != "" {
		// The groups help an administrator map them.
		auth.Audit(ctx, p.DB, "login.oidc.refused", cl.username(p.Cfg.UsernameClaim),
			map[string]any{"reason": code, "subject": idt.Subject, "groups": cl.groups(p.Cfg.GroupsClaim)})
		fail(w, r, code)
		return
	}
	if err := p.Auth.StartSession(ctx, w, u, "oidc"); err != nil {
		slog.Error("OIDC session", "err", err)
		fail(w, r, ErrUnavailable)
		return
	}
	auth.Audit(ctx, p.DB, "login.oidc", "", map[string]any{"user_id": u})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// groups lists the values of the groups claim.
func (cl claims) groups(claim string) []string {
	out := []string{}
	switch v := cl.raw[claim].(type) {
	case []any:
		for _, x := range v {
			if s, ok := x.(string); ok && s != "" {
				out = append(out, s)
			}
		}
	case string:
		out = append(out, v)
	}
	return out
}

// overage: Entra ID leaves the groups out of the token beyond 200 of them,
// and points to Microsoft Graph instead.
func (cl claims) overage(claim string) bool {
	names, _ := cl.raw["_claim_names"].(map[string]any)
	_, listed := names[claim]
	has, _ := cl.raw["hasgroups"].(bool)
	return listed || has
}

// roleFor gives the role of the first mapping matched by the groups. mapped
// is false while no mapping exists: the default role then applies.
func (p *Provider) roleFor(ctx context.Context, groups []string) (role string, mapped bool, err error) {
	rows, err := p.DB.Query(ctx, `SELECT value, role FROM oidc_group_roles ORDER BY position, id`)
	if err != nil {
		return "", false, err
	}
	defer rows.Close()
	for rows.Next() {
		var v, r string
		if err := rows.Scan(&v, &r); err != nil {
			return "", false, err
		}
		mapped = true
		if role == "" && slices.Contains(groups, v) {
			role = r
		}
	}
	return role, mapped, rows.Err()
}

// username names the account created at the first sign-in. It shows in the
// logs and assignments: it comes from names the tenant manages, never from
// the e-mail, which may be set elsewhere.
func (cl claims) username(claim string) string {
	v, _ := cl.raw[claim].(string)
	for _, s := range []string{v, cl.PreferredUsername, cl.UPN} {
		if s = strings.ToLower(strings.TrimSpace(s)); s != "" {
			return s
		}
	}
	return ""
}

// account finds the account of an identity, or creates it with the default
// role. code is set when the sign-in is refused.
func (p *Provider) account(ctx context.Context, issuer, subject string, cl claims) (id int64, code string, err error) {
	// Once a group is mapped, the groups decide who signs in, and with which
	// role, at every sign-in.
	groups := cl.groups(p.Cfg.GroupsClaim)
	role, mapped, err := p.roleFor(ctx, groups)
	if err != nil {
		return 0, "", err
	}
	if mapped && role == "" {
		if cl.overage(p.Cfg.GroupsClaim) {
			return 0, ErrOverage, nil
		}
		return 0, ErrNotAllowed, nil
	}
	if !mapped {
		role = p.Cfg.DefaultRole
	}
	var (
		disabled bool
		current  string
	)
	err = p.DB.QueryRow(ctx, `SELECT u.id, u.disabled, u.role FROM user_identities i JOIN users u ON u.id = i.user_id
		WHERE i.issuer=$1 AND i.subject=$2`, issuer, subject).Scan(&id, &disabled, &current)
	switch {
	case err == nil:
		if disabled {
			return 0, ErrDisabled, nil
		}
		if mapped && current != role {
			if _, err := p.DB.Exec(ctx, `UPDATE users SET role=$2 WHERE id=$1`, id, role); err != nil {
				return 0, "", err
			}
			auth.Audit(ctx, p.DB, "user.role.groups", "", map[string]any{"id": id, "before": current, "role": role})
		}
	case errors.Is(err, pgx.ErrNoRows):
		name := cl.username(p.Cfg.UsernameClaim)
		if name == "" || len(name) > 128 {
			return 0, ErrInvalid, nil
		}
		tx, err := p.DB.Begin(ctx)
		if err != nil {
			return 0, "", err
		}
		defer func() { _ = tx.Rollback(ctx) }()
		// A local account with the same name, whatever its case, is never
		// taken over: an administrator decides (rename it, or delete it).
		var taken bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE lower(username) = lower($1))`, name).Scan(&taken); err != nil {
			return 0, "", err
		}
		if taken {
			return 0, ErrCollision, nil
		}
		err = tx.QueryRow(ctx, `INSERT INTO users (username, password_hash, role, display_name, email) VALUES ($1, NULL, $2, $3, $4)
			RETURNING id`, name, role, cl.Name, cl.Email).Scan(&id)
		var pe *pgconn.PgError
		if errors.As(err, &pe) && pe.Code == "23505" {
			return 0, ErrCollision, nil
		}
		if err != nil {
			return 0, "", fmt.Errorf("création du compte %s : %w", name, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO user_identities (issuer, subject, user_id) VALUES ($1,$2,$3)`, issuer, subject, id); err != nil {
			return 0, "", err
		}
		if err := tx.Commit(ctx); err != nil {
			return 0, "", err
		}
		auth.Audit(ctx, p.DB, "user.create", name, map[string]any{"role": role, "source": "oidc"})
	default:
		return 0, "", err
	}
	_, err = p.DB.Exec(ctx, `UPDATE user_identities SET last_login_at=now(), groups=$3 WHERE issuer=$1 AND subject=$2`, issuer, subject, groups)
	if err == nil {
		_, err = p.DB.Exec(ctx, `UPDATE users SET display_name=COALESCE(NULLIF($2, ''), display_name), email=COALESCE(NULLIF($3, ''), email)
			WHERE id=$1`, id, cl.Name, cl.Email)
	}
	return id, "", err
}
