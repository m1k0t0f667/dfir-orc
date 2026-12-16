package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/casestest"
)

// API tokens act as their account, limited to a role when asked, never make
// other tokens, and stop with their expiry, their revocation or the account.
func TestIntegrationAPITokens(t *testing.T) {
	m := casestest.New(t)
	hash, _ := auth.HashPassword("motdepasse-test")
	casestest.User(t, m, "chef", hash, "admin")
	casestest.User(t, m, "ana", hash, "analyst")
	casestest.User(t, m, "bob", hash, "analyst")
	srv := testServer(t, m)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	type caller func(method, path string, body any, out any) int
	client := func(cl *http.Client, token string) caller {
		return func(method, path string, body any, out any) int {
			t.Helper()
			b, _ := json.Marshal(body)
			req, _ := http.NewRequest(method, ts.URL+path, bytes.NewReader(b))
			req.Header.Set(auth.CSRFHeader, "test")
			req.Header.Set("Content-Type", "application/json")
			if token != "" {
				req.Header.Set("Authorization", "Bearer "+token)
			}
			res, err := cl.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			rb, _ := io.ReadAll(res.Body)
			if out != nil && res.StatusCode < 300 {
				if err := json.Unmarshal(rb, out); err != nil {
					t.Fatalf("%s %s = %d %s", method, path, res.StatusCode, rb)
				}
			}
			return res.StatusCode
		}
	}
	login := func(user string) (caller, *http.Client) {
		cl := ssoBrowser()
		call := client(cl, "")
		if st := call("POST", "/api/auth/login", map[string]string{"username": user, "password": "motdepasse-test"}, nil); st != 200 {
			t.Fatalf("login %s: %d", user, st)
		}
		return call, cl
	}
	admin, _ := login("chef")
	ana, anaJar := login("ana")
	bob, _ := login("bob")
	bearer := func(tok string) caller { return client(&http.Client{}, tok) }

	var c caseRow
	if st := ana("POST", "/api/cases", map[string]string{"name": "Charlie"}, &c); st != 201 {
		t.Fatalf("case: %d", st)
	}
	base := fmt.Sprintf("/api/cases/%d", c.ID)

	type created struct {
		Token string
		Info  apiToken
	}
	var full, lect created
	for name, st := range map[string]int{
		"no name":      ana("POST", "/api/tokens", map[string]any{"name": " ", "days": 30}, nil),
		"too long":     ana("POST", "/api/tokens", map[string]any{"name": "x", "days": 91}, nil),
		"no days":      ana("POST", "/api/tokens", map[string]any{"name": "x"}, nil),
		"unknown role": ana("POST", "/api/tokens", map[string]any{"name": "x", "days": 30, "role": "nope"}, nil),
	} {
		if st != 400 {
			t.Errorf("%s: %d", name, st)
		}
	}
	if st := ana("POST", "/api/tokens", map[string]any{"name": "MCP portable", "days": 30}, &full); st != 201 ||
		!strings.HasPrefix(full.Token, "dfl_") || !strings.HasPrefix(full.Token, full.Info.Prefix) || full.Info.Username != "ana" {
		t.Fatalf("create: %d %+v", st, full)
	}
	if st := ana("POST", "/api/tokens", map[string]any{"name": "lecture", "days": 7, "role": "viewer"}, &lect); st != 201 {
		t.Fatalf("create limited: %d", st)
	}
	if n := casestest.Int(t, m.DB, `SELECT count(*) FROM api_tokens WHERE token_hash = sha256(convert_to($1, 'UTF8'))`, full.Token); n != 1 {
		t.Errorf("token not kept as its hash")
	}

	// The full token acts as ana, in her cases.
	tok := bearer(full.Token)
	var me auth.User
	if st := tok("GET", "/api/auth/me", nil, &me); st != 200 || me.Username != "ana" {
		t.Fatalf("me: %d %+v", st, me)
	}
	var listed []caseRow
	if tok("GET", "/api/cases", nil, &listed); len(listed) != 1 {
		t.Errorf("cases: %+v", listed)
	}
	if st := tok("PATCH", base, map[string]any{"description": "par le jeton"}, nil); st >= 300 {
		t.Errorf("update with the token: %d", st)
	}
	if st := tok("POST", "/api/cases", map[string]string{"name": "Echo"}, nil); st != 201 {
		t.Errorf("create a case with the token: %d", st)
	}
	if n := casestest.Int(t, m.DB, `SELECT count(*) FROM audit_log WHERE action='case.create' AND (details->>'api_token')::bigint = $1`, full.Info.ID); n != 1 {
		t.Errorf("actions of the token not marked in the log")
	}

	// The limited token keeps only what the viewer role holds.
	ro := bearer(lect.Token)
	if st := ro("GET", base, nil, nil); st != 200 {
		t.Errorf("read with the limited token: %d", st)
	}
	if st := ro("PATCH", base, map[string]any{"description": "non"}, nil); st != 403 {
		t.Errorf("update with the limited token: %d", st)
	}
	if st := ro("POST", "/api/cases", map[string]string{"name": "Delta"}, nil); st != 403 {
		t.Errorf("create a case with the limited token: %d", st)
	}
	if ro("GET", "/api/auth/me", nil, &me); len(me.Permissions) != 1 || me.Permissions[0] != auth.PermCaseRead {
		t.Errorf("limited permissions: %v", me.Permissions)
	}

	// A token makes no token and changes no password.
	for name, st := range map[string]int{
		"create":   tok("POST", "/api/tokens", map[string]any{"name": "x", "days": 1}, nil),
		"list":     tok("GET", "/api/tokens", nil, nil),
		"revoke":   tok("DELETE", "/api/tokens/"+itoa(lect.Info.ID), nil, nil),
		"password": tok("POST", "/api/auth/password", map[string]string{"current": "motdepasse-test", "new": "autre-motdepasse"}, nil),
	} {
		if st != 403 {
			t.Errorf("%s with a token: %d", name, st)
		}
	}
	// Nor does a token of a manager of accounts manage accounts, passwords,
	// roles or groups: a revoked token would leave a way back in.
	var adminTok created
	admin("POST", "/api/tokens", map[string]any{"name": "admin", "days": 1}, &adminTok)
	at := bearer(adminTok.Token)
	var chef auth.User
	admin("GET", "/api/auth/me", nil, &chef)
	for name, st := range map[string]int{
		"own password": at("PATCH", "/api/users/"+itoa(chef.ID), map[string]any{"password": "nouveau-motdepasse"}, nil),
		"create user":  at("POST", "/api/users", map[string]any{"username": "porte", "password": "motdepasse-long-1", "role": "admin"}, nil),
		"delete user":  at("DELETE", "/api/users/"+itoa(me.ID), nil, nil),
		"create role":  at("POST", "/api/roles", map[string]any{"label": "X", "permissions": []string{auth.PermCaseRead}}, nil),
		"map a group":  at("POST", "/api/sso/groups", map[string]any{"value": "g", "role": "admin"}, nil),
		"list all":     at("GET", "/api/tokens/all", nil, nil),
	} {
		if st != 403 {
			t.Errorf("%s with a token: %d", name, st)
		}
	}
	if st := at("GET", "/api/users", nil, nil); st != 200 {
		t.Errorf("read the accounts with a token: %d", st)
	}
	admin("DELETE", "/api/tokens/"+itoa(adminTok.Info.ID), nil, nil)

	// A bad token is refused, even beside a valid session.
	if st := client(anaJar, "dfl_faux")("GET", "/api/auth/me", nil, nil); st != 401 {
		t.Errorf("bad token with a session: %d", st)
	}
	if st := bearer("pas-un-jeton")("GET", "/api/auth/me", nil, nil); st != 401 {
		t.Errorf("not a token: %d", st)
	}

	// Lists: one's own; every token for the managers of accounts.
	var mine struct {
		Tokens  []apiToken
		MaxDays int `json:"max_days"`
	}
	if ana("GET", "/api/tokens", nil, &mine); len(mine.Tokens) != 2 || mine.MaxDays != 90 {
		t.Errorf("mine: %+v", mine)
	}
	if bob("GET", "/api/tokens", nil, &mine); len(mine.Tokens) != 0 {
		t.Errorf("bob sees %+v", mine)
	}
	if st := bob("GET", "/api/tokens/all", nil, nil); st != 403 {
		t.Errorf("bob lists all: %d", st)
	}
	var all []apiToken
	if admin("GET", "/api/tokens/all", nil, &all); len(all) != 2 {
		t.Errorf("all: %+v", all)
	}

	// Revocation: by its owner, or a manager of the account; nobody else.
	if st := bob("DELETE", "/api/tokens/"+itoa(full.Info.ID), nil, nil); st != 404 {
		t.Errorf("bob revokes: %d", st)
	}
	if st := admin("DELETE", "/api/tokens/"+itoa(full.Info.ID), nil, nil); st != 204 {
		t.Errorf("admin revokes: %d", st)
	}
	if st := tok("GET", "/api/auth/me", nil, nil); st != 401 {
		t.Errorf("revoked token: %d", st)
	}

	// Expired, or its account disabled: refused.
	casestest.Exec(t, m.DB, `UPDATE api_tokens SET expires_at = now() - interval '1 second' WHERE id=$1`, lect.Info.ID)
	if st := ro("GET", "/api/auth/me", nil, nil); st != 401 {
		t.Errorf("expired token: %d", st)
	}
	var again created
	ana("POST", "/api/tokens", map[string]any{"name": "encore", "days": 1}, &again)
	casestest.Exec(t, m.DB, `UPDATE users SET disabled=true WHERE username='ana'`)
	if st := bearer(again.Token)("GET", "/api/auth/me", nil, nil); st != 401 {
		t.Errorf("token of a disabled account: %d", st)
	}
	casestest.Exec(t, m.DB, `UPDATE users SET disabled=false WHERE username='ana'`)

	// Deleting the role that limits a token revokes it: never more rights.
	var r role
	if st := admin("POST", "/api/roles", map[string]any{"label": "Lecture seule", "permissions": []string{auth.PermCaseRead}}, &r); st != 201 {
		t.Fatalf("role: %d", st)
	}
	var limited created
	ana("POST", "/api/tokens", map[string]any{"name": "rôle perso", "days": 1, "role": r.Name}, &limited)
	if st := admin("DELETE", "/api/roles/"+r.Name, nil, nil); st != 204 {
		t.Fatalf("delete role: %d", st)
	}
	if st := bearer(limited.Token)("GET", "/api/auth/me", nil, nil); st != 401 {
		t.Errorf("token of a deleted role: %d", st)
	}
}
