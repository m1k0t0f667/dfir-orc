package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"testing"

	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/casestest"
	"github.com/hbriffaux/dfir-orc/backend/internal/sso"
)

// Groups of Entra ID decide who signs in and with which role, and the
// password stays for the break-glass administrator only (ADR 0024).
func TestIntegrationSSOGroups(t *testing.T) {
	m := casestest.New(t)
	hash, _ := auth.HashPassword("motdepasse-test")
	casestest.User(t, m, "chef", hash, "admin")
	casestest.User(t, m, "ana", hash, "analyst")
	idp := newFakeIdP(t)
	ts, _ := ssoServer(t, m, idp, "on")
	token := idp.token
	groups := func(g ...any) func(map[string]any) { return func(c map[string]any) { c["groups"] = g } }
	signIn := func(cl *http.Client, claims func(string) map[string]any) string {
		return ssoSignIn(t, ts, idp, cl, claims, nil)
	}

	type caller func(method, path string, body any, out any) int
	session := func(base string, cl *http.Client) caller {
		return func(method, path string, body any, out any) int {
			t.Helper()
			b, _ := json.Marshal(body)
			req, _ := http.NewRequest(method, base+path, bytes.NewReader(b))
			req.Header.Set(auth.CSRFHeader, "test")
			req.Header.Set("Content-Type", "application/json")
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
	login := func(base, user string) (caller, int) {
		call := session(base, ssoBrowser())
		return call, call("POST", "/api/auth/login", map[string]string{"username": user, "password": "motdepasse-test"}, nil)
	}
	admin, _ := login(ts.URL, "chef")
	_, st := login(ts.URL, "ana")
	if st != 200 {
		t.Fatalf("ana: %d", st)
	}

	// Without a mapping, anyone of the tenant signs in with the default role.
	if to := signIn(ssoBrowser(), token("sub-eve", "eve@contoso.example", groups("g-autre"))); to != "/" {
		t.Fatalf("no mapping: %s", to)
	}

	// A delegated manager of accounts reads the mappings but does not change
	// them: a mapping, or a new order, changes the role of stronger accounts.
	var mgr role
	if st := admin("POST", "/api/roles", map[string]any{"label": "Gestion", "permissions": []string{auth.PermUsersManage, auth.PermCaseRead}}, &mgr); st != 201 {
		t.Fatalf("role: %d", st)
	}
	casestest.User(t, m, "gest", hash, mgr.Name)
	manager, _ := login(ts.URL, "gest")
	if st := manager("POST", "/api/sso/groups", map[string]any{"value": "g-admins", "role": "admin"}, nil); st != 403 {
		t.Errorf("manager maps to admin: %d", st)
	}
	var ana, lect, adm struct{ ID int64 }
	if st := admin("POST", "/api/sso/groups", map[string]any{"value": "g-ana", "label": "Analystes", "role": "analyst"}, &ana); st != 201 {
		t.Fatalf("mapping: %d", st)
	}
	if st := manager("POST", "/api/sso/groups", map[string]any{"value": "g-lect", "role": "viewer"}, nil); st != 403 {
		t.Errorf("manager maps to viewer: %d", st)
	}
	if st := admin("POST", "/api/sso/groups", map[string]any{"value": "g-lect", "role": "viewer"}, &lect); st != 201 {
		t.Fatalf("mapping: %d", st)
	}
	if st := admin("POST", "/api/sso/groups", map[string]any{"value": "g-admins", "role": "admin"}, &adm); st != 201 {
		t.Fatalf("mapping: %d", st)
	}
	for name, st := range map[string]int{
		"duplicate":     admin("POST", "/api/sso/groups", map[string]any{"value": "g-ana", "role": "viewer"}, nil),
		"unknown role":  admin("POST", "/api/sso/groups", map[string]any{"value": "g-x", "role": "nope"}, nil),
		"empty":         admin("POST", "/api/sso/groups", map[string]any{"value": " ", "role": "viewer"}, nil),
		"edit admin":    manager("PATCH", "/api/sso/groups/"+itoa(adm.ID), map[string]any{"role": "viewer"}, nil),
		"delete admin":  manager("DELETE", "/api/sso/groups/"+itoa(adm.ID), nil, nil),
		"raise":         manager("PATCH", "/api/sso/groups/"+itoa(lect.ID), map[string]any{"role": "analyst"}, nil),
		"manager order": manager("POST", "/api/sso/groups-order", map[string]any{"ids": []int64{adm.ID, lect.ID, ana.ID}}, nil),
		"order dup":     admin("POST", "/api/sso/groups-order", map[string]any{"ids": []int64{ana.ID, ana.ID, lect.ID}}, nil),
		"order part":    admin("POST", "/api/sso/groups-order", map[string]any{"ids": []int64{ana.ID}}, nil),
	} {
		want := map[string]int{"duplicate": 409, "unknown role": 400, "empty": 400, "edit admin": 403, "delete admin": 403,
			"raise": 403, "manager order": 403, "order dup": 400, "order part": 400}[name]
		if st != want {
			t.Errorf("%s: %d, want %d", name, st, want)
		}
	}

	// The first mapping matched gives the role.
	carol := ssoBrowser()
	if to := signIn(carol, token("sub-carol", "carol@contoso.example", groups("g-lect", "g-ana", "g-inconnu"))); to != "/" {
		t.Fatalf("carol: %s", to)
	}
	_, u := ssoMe(t, ts, carol)
	if u.Role != "analyst" || !u.RoleFromGroups {
		t.Fatalf("carol: %+v", u)
	}
	// Her role is not edited by hand while the groups decide it.
	if st := admin("PATCH", "/api/users/"+itoa(u.ID), map[string]any{"role": "viewer"}, nil); st != 409 && st != 400 {
		t.Errorf("edit role from groups: %d", st)
	}
	// Reordered, the mappings give another role at the next sign-in.
	if st := admin("POST", "/api/sso/groups-order", map[string]any{"ids": []int64{lect.ID, adm.ID, ana.ID}}, nil); st != 204 {
		t.Fatalf("order: %d", st)
	}
	if to := signIn(carol, token("sub-carol", "carol@contoso.example", groups("g-lect", "g-ana"))); to != "/" {
		t.Fatalf("carol again: %s", to)
	}
	if _, u = ssoMe(t, ts, carol); u.Role != "viewer" {
		t.Errorf("carol after reorder: %s", u.Role)
	}
	if n := casestest.Int(t, m.DB, `SELECT count(*) FROM audit_log WHERE action='user.role.groups'`); n != 1 {
		t.Errorf("%d role changes in the log", n)
	}

	if st := manager("GET", "/api/sso/groups", nil, nil); st != 200 {
		t.Errorf("manager reads the mappings: %d", st)
	}
	var list struct {
		Claim    string
		Mappings []groupRole
		Seen     []seenGroup
	}
	admin("GET", "/api/sso/groups", nil, &list)
	if list.Claim != "groups" || len(list.Mappings) != 3 || list.Mappings[0].ID != lect.ID || list.Mappings[0].Accounts != 1 ||
		!slices.ContainsFunc(list.Seen, func(g seenGroup) bool { return g.Value == "g-autre" }) ||
		slices.ContainsFunc(list.Seen, func(g seenGroup) bool { return g.Value == "g-ana" }) {
		t.Errorf("list: %+v", list)
	}

	refused := []struct {
		name   string
		claims func(string) map[string]any
		want   string
	}{
		{"no group", token("sub-dan", "dan@contoso.example", groups("g-autre")), sso.ErrNotAllowed},
		{"existing account out of the groups", token("sub-eve", "eve@contoso.example"), sso.ErrNotAllowed},
		{"overage", token("sub-dan", "dan@contoso.example", func(c map[string]any) {
			c["_claim_names"] = map[string]any{"groups": "src1"}
			c["_claim_sources"] = map[string]any{"src1": map[string]any{"endpoint": "https://graph.microsoft.com"}}
		}), sso.ErrOverage},
		{"local account, other case", token("sub-chef", "CHEF", groups("g-ana")), sso.ErrCollision},
		{"name from the e-mail only", token("sub-mail", "", groups("g-ana"), func(c map[string]any) { c["email"] = "chef" }), sso.ErrInvalid},
	}
	for _, x := range refused {
		cl := ssoBrowser()
		if to := signIn(cl, x.claims); to != "/?sso_error="+x.want {
			t.Errorf("%s: %s, want %s", x.name, to, x.want)
		}
		if st, _ := ssoMe(t, ts, cl); st != 401 {
			t.Errorf("%s: session opened (%d)", x.name, st)
		}
	}
	if n := casestest.Int(t, m.DB, `SELECT count(*) FROM users WHERE username='dan@contoso.example'`); n != 0 {
		t.Errorf("refused account created")
	}
	// A local account is not created with the name of another, whatever the case.
	if st := admin("POST", "/api/users", map[string]any{"username": "Ana", "password": "motdepasse-long-1", "role": "viewer"}, nil); st != 409 {
		t.Errorf("case duplicate: %d", st)
	}

	// LOCAL_LOGIN=admin: the password serves the break-glass administrator only.
	ts2, srv2 := ssoServer(t, m, idp, "admin")
	if err := srv2.Auth.ApplyLocalLogin(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := casestest.Int(t, m.DB, `SELECT count(*) FROM sessions s JOIN users u ON u.id=s.user_id WHERE u.username IN ('ana','gest')`); n != 0 {
		t.Errorf("%d password sessions kept", n)
	}
	if n := casestest.Int(t, m.DB, `SELECT count(*) FROM sessions s JOIN users u ON u.id=s.user_id WHERE u.username IN ('chef','carol@contoso.example')`); n < 2 {
		t.Errorf("administrator or SSO sessions closed: %d", n)
	}
	if _, st := login(ts2.URL, "ana"); st != 403 {
		t.Errorf("analyst password with LOCAL_LOGIN=admin: %d", st)
	}
	if _, st := login(ts2.URL, "chef"); st != 200 {
		t.Errorf("administrator password with LOCAL_LOGIN=admin: %d", st)
	}
	var cfg struct{ Local string }
	session(ts2.URL, ssoBrowser())("GET", "/api/auth/config", nil, &cfg)
	if cfg.Local != "admin" {
		t.Errorf("config: %+v", cfg)
	}

	// LOCAL_LOGIN=off: no password at all.
	ts3, srv3 := ssoServer(t, m, idp, "off")
	if err := srv3.Auth.ApplyLocalLogin(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, st := login(ts3.URL, "chef"); st != 403 {
		t.Errorf("password with LOCAL_LOGIN=off: %d", st)
	}
	if n := casestest.Int(t, m.DB, `SELECT count(*) FROM sessions WHERE method='password'`); n != 0 {
		t.Errorf("%d password sessions kept", n)
	}
}
