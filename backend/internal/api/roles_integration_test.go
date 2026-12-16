package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/casestest"
)

// Custom roles: they grant exactly their permissions, and a delegated
// manager of accounts cannot give more than they hold, nor take over an
// account that holds more.
func TestIntegrationRoles(t *testing.T) {
	m := casestest.New(t)
	hash, _ := auth.HashPassword("motdepasse-test")
	casestest.User(t, m, "chef", hash, "admin")
	srv := testServer(t, m)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	type caller func(method, path string, body any, out any) int
	login := func(user string) caller {
		jar, _ := cookiejar.New(nil)
		cl := &http.Client{Jar: jar}
		call := func(method, path string, body any, out any) int {
			t.Helper()
			b, _ := json.Marshal(body)
			req, _ := http.NewRequest(method, ts.URL+path, bytes.NewReader(b))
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
		if st := call("POST", "/api/auth/login", map[string]string{"username": user, "password": "motdepasse-test"}, nil); st != 200 {
			t.Fatalf("login %s: %d", user, st)
		}
		return call
	}
	admin := login("chef")

	var me auth.User
	admin("GET", "/api/auth/me", nil, &me)
	if me.RoleLabel != "Administrateur" || !slices.Contains(me.Permissions, auth.PermKeysManage) {
		t.Fatalf("me: %+v", me)
	}

	// Built-in roles cannot be edited or deleted.
	if st := admin("PATCH", "/api/roles/analyst", map[string]any{"permissions": []string{}}, nil); st != 400 {
		t.Errorf("edit built-in: %d", st)
	}
	if st := admin("DELETE", "/api/roles/viewer", nil, nil); st != 400 {
		t.Errorf("delete built-in: %d", st)
	}
	if st := admin("POST", "/api/roles", map[string]any{"label": "X", "permissions": []string{"nope"}}, nil); st != 400 {
		t.Errorf("unknown permission: %d", st)
	}

	// A manager of accounts who can read cases, nothing else.
	var mgr role
	if st := admin("POST", "/api/roles", map[string]any{"label": "Gestion des comptes",
		"permissions": []string{auth.PermUsersManage, auth.PermCaseRead}}, &mgr); st != 201 || mgr.Builtin {
		t.Fatalf("create role: %d %+v", st, mgr)
	}
	if st := admin("POST", "/api/roles", map[string]any{"label": "Gestion des comptes"}, nil); st != 409 {
		t.Errorf("duplicate label: %d", st)
	}
	if st := admin("POST", "/api/users", map[string]string{"username": "gest", "password": "motdepasse-test", "role": mgr.Name}, nil); st != 201 {
		t.Fatalf("create user: %d", st)
	}
	var target auth.User
	if st := admin("POST", "/api/users", map[string]string{"username": "lect", "password": "motdepasse-test", "role": "viewer"}, &target); st != 201 {
		t.Fatalf("create viewer: %d", st)
	}
	gest := login("gest")

	// It holds its permissions, and only them.
	if st := gest("GET", "/api/cases", nil, nil); st != 200 {
		t.Errorf("read cases: %d", st)
	}
	if st := gest("POST", "/api/cases", map[string]string{"name": "Non"}, nil); st != 403 {
		t.Errorf("create case without cases.create: %d", st)
	}
	if st := gest("GET", "/api/audit", nil, nil); st != 403 {
		t.Errorf("audit without audit.read: %d", st)
	}

	// No escalation: neither through accounts nor through roles.
	for _, r := range []string{"admin", "analyst"} {
		if st := gest("POST", "/api/users", map[string]string{"username": "esc-" + r, "password": "motdepasse-test", "role": r}, nil); st != 403 {
			t.Errorf("give %s: %d", r, st)
		}
		if st := gest("PATCH", "/api/users/"+itoa(target.ID), map[string]string{"role": r}, nil); st != 403 {
			t.Errorf("promote to %s: %d", r, st)
		}
	}
	if st := gest("PATCH", "/api/users/"+itoa(me.ID), map[string]string{"password": "un-autre-mot-de-passe"}, nil); st != 403 {
		t.Errorf("take over admin: %d", st)
	}
	if st := gest("DELETE", "/api/users/"+itoa(me.ID), nil, nil); st != 403 {
		t.Errorf("delete admin: %d", st)
	}
	if st := gest("POST", "/api/roles", map[string]any{"label": "Clés", "permissions": []string{auth.PermKeysManage}}, nil); st != 403 {
		t.Errorf("role with a permission it lacks: %d", st)
	}
	if st := gest("PATCH", "/api/roles/"+mgr.Name, map[string]any{"permissions": []string{auth.PermUsersManage, auth.PermCaseRead, auth.PermAuditRead}}, nil); st != 403 {
		t.Errorf("extend own role: %d", st)
	}
	var me2 auth.User
	gest("GET", "/api/auth/me", nil, &me2)
	if st := gest("PATCH", "/api/users/"+itoa(me2.ID), map[string]string{"role": "viewer"}, nil); st != 400 {
		t.Errorf("change own role: %d", st)
	}
	// What it holds, it may give.
	if st := gest("PATCH", "/api/users/"+itoa(target.ID), map[string]string{"role": mgr.Name}, nil); st != 204 {
		t.Errorf("give own role: %d", st)
	}

	// A change of the role applies at the next request.
	if st := admin("PATCH", "/api/roles/"+mgr.Name, map[string]any{"permissions": []string{auth.PermUsersManage, auth.PermCaseRead, auth.PermAuditRead}}, nil); st != 200 {
		t.Fatalf("extend role: %d", st)
	}
	if st := gest("GET", "/api/audit", nil, nil); st != 200 {
		t.Errorf("audit after extension: %d", st)
	}

	// A role in use is not deleted.
	if st := admin("DELETE", "/api/roles/"+mgr.Name, nil, nil); st != 409 {
		t.Errorf("delete role in use: %d", st)
	}
	var roles []role
	admin("GET", "/api/roles", nil, &roles)
	if len(roles) != 4 || !roles[0].Builtin || roles[3].Users != 2 {
		t.Errorf("roles: %+v", roles)
	}
}
