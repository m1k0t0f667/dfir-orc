package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"testing"

	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/casestest"
)

// Members of a case: the role in the case gives the permissions there, and
// nobody gives more than they hold.
func TestIntegrationMembers(t *testing.T) {
	m := casestest.New(t)
	hash, _ := auth.HashPassword("motdepasse-test")
	casestest.User(t, m, "chef", hash, "admin")
	ids := map[string]int64{}
	for _, u := range []string{"ana", "bob", "lea"} {
		ids[u] = casestest.User(t, m, u, hash, "analyst")
	}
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
	admin, ana, bob, lea := login("chef"), login("ana"), login("bob"), login("lea")

	// Ana creates the case and leads it.
	var c caseRow
	if st := ana("POST", "/api/cases", map[string]string{"name": "Charlie"}, &c); st != 201 || !c.Member || len(c.Permissions) == 0 {
		t.Fatalf("create: %d %+v", st, c)
	}
	base := fmt.Sprintf("/api/cases/%d", c.ID)
	var listed []caseRow
	if bob("GET", "/api/cases", nil, &listed); len(listed) != 0 {
		t.Fatalf("bob sees %+v", listed)
	}
	if st := bob("GET", base, nil, nil); st != 404 {
		t.Errorf("non-member: %d", st)
	}

	// Bob joins as a reader: he reads, and writes nothing.
	if st := ana("POST", base+"/members", map[string]any{"user_id": ids["bob"], "role": "viewer"}, nil); st != 204 {
		t.Fatalf("add bob: %d", st)
	}
	if st := bob("GET", base, nil, &c); st != 200 || c.Member != true || len(c.Permissions) != 1 {
		t.Errorf("reader: %d %+v", st, c)
	}
	if st := bob("PATCH", base, map[string]string{"name": "Non"}, nil); st != 403 {
		t.Errorf("reader renames: %d", st)
	}
	if st := bob("POST", base+"/members", map[string]any{"user_id": ids["lea"], "role": "viewer"}, nil); st != 403 {
		t.Errorf("reader adds a member: %d", st)
	}

	// An analyst of the case cannot manage the members, nor give the lead.
	if st := ana("PATCH", fmt.Sprintf("%s/members/%d", base, ids["bob"]), map[string]string{"role": "analyst"}, nil); st != 204 {
		t.Fatalf("promote bob: %d", st)
	}
	if st := bob("PATCH", base, map[string]string{"description": "vu"}, nil); st != 200 {
		t.Errorf("analyst updates: %d", st)
	}
	if st := bob("POST", base+"/members", map[string]any{"user_id": ids["lea"], "role": "lead"}, nil); st != 403 {
		t.Errorf("analyst gives the lead: %d", st)
	}
	if st := bob("DELETE", base, map[string]string{"name": "Charlie"}, nil); st != 403 {
		t.Errorf("analyst deletes the case: %d", st)
	}

	// A custom role with one permission of a case is just that.
	var narrow role
	if st := admin("POST", "/api/roles", map[string]any{"label": "Lecture seule + membres", "permissions": []string{auth.PermCaseRead, auth.PermCaseMembers}}, &narrow); st != 201 {
		t.Fatalf("role: %d", st)
	}
	if st := ana("POST", base+"/members", map[string]any{"user_id": ids["lea"], "role": narrow.Name}, nil); st != 204 {
		t.Fatalf("add lea: %d", st)
	}
	var mem struct {
		Members []member     `json:"members"`
		Roles   []roleChoice `json:"roles"`
	}
	if lea("GET", base+"/members", nil, &mem); len(mem.Members) != 3 || len(mem.Roles) != 2 {
		t.Fatalf("lea may give viewer and her own role only: %+v", mem)
	}
	if st := lea("PATCH", fmt.Sprintf("%s/members/%d", base, ids["bob"]), map[string]string{"role": "viewer"}, nil); st != 403 {
		t.Errorf("lea demotes an analyst: %d", st)
	}
	if st := lea("PATCH", base, map[string]string{"name": "Non"}, nil); st != 403 {
		t.Errorf("lea renames: %d", st)
	}

	// The admin must join, and the case records it.
	if st := admin("POST", base+"/members", map[string]any{"user_id": ids["lea"], "role": "viewer"}, nil); st != 404 {
		t.Errorf("admin manages a case without joining: %d", st)
	}
	if st := admin("POST", base+"/join", map[string]any{}, nil); st != 200 {
		t.Fatalf("join: %d", st)
	}
	if st := admin("PATCH", fmt.Sprintf("%s/members/%d", base, ids["lea"]), map[string]string{"role": "viewer"}, nil); st != 204 {
		t.Errorf("admin after joining: %d", st)
	}
	if st := ana("POST", base+"/join", map[string]any{}, nil); st != 403 {
		t.Errorf("join without cases.admin: %d", st)
	}

	// Anyone leaves; a removed member no longer sees the case.
	if st := lea("DELETE", fmt.Sprintf("%s/members/%d", base, ids["lea"]), nil, nil); st != 204 {
		t.Errorf("leave: %d", st)
	}
	if st := ana("DELETE", fmt.Sprintf("%s/members/%d", base, ids["bob"]), nil, nil); st != 204 {
		t.Errorf("remove bob: %d", st)
	}
	for name, call := range map[string]caller{"lea": lea, "bob": bob} {
		if st := call("GET", base, nil, nil); st != 404 {
			t.Errorf("%s after leaving: %d", name, st)
		}
	}
	var log []auditRow
	ana("GET", base+"/audit", nil, &log)
	actions := map[string]int{}
	for _, e := range log {
		actions[e.Action]++
	}
	if actions["member.add"] != 2 || actions["member.update"] != 2 || actions["member.remove"] != 2 || actions["case.join"] != 1 {
		t.Errorf("log of the case: %v", actions)
	}
	// A role that nobody holds any more can go.
	if st := admin("DELETE", "/api/roles/"+narrow.Name, nil, nil); st != 204 {
		t.Errorf("delete a role no longer used: %d", st)
	}
}
