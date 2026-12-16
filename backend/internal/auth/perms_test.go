package auth

import "testing"

func TestCatalog(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range Permissions {
		if seen[p.ID] || (p.Scope != ScopePlatform && p.Scope != ScopeCase) || p.Label == "" {
			t.Errorf("bad permission %+v", p)
		}
		seen[p.ID] = true
	}
	for _, r := range BuiltinRoles {
		for _, p := range r.Perms {
			if !seen[p] {
				t.Errorf("role %s: unknown permission %s", r.Name, p)
			}
		}
	}
}

func TestCanGrant(t *testing.T) {
	admin := &User{all: true, Permissions: AllPermissions()}
	manager := &User{Permissions: []string{PermUsersManage, PermCaseRead}}
	cases := []struct {
		u     *User
		all   bool
		perms []string
		want  bool
	}{
		{admin, true, nil, true},
		{manager, true, nil, false},
		{manager, false, []string{PermCaseRead}, true},
		{manager, false, []string{PermCaseRead, PermKeysManage}, false},
		{manager, false, nil, true},
		{nil, false, nil, false},
	}
	for i, c := range cases {
		if got := c.u.CanGrant(c.all, c.perms); got != c.want {
			t.Errorf("%d: got %v", i, got)
		}
	}
	if manager.Can(PermKeysManage) || !manager.Can(PermUsersManage) || !admin.Can(PermKeysManage) {
		t.Error("Can")
	}
	// A permission of a case depends on the role in the case, never on the
	// role on the platform.
	if manager.Can(PermCaseRead) || admin.Can(PermCaseRead) {
		t.Error("Can must not answer for a case")
	}
}
