package sources

import "testing"

func TestBlueTeamBuiltins(t *testing.T) {
	want := map[string]struct {
		role string
		repo string
		path string
	}{
		"joe-security-sigma": {RoleSigmaRules, "joesecurity/sigma-rules", "rules"},
		"loldrivers-sigma":   {RoleSigmaRules, "magicsword-io/LOLDrivers", "detections/sigma"},
		"loldrivers-yara":    {RoleYaraRules, "magicsword-io/LOLDrivers", "detections/yara"},
	}

	for _, source := range Builtins() {
		expected, ok := want[source.ID]
		if !ok {
			continue
		}
		if source.Role != expected.role || source.Spec.Repo != expected.repo {
			t.Errorf("%s: got role=%q repo=%q", source.ID, source.Role, source.Spec.Repo)
		}
		if len(source.Spec.Subpaths) != 1 || source.Spec.Subpaths[0] != expected.path {
			t.Errorf("%s: got subpaths=%v, want [%s]", source.ID, source.Spec.Subpaths, expected.path)
		}
		delete(want, source.ID)
	}

	for id := range want {
		t.Errorf("missing blue-team builtin %s", id)
	}
}
