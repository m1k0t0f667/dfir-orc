package cases

import (
	"strings"
	"testing"
)

func TestDatabaseNames(t *testing.T) {
	const uuid = "0c0c32b3-91bb-464e-8658-e78207649050"
	if n := (&Manager{prefix: prefix("dfirlab")}).DatabaseName(uuid); n != "dfirlab_case_0c0c32b391bb464e8658e78207649050" {
		t.Fatal(n)
	}
	// Instances of one server must never own each other's databases.
	names := []string{"dfirlab", "dfirlab_case_b", "dfirlab_production_client_a", "dfirlab_production_client_b", strings.Repeat("é", 31)}
	for _, a := range names {
		m := &Manager{prefix: prefix(a)}
		if m.IsCaseDatabase(a) {
			t.Fatalf("%s is taken for a case", a)
		}
		for _, b := range names {
			n := (&Manager{prefix: prefix(b)}).DatabaseName(uuid)
			if len(n) > 63 {
				t.Fatalf("%s: %d bytes", n, len(n))
			}
			if m.IsCaseDatabase(n) != (a == b) {
				t.Fatalf("%s of %s, seen from %s", n, b, a)
			}
		}
	}
}
