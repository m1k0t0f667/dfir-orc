package api

import "testing"

func TestSuggestField(t *testing.T) {
	fs := []stackField{
		{Field: "Created", FillRate: 1, Distinct: 50, Example: "2026-11-13T14:00:00Z"},
		{Field: "Name", FillRate: 1, Distinct: 40, Example: "svc"},
		{Field: "PathName", FillRate: 0.9, Distinct: 30, Example: `C:\x.exe`},
		{Field: "Rare", FillRate: 0.1, Distinct: 5, Example: "x"},
	}
	if i := suggestField(fs); fs[i].Field != "PathName" {
		t.Errorf("priorité : %s", fs[i].Field)
	}
	// Constant or sparse priority fields are skipped; timestamps are never suggested.
	fs = []stackField{
		{Field: "Name", FillRate: 1, Distinct: 1, Example: "svc"},
		{Field: "When", FillRate: 1, Distinct: 90, Example: "2026-11-13 14:00:00"},
		{Field: "Thing", FillRate: 0.8, Distinct: 12, Example: "a"},
		{Field: "Other", FillRate: 0.8, Distinct: 3, Example: "b"},
	}
	if i := suggestField(fs); i < 0 || fs[i].Field != "Thing" {
		t.Errorf("repli : %v", i)
	}
	if i := suggestField([]stackField{{Field: "x", FillRate: 0.2, Distinct: 9}}); i != -1 {
		t.Errorf("aucun champ exploitable attendu, obtenu %d", i)
	}
}

func TestScalarString(t *testing.T) {
	for in, want := range map[any]string{"a": "a", 4.0: "4", 1.5: "1.5", true: "true"} {
		if got, ok := scalarString(in); !ok || got != want {
			t.Errorf("%v → %q", in, got)
		}
	}
	if _, ok := scalarString(map[string]any{}); ok {
		t.Error("objet accepté")
	}
}
