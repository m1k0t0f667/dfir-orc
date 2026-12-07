package cti

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func sample() *Export {
	t0 := time.Date(2026, 11, 2, 10, 0, 0, 0, time.UTC)
	return &Export{
		CaseID: 7, CaseName: "Compromission web", CaseStatus: "open", Created: t0, Generated: t0.Add(48 * time.Hour), TLP: "amber",
		Indicators: []Indicator{
			{Type: "ip", Value: "203.0.113.66", Description: "C2", Severity: "high", Hits: 3, Created: t0, Updated: t0},
			{Type: "ip", Value: "2001:db8::1", Severity: "medium", Created: t0, Updated: t0},
			{Type: "domain", Value: "evil.example.com", Severity: "medium", Created: t0, Updated: t0},
			{Type: "url", Value: "https://evil.example.com/a'b", Severity: "high", Created: t0, Updated: t0},
			{Type: "hash", Value: strings.Repeat("ab", 32), Description: "dropper", Severity: "critical", Created: t0, Updated: t0},
			{Type: "path", Value: `C:\Users\Public\x.exe`, Severity: "high", Created: t0, Updated: t0},
			{Type: "path", Value: "/var/www/html/93/model/x.php", Severity: "high", Created: t0, Updated: t0},
			{Type: "filename", Value: "x.php", Severity: "low", Created: t0, Updated: t0},
			{Type: "user", Value: "support_388945a0", Severity: "high", Created: t0, Updated: t0},
			{Type: "string", Value: "Invoke-Mimikatz", Severity: "high", Created: t0, Updated: t0},
		},
	}
}

func TestUUID5(t *testing.T) {
	a, b := UUID5("x"), UUID5("x")
	if a != b || a == UUID5("y") {
		t.Fatal("UUID5 doit être déterministe et distinct par nom")
	}
	if len(a) != 36 || a[14] != '5' || !strings.ContainsRune("89ab", rune(a[19])) {
		t.Fatalf("UUID v5 mal formé : %s", a)
	}
}

func TestMISPExport(t *testing.T) {
	b, err := MISP(sample())
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Event mispEvent
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	ev := doc.Event
	if ev.Info != "Compromission web" || ev.Date != "2026-11-02" || ev.Distribution != "0" || ev.Analysis != "1" {
		t.Fatalf("en-tête : %+v", ev)
	}
	// Threat level from the most severe IOC seen (the high C2), not the unseen critical hash.
	if ev.ThreatLevelID != "1" || len(ev.Tag) != 1 || ev.Tag[0].Name != "tlp:amber" {
		t.Fatalf("niveau/tag : %s %v", ev.ThreatLevelID, ev.Tag)
	}
	types := map[string]string{}
	for _, a := range ev.Attribute {
		types[a.Value] = a.Type
	}
	want := map[string]string{"203.0.113.66": "ip-dst", "evil.example.com": "domain", strings.Repeat("ab", 32): "sha256",
		`C:\Users\Public\x.exe`: "filename", "support_388945a0": "target-user", "Invoke-Mimikatz": "text"}
	for v, typ := range want {
		if types[v] != typ {
			t.Errorf("%s : %q, attendu %q", v, types[v], typ)
		}
	}
	if len(ev.Attribute) != 10 {
		t.Fatalf("%d attributs", len(ev.Attribute))
	}
	// Re-export: same UUIDs.
	b2, _ := MISP(sample())
	var doc2 struct{ Event mispEvent }
	_ = json.Unmarshal(b2, &doc2)
	if doc2.Event.UUID != ev.UUID || doc2.Event.Attribute[0].UUID != ev.Attribute[0].UUID {
		t.Fatal("les UUID doivent être stables d'un export à l'autre")
	}
}

func TestStixPattern(t *testing.T) {
	for _, c := range []struct {
		i    Indicator
		want string
	}{
		{Indicator{Type: "ip", Value: "203.0.113.66"}, "[ipv4-addr:value = '203.0.113.66']"},
		{Indicator{Type: "ip", Value: "2001:db8::1"}, "[ipv6-addr:value = '2001:db8::1']"},
		{Indicator{Type: "url", Value: "https://e.x/a'b"}, `[url:value = 'https://e.x/a\'b']`},
		{Indicator{Type: "hash", Value: strings.Repeat("a", 32)}, "[file:hashes.'MD5' = '" + strings.Repeat("a", 32) + "']"},
		{Indicator{Type: "path", Value: `C:\Temp\x.exe`}, `[file:parent_directory_ref.path = 'C:\\Temp' AND file:name = 'x.exe']`},
		{Indicator{Type: "path", Value: `/tmp/.x/`}, `[directory:path = '/tmp/.x']`},
		{Indicator{Type: "string", Value: "abc"}, ""},
	} {
		if got := StixPattern(c.i); got != c.want {
			t.Errorf("%v : %s, attendu %s", c.i, got, c.want)
		}
	}
}

func TestSTIXExportRoundTrip(t *testing.T) {
	e := sample()
	b, skipped, err := STIX(e)
	if err != nil {
		t.Fatal(err)
	}
	if skipped != 1 {
		t.Fatalf("chaînes ignorées : %d", skipped)
	}
	var bundle struct {
		Type    string
		Objects []map[string]any
	}
	if err := json.Unmarshal(b, &bundle); err != nil || bundle.Type != "bundle" {
		t.Fatalf("bundle : %v", err)
	}
	kinds := map[string]int{}
	for _, o := range bundle.Objects {
		kinds[o["type"].(string)]++
		if o["type"] == "report" && len(o["object_refs"].([]any)) != 9 {
			t.Fatalf("report : %v", o["object_refs"])
		}
	}
	if kinds["indicator"] != 9 || kinds["identity"] != 1 || kinds["marking-definition"] != 1 || kinds["report"] != 1 {
		t.Fatalf("objets : %v", kinds)
	}
	if strings.Contains(string(b), "2001:db8::1") == false {
		t.Fatal("IPv6 manquante")
	}

	// What we export, we can import back.
	p, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if p.Format != "stix" || p.Title != "Compromission web" || len(p.Candidates) != 9 {
		t.Fatalf("relecture : %s %q %d %v", p.Format, p.Title, len(p.Candidates), p.Candidates)
	}
	got := map[string]string{}
	for _, c := range p.Candidates {
		got[c.Value] = c.Type
	}
	for _, i := range e.Indicators[:9] {
		if got[i.Value] != i.Type {
			t.Errorf("%s : relu comme %q, attendu %q", i.Value, got[i.Value], i.Type)
		}
	}
}

func TestSTIXStrictAndClear(t *testing.T) {
	e := sample()
	e.TLP = "amber+strict"
	b, _, _ := STIX(e)
	if !strings.Contains(string(b), "TLP:AMBER+STRICT") || !strings.Contains(string(b), tlpMarkings["amber"].id) {
		t.Fatal("amber+strict : marquage amber et déclaration attendus")
	}
	e.TLP = "clear"
	b, _, _ = STIX(e)
	if !strings.Contains(string(b), tlpMarkings["white"].id) {
		t.Fatal("clear → TLP:WHITE")
	}
}

func TestMISPRoundTrip(t *testing.T) {
	e := sample()
	b, _ := MISP(e)
	p, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if p.Format != "misp" || len(p.Candidates) != 9 || p.Skipped["text"] != 1 { // free text is not imported
		t.Fatalf("relecture : %s %d", p.Format, len(p.Candidates))
	}
	got := map[string]string{}
	for _, c := range p.Candidates {
		got[c.Value] = c.Type
	}
	for _, i := range e.Indicators[:9] {
		if got[i.Value] != i.Type {
			t.Errorf("%s : relu comme %q, attendu %q", i.Value, got[i.Value], i.Type)
		}
	}
}

func TestParseMISPVariants(t *testing.T) {
	doc := `{"response":[{"Event":{"info":"Campagne X","Attribute":[
		{"type":"ip-dst|port","value":"198.51.100.7|443","comment":"C2"},
		{"type":"domain|ip","value":"bad.example.org|198.51.100.8"},
		{"type":"filename|sha1","value":"x.dll|` + strings.Repeat("c", 40) + `"},
		{"type":"text","value":"note libre"},
		{"type":"url","value":"http://x.example/a","deleted":true}],
		"Object":[{"name":"file","Attribute":[{"type":"md5","value":"` + strings.Repeat("d", 32) + `"}]}]}}]}`
	p, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	want := []Candidate{
		{Type: "ip", Value: "198.51.100.7", Description: "C2"},
		{Type: "domain", Value: "bad.example.org", Description: "Campagne X"},
		{Type: "ip", Value: "198.51.100.8", Description: "Campagne X"},
		{Type: "hash", Value: strings.Repeat("c", 40), Description: "x.dll — Campagne X"},
		{Type: "hash", Value: strings.Repeat("d", 32), Description: "Campagne X"},
	}
	if len(p.Candidates) != len(want) {
		t.Fatalf("%d candidats : %+v", len(p.Candidates), p.Candidates)
	}
	for i, w := range want {
		c := p.Candidates[i]
		if c.Type != w.Type || c.Value != w.Value || c.Description != w.Description {
			t.Errorf("%d : %+v, attendu %+v", i, c, w)
		}
	}
	if p.Skipped["text"] != 1 || p.Title != "Campagne X" {
		t.Fatalf("ignorés : %v, titre %q", p.Skipped, p.Title)
	}
}

func TestPatternIndicators(t *testing.T) {
	cs, skipped := PatternIndicators(`[ipv4-addr:value = '10.0.0.0/8'] OR [ipv4-addr:value = '192.0.2.1/32'] OR ` +
		`[domain-name:value != 'ok.example'] OR [file:hashes.'SHA-256' = 'AB'] OR [x-custom:foo = 'bar']`)
	if len(cs) != 2 || cs[0] != (Candidate{Type: "ip", Value: "192.0.2.1"}) || cs[1] != (Candidate{Type: "hash", Value: "AB"}) {
		t.Fatalf("candidats : %+v", cs)
	}
	if len(skipped) != 3 {
		t.Fatalf("ignorés : %v", skipped)
	}
}

func TestParseRejects(t *testing.T) {
	if _, err := Parse([]byte(`{"foo":1}`)); err != ErrNotCTI {
		t.Fatalf("attendu ErrNotCTI, obtenu %v", err)
	}
	if _, err := Parse([]byte(`{"foo":`)); err == nil {
		t.Fatal("JSON invalide accepté")
	}
	if !LooksLikeJSON("  {\"a\":1}") || LooksLikeJSON("1.2.3.4\n{x}") || LooksLikeJSON("{8a3c2f10-1b2c-4d5e-8f90-0123456789ab}\nevil.example.com") || !LooksLikeJSON(`{"Event": {"info": "tronqué"`) {
		t.Fatal("LooksLikeJSON")
	}
}
