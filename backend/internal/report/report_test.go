package report

import (
	"strings"
	"testing"
	"time"
)

func at(s string) *time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return &t
}

func sample() *Report {
	return &Report{
		GeneratedAt: time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC),
		GeneratedBy: "ana",
		Case:        Case{ID: 3, Name: "Intrusion web", Description: "Webshell sur le\nfrontal <b>public</b>", Status: "open", CreatedBy: "ana", CreatedAt: time.Date(2026, 11, 20, 8, 0, 0, 0, time.UTC)},
		Machines: []Machine{{Collection: "web1-orc", Hostname: "web1", OS: "Linux", Format: "uac", SHA256: "abc", Size: 3 << 20,
			ImportedAt: time.Date(2026, 11, 21, 9, 0, 0, 0, time.UTC),
			Runs:       []Run{{Engine: "linuxlogs", Status: "done", FinishedAt: at("2026-11-21T09:30:00Z"), Versions: map[string]string{"sigmahq": "r2026-11", "platform-linux-rules": "abcd"}}}}},
		Findings: []Finding{
			{Collection: "web1-orc", Host: "web1", Engine: "linuxlogs", TS: at("2026-11-13T14:05:00Z"), Severity: "medium", Rule: "Force brute SSH", Target: "25 événements | corrélés", Note: "Depuis 203.0.113.66", TriagedBy: "ana"},
			{Collection: "web1-orc", Host: "web1", Engine: "weblogs", TS: at("2026-11-13T14:02:00Z"), Severity: "critical", Rule: "Webshell", Target: "POST /x.php"},
			{Collection: "web1-orc", Host: "web1", Engine: "weblogs", TS: at("2026-11-13T15:00:00Z"), Severity: "critical", Rule: "Webshell", Target: "POST /y.php"},
			{Collection: "web1-orc", Host: "", Engine: "yara", Severity: "high", Rule: "PHP_Webshell", Target: "/var/www/x.php"},
		},
		Pending:       map[string]int{"high": 2, "low": 5},
		FalsePositive: 4,
		IOCs: []IOC{
			{Type: "url", Value: "https://evil.example.com/a.b?x=1", Severity: "high", Hits: 2},
			{Type: "ip", Value: "203.0.113.66", Severity: "high", Source: "MISP", Global: true, Hits: 25},
		},
	}
}

func TestSummaryAndTimeline(t *testing.T) {
	r := sample()
	s := r.Summary()
	if len(s) != 3 || s[0].Rule != "Webshell" || s[0].Count != 2 || s[1].Severity != "high" || s[2].Severity != "medium" {
		t.Fatalf("summary = %+v", s)
	}
	if FormatTS(s[0].First) != "2026-11-13 14:02:00 UTC" || FormatTS(s[0].Last) != "2026-11-13 15:00:00 UTC" {
		t.Errorf("période webshell = %s / %s", FormatTS(s[0].First), FormatTS(s[0].Last))
	}
	if s[1].Hosts[0] != "web1-orc" {
		t.Errorf("machine sans hôte = %v, attendu le nom de collecte", s[1].Hosts)
	}
	tl, cut := r.Timeline()
	if cut || tl[0].Target != "POST /x.php" || tl[3].TS != nil {
		t.Errorf("chronologie = %+v", tl)
	}
	first, last := r.Period()
	if FormatTS(first) != "2026-11-13 14:02:00 UTC" || FormatTS(last) != "2026-11-13 15:00:00 UTC" {
		t.Errorf("période = %s / %s", FormatTS(first), FormatTS(last))
	}
	if r.PendingTotal() != 7 {
		t.Errorf("à qualifier = %d", r.PendingTotal())
	}
}

func TestTimelineCap(t *testing.T) {
	r := &Report{}
	for i := 0; i < MaxTimeline+10; i++ {
		r.Findings = append(r.Findings, Finding{Rule: "x", Severity: "low"})
	}
	if tl, cut := r.Timeline(); len(tl) != MaxTimeline || !cut {
		t.Errorf("len=%d cut=%v", len(tl), cut)
	}
}

func TestDefang(t *testing.T) {
	cases := map[[2]string]string{
		{"url", "https://evil.example.com/a.b?x=1"}:  "hxxps://evil[.]example[.]com/a.b?x=1",
		{"url", "http://1.2.3.4"}:                    "hxxp://1[.]2[.]3[.]4",
		{"domain", "evil.example.com"}:               "evil[.]example[.]com",
		{"ip", "203.0.113.66"}:                       "203[.]0[.]113[.]66",
		{"ip", "2001:db8::1"}:                        "2001[:]db8[:][:]1",
		{"hash", "d41d8cd98f00b204e9800998ecf8427e"}: "d41d8cd98f00b204e9800998ecf8427e",
		{"path", "/tmp/a.sh"}:                        "/tmp/a.sh",
	}
	for in, want := range cases {
		if got := Defang(in[0], in[1]); got != want {
			t.Errorf("Defang(%s, %s) = %s, attendu %s", in[0], in[1], got, want)
		}
	}
}

func TestMarkdown(t *testing.T) {
	md := Markdown(sample())
	for _, want := range []string{
		"# Rapport d'incident : Intrusion web",
		"> Webshell sur le\n> frontal &lt;b&gt;public&lt;/b&gt;",
		"Détections confirmées : 4 (Critique : 2, Élevée : 1, Moyenne : 1)",
		"**Rapport provisoire** : 7 détections restent à qualifier (Élevée : 2, Faible : 5)",
		"| Critique | Webshell | Journaux web | web1 | 2 | 2026-11-13 14:02:00 UTC | 2026-11-13 15:00:00 UTC |",
		"25 événements \\| corrélés",
		"`hxxps://evil[.]example[.]com/a.b?x=1`",
		"MISP (bibliothèque globale) | 25 |",
		"- Journaux Linux : done, 2026-11-21 09:30:00 UTC ; platform-linux-rules abcd, sigmahq r2026-11",
		"| 3.0 Mio |",
		"  > Depuis 203.0.113.66",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown sans %q\n%s", want, md)
		}
	}
	if strings.Contains(md, "https://evil") {
		t.Error("indicateur non neutralisé")
	}
}

func TestMarkdownEmptyCase(t *testing.T) {
	md := Markdown(&Report{Case: Case{Name: "Vide", Status: "closed"}})
	for _, want := range []string{"Aucune collecte", "Aucune détection n'a été confirmée", "Aucun événement confirmé", "Aucun indicateur"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown vide sans %q", want)
		}
	}
	if strings.Contains(md, "Rapport provisoire") {
		t.Error("avertissement provisoire sans détection à qualifier")
	}
}

func TestMdCode(t *testing.T) {
	if got := mdCode("a`b"); got != "``a`b``" {
		t.Errorf("mdCode = %s", got)
	}
	if got := mdCode("`x"); got != "`` `x ``" {
		t.Errorf("mdCode = %s", got)
	}
}

func TestHTMLEscapes(t *testing.T) {
	r := sample()
	r.Findings[1].Target = `<script>alert(1)</script>`
	h, err := HTML(r)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(h, "<script>alert") {
		t.Error("contenu non échappé")
	}
	for _, want := range []string{"&lt;script&gt;", "Rapport provisoire", "hxxps://evil[.]example[.]com", `class="sev sev-critical"`, "<title>Rapport d'incident : Intrusion web</title>"} {
		if !strings.Contains(h, want) {
			t.Errorf("html sans %q", want)
		}
	}
}
