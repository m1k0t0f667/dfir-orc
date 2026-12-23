package analysis

import (
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const journalTestRules = `
title: Sudo ouvre un shell
id: 00000000-0000-0000-0000-0000000000a1
status: test
logsource: {product: linux, service: sudo}
detection:
  selection:
    COMMAND|endswith: '/bash'
    USER: root
  condition: selection
level: medium
---
title: Compte inconnu
id: 00000000-0000-0000-0000-0000000000a2
status: test
logsource: {product: linux, service: auth}
detection:
  keywords:
    - 'Invalid user'
  condition: keywords
level: low
---
title: Tâche planifiée de sauvegarde
id: 00000000-0000-0000-0000-0000000000a3
status: test
logsource: {product: linux, service: cron}
detection:
  keywords:
    - 'backup.sh'
  condition: keywords
level: low
---
title: Trace Python
id: 00000000-0000-0000-0000-0000000000a4
status: test
logsource: {product: linux, service: syslog}
detection:
  keywords:
    - 'ValueError: fin de trace'
  condition: keywords
level: low
`

// writeJournal unpacks a journal of internal/journald/testdata (twenty-two
// entries of a fictitious srv-web01, 2026-11-30 08:15:00 to 08:16:40 UTC)
// where a collection keeps it.
func writeJournal(t *testing.T, root, fixture string) {
	t.Helper()
	f, err := os.Open(filepath.Join("..", "journald", "testdata", fixture+".journal.gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(gz)
	if err != nil {
		t.Fatal(err)
	}
	writeLog(t, root, "uploads/auto/var/log/journal/0a1b2c3d4e5f60718293a4b5c6d7e8f9/system.journal", string(b))
}

func runJournalTest(t *testing.T, root string) (map[string]any, *recEvents, map[string][]Finding, string) {
	t.Helper()
	rulesDir := filepath.Join(t.TempDir(), "sigma")
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rulesDir, "linux.yml"), []byte(journalTestRules), 0o644); err != nil {
		t.Fatal(err)
	}
	rules, err := loadLinuxRulesFrom(dirSources(rulesDir))
	if err != nil {
		t.Fatal(err)
	}
	ev, fd := &recEvents{}, &memFindings{}
	var log strings.Builder
	stats, skip, err := runLinuxLogsWith(context.Background(), func() (*linuxRuleSet, error) { return rules, nil }, root, "srv-web01", ev, fd, &log)
	if err != nil || skip != "" {
		t.Fatalf("err=%v skip=%q\n%s", err, skip, log.String())
	}
	byTitle := map[string][]Finding{}
	for _, f := range fd.items {
		byTitle[f.RuleTitle] = append(byTitle[f.RuleTitle], f)
	}
	return stats, ev, byTitle, log.String()
}

// A machine that only keeps journald: its entries feed the timeline and the
// same rules as the text logs, with journald's own time.
func TestLinuxLogsJournalOnly(t *testing.T) {
	root := t.TempDir()
	writeJournal(t, root, "zstd-compact")
	// Neither a journal nor readable as one: left out, the rest is read.
	writeLog(t, root, "uploads/auto/var/log/journal/0a1b2c3d4e5f60718293a4b5c6d7e8f9/user-1000.journal", "pas un journal\n")

	stats, ev, byTitle, log := runJournalTest(t, root)
	for title, n := range map[string]int{
		"Sudo ouvre un shell":                     1, // sudo fields parsed from the entry
		"Compte inconnu":                          1, // authpriv facility is the "auth" service
		"Tâche planifiée de sauvegarde":           1, // CRON is the cron service
		"Trace Python":                            1, // found in a compressed field
		"Force brute SSH depuis une même adresse": 0, // 13 failures, the rule asks for 20
		"Connexion SSH réussie en root":           0,
	} {
		if len(byTitle[title]) != n {
			t.Errorf("%s : %d détections, attendu %d\n%s", title, len(byTitle[title]), n, log)
		}
	}
	if sudo := byTitle["Sudo ouvre un shell"]; len(sudo) == 1 {
		want := time.Date(2026, 11, 30, 8, 15, 41, 500_000_000, time.UTC)
		if sudo[0].TS == nil || !sudo[0].TS.Equal(want) {
			t.Errorf("heure sudo : %v", sudo[0].TS)
		}
		if !strings.HasSuffix(sudo[0].Target, "/system.journal:17") {
			t.Errorf("cible : %s", sudo[0].Target)
		}
		if d := string(sudo[0].Data); !strings.Contains(d, `"sudo_user":"deploy"`) || !strings.Contains(d, `"unit":"session-4.scope"`) ||
			!strings.Contains(d, `2026-11-30T08:15:41.500000Z srv-web01 sudo[2340]:   deploy : TTY=pts/0`) {
			t.Errorf("données : %s", d)
		}
	}
	if ev.n != 22 || ev.untimed != 0 {
		t.Errorf("timeline : %d événements, %d sans heure", ev.n, ev.untimed)
	}
	if ev.messages[2] != "sshd: Failed password for root from 203.0.113.45 port 50122 ssh2" || ev.messages[17] != "cron: (root) CMD (/usr/local/bin/backup.sh)" {
		t.Errorf("messages : %q, %q", ev.messages[2], ev.messages[17])
	}
	lines, _ := stats["lines"].(map[string]int)
	if lines["journal"] != 22 || stats["files"] != 2 || stats["journal_unreadable"] != 1 || stats["journal_twins"] != 0 || stats["journal_undecoded"] != 0 || stats["journal_incomplete"] != 0 {
		t.Errorf("stats %+v", stats)
	}
	if !strings.Contains(log, "user-1000.journal (journal) : non lu, pas un fichier journal systemd") {
		t.Errorf("journal illisible non signalé :\n%s", log)
	}
}

// rsyslog copies what journald receives into auth.log: read from both, each
// message would appear twice and the twelve SSH failures would count as
// twenty-four, enough for the brute force rule. The journal entries a text
// log already holds are left out.
func TestLinuxLogsJournalAndText(t *testing.T) {
	root := t.TempDir()
	writeJournal(t, root, "lz4-regular")
	writeLog(t, root, "uploads/auto/etc/timezone", "Europe/Paris\n")

	// Local time without year or zone, as rsyslog writes by default.
	var auth []string
	for i := 0; i < 12; i++ {
		auth = append(auth, fmt.Sprintf("Nov 30 09:15:%02d srv-web01 sshd[%d]: Failed password for root from 203.0.113.45 port %d ssh2", 10+i, 2301+i, 50122+i))
	}
	auth = append(auth,
		"Nov 30 09:15:24 srv-web01 sshd[2315]: Invalid user oracle from 203.0.113.45 port 50140",
		"Nov 30 09:15:30 srv-web01 sshd[2320]: Accepted password for deploy from 203.0.113.45 port 50150 ssh2",
		"Nov 30 09:15:41 srv-web01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/bash",
		// Only in the text log: the journal of that moment is gone.
		"Nov 30 07:00:00 srv-web01 sshd[1500]: Accepted publickey for deploy from 192.0.2.10 port 40000 ssh2",
	)
	p := "uploads/auto/var/log/auth.log"
	writeLog(t, root, p, strings.Join(auth, "\n")+"\n")
	// The year of these lines comes from the date of the file.
	when := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(filepath.Join(root, filepath.FromSlash(p)), when, when); err != nil {
		t.Fatal(err)
	}

	stats, ev, byTitle, log := runJournalTest(t, root)
	for title, n := range map[string]int{
		"Sudo ouvre un shell":                     1,
		"Compte inconnu":                          1,
		"Tâche planifiée de sauvegarde":           1,
		"Trace Python":                            1,
		"Force brute SSH depuis une même adresse": 0,
	} {
		if len(byTitle[title]) != n {
			t.Errorf("%s : %d détections, attendu %d\n%s", title, len(byTitle[title]), n, log)
		}
	}
	// 16 text lines, and the 7 journal entries no text line holds.
	if ev.n != 16+7 || stats["journal_twins"] != 15 {
		t.Errorf("timeline : %d événements, %v jumeaux\n%s", ev.n, stats["journal_twins"], log)
	}
	lines, _ := stats["lines"].(map[string]int)
	if lines["auth"] != 16 || lines["journal"] != 7 {
		t.Errorf("lignes %v", lines)
	}
	if !strings.Contains(log, "22 entrées, 0 sans message, 15 déjà lues dans un journal texte") {
		t.Errorf("journal de l'analyse :\n%s", log)
	}
}

// A journal cut short gives the entries it still holds, and the analysis
// says the file was not read whole.
func TestLinuxLogsJournalIncomplete(t *testing.T) {
	root := t.TempDir()
	writeJournal(t, root, "plain-compact")
	p := filepath.Join(root, filepath.FromSlash("uploads/auto/var/log/journal/0a1b2c3d4e5f60718293a4b5c6d7e8f9/system.journal"))
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	cut := strings.Index(string(b), "Accepted password for deploy")
	if cut < 0 {
		t.Fatal("message introuvable")
	}
	if err := os.WriteFile(p, b[:cut], 0o644); err != nil {
		t.Fatal(err)
	}
	stats, ev, _, log := runJournalTest(t, root)
	// Kernel, systemd, twelve failures and the unknown account.
	if ev.n != 15 || stats["journal_incomplete"] != 1 {
		t.Errorf("timeline %d, stats %+v\n%s", ev.n, stats, log)
	}
	if !strings.Contains(log, "lecture incomplète : 22 entrées annoncées par l'en-tête, 15 lues") || !strings.Contains(log, "objet invalide à l'offset") {
		t.Errorf("journal de l'analyse :\n%s", log)
	}
}

// XZ, which journald wrote before LZ4 and zstd, is not decoded: the long
// fields are missing and the analysis says how many.
func TestLinuxLogsJournalUndecoded(t *testing.T) {
	root := t.TempDir()
	writeJournal(t, root, "xz-compact")
	stats, ev, byTitle, log := runJournalTest(t, root)
	// The two entries whose message is compressed have none left.
	if ev.n != 20 || stats["journal_undecoded"] != 2 || stats["unparsed_lines"] != 2 || len(byTitle["Trace Python"]) != 0 {
		t.Errorf("timeline %d, stats %+v", ev.n, stats)
	}
	if !strings.Contains(log, "2 champs non lus (xz)") {
		t.Errorf("journal de l'analyse :\n%s", log)
	}
}
