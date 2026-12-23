package linuxlogs

import (
	"strings"
	"testing"
	"time"

	"github.com/hbriffaux/dfir-orc/backend/internal/journald"
)

func TestJournalKind(t *testing.T) {
	for rel, want := range map[string]string{
		"var/log/journal/0a1b2c3d4e5f60718293a4b5c6d7e8f9/system.journal":                                     KindJournal,
		"uploads/auto/var/log/journal/0a1b/system@e66b7cac8fae4c0e-000000000000a252-0006628514970157.journal": KindJournal,
		"[root]/var/log/journal/0a1b/user-1000.journal":                                                       KindJournal,
		"var/log/journal/0a1b/system@000662851519e6c9-4c7e75931655f450.journal~":                              KindJournal,
		"run/log/journal/0a1b/system.journal":                                                                 KindJournal,
		"home/alice/notes/journal/2026.journal":                                                               "", // not under a log directory
		"var/log/journal/0a1b/system.journal.txt":                                                             "",
		"var/log/journal.log": "",
	} {
		if got := kindOf(rel); got != want {
			t.Errorf("%s : %q, attendu %q", rel, got, want)
		}
	}
}

func TestJournalEvent(t *testing.T) {
	at := time.Date(2026, 11, 30, 8, 15, 10, 250_000_000, time.UTC)
	ev := journalEvent(&journald.Entry{Seqnum: 42, Realtime: at, BootID: "5f1c", Fields: map[string]string{
		"MESSAGE": "Failed password for invalid user admin from 203.0.113.45 port 50122 ssh2", "SYSLOG_IDENTIFIER": "sshd-session",
		"_PID": "2301", "SYSLOG_PID": "9999", "_HOSTNAME": "srv-web01", "SYSLOG_FACILITY": "10", "PRIORITY": "6",
		"_UID": "0", "_SYSTEMD_UNIT": "ssh.service", "_TRANSPORT": "syslog", "_EXE": "/usr/lib/openssh/sshd-session",
		"_SOURCE_REALTIME_TIMESTAMP": "1796026509999000", "_CAP_EFFECTIVE": "1ffffffffff", "_MACHINE_ID": "0a1b",
	}})
	if ev == nil || !ev.TS.Equal(at) || !ev.HasTS || ev.Program != "sshd" {
		t.Fatalf("%+v", ev)
	}
	want := map[string]string{
		"host": "srv-web01", "program": "sshd", "pid": "2301", "facility": "authpriv", "priority": "6", "uid": "0",
		"unit": "ssh.service", "transport": "syslog", "exe": "/usr/lib/openssh/sshd-session", "seqnum": "42", "boot_id": "5f1c",
		"user": "admin", "source_ip": "203.0.113.45", "source_port": "50122", "outcome": "failure", "auth_method": "password",
		"message": "Failed password for invalid user admin from 203.0.113.45 port 50122 ssh2",
	}
	if len(ev.Fields) != len(want) {
		t.Errorf("champs : %v", ev.Fields)
	}
	for k, v := range want {
		if ev.Fields[k] != v {
			t.Errorf("%s = %q, attendu %q", k, ev.Fields[k], v)
		}
	}
	if ev.Raw != "2026-11-30T08:15:10.250000Z srv-web01 sshd-session[2301]: Failed password for invalid user admin from 203.0.113.45 port 50122 ssh2" {
		t.Errorf("ligne : %q", ev.Raw)
	}
	// The program's own time, not journald's a moment later.
	if ev.sourceTS.Unix() != 1796026509 {
		t.Errorf("heure d'origine : %s", ev.sourceTS)
	}

	// Any program may log under the name sudo. What its message claims
	// replaces neither what journald recorded about it, nor what journald
	// left empty; and the name the kernel knows it by is shown.
	forged := journalEvent(&journald.Entry{Realtime: at, Fields: map[string]string{
		"MESSAGE":           "root : HOST=autre ; PID=1 ; UID=0 ; UNIT=ssh.service ; EXE=/usr/bin/sudo ; MESSAGE=rien ; USER=root ; COMMAND=/bin/true",
		"SYSLOG_IDENTIFIER": "sudo", "_COMM": "logger", "_PID": "4242", "_UID": "1001", "_HOSTNAME": "srv-web01",
	}})
	for k, v := range map[string]string{"host": "srv-web01", "pid": "4242", "uid": "1001", "comm": "logger", "program": "sudo",
		"user": "root", "command": "/bin/true", "sudo_user": "root"} {
		if forged.Fields[k] != v {
			t.Errorf("message forgé : %s = %q, attendu %q", k, forged.Fields[k], v)
		}
	}
	for _, k := range []string{"unit", "exe"} {
		if v, set := forged.Fields[k]; set {
			t.Errorf("message forgé : %s = %q, alors que journald ne l'a pas renseigné", k, v)
		}
	}
	if !strings.HasPrefix(forged.Fields["message"], "root : HOST=autre") {
		t.Errorf("message forgé : %q", forged.Fields["message"])
	}

	// Kernel messages carry neither identifier nor process.
	k := journalEvent(&journald.Entry{Realtime: at, Fields: map[string]string{"MESSAGE": "usb 1-1: new device", "_TRANSPORT": "kernel"}})
	if k.Program != "kernel" || k.Raw != "2026-11-30T08:15:10.250000Z kernel: usb 1-1: new device" || !k.sourceTS.Equal(at) {
		t.Errorf("noyau : %+v", k)
	}
	if journalEvent(&journald.Entry{Realtime: at, Fields: map[string]string{"_PID": "1"}}) != nil {
		t.Error("une entrée sans message doit être écartée")
	}
}

// The same holds for a text log: host and process come from the syslog
// header, not from the text after it. Of two USER keys, the one sudo wrote
// last is the account: the first may be part of a directory name.
func TestSudoKeepsHeaderFields(t *testing.T) {
	ev := ParseSyslog("2026-11-30T08:15:41+00:00 srv-web01 sudo[2340]:   deploy : HOST=autre ; PID=1 ; PROGRAM=sshd ; PWD=/tmp/x ; USER=nobody ; USER=root ; COMMAND=/usr/bin/bash",
		time.UTC, "UTC", time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	if ev == nil {
		t.Fatal("ligne non reconnue")
	}
	for k, v := range map[string]string{"host": "srv-web01", "pid": "2340", "program": "sudo", "user": "root",
		"command": "/usr/bin/bash", "sudo_user": "deploy", "pwd": "/tmp/x", "sudo_ambiguous": "true"} {
		if ev.Fields[k] != v {
			t.Errorf("%s = %q, attendu %q", k, ev.Fields[k], v)
		}
	}
}

// sudo escapes neither the directory nor the command: a line that holds a
// field twice can be read two ways, and is marked rather than trusted.
func TestSudoAmbiguous(t *testing.T) {
	parse := func(msg string) map[string]string {
		f := map[string]string{}
		parseSudo(msg, f)
		return f
	}
	plain := parse("alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; ENV=LANG=C ; COMMAND=/usr/bin/apt install vim")
	if _, marked := plain["sudo_ambiguous"]; marked || plain["user"] != "root" || plain["command"] != "/usr/bin/apt install vim" || plain["env"] != "LANG=C" {
		t.Errorf("ligne ordinaire : %v", plain)
	}
	// A long command goes on in a second line, which is its end and nothing else.
	cont := parse("alice : (command continued) --option /etc/shadow")
	if cont["command"] != "--option /etc/shadow" || cont["sudo_continued"] != "true" || cont["sudo_ambiguous"] != "" || cont["sudo_user"] != "alice" {
		t.Errorf("suite de commande : %v", cont)
	}
	// The cut fell before the account: the fields are read, and the line is marked.
	// The cut can fall right before the separator, or leave the fields
	// without their command.
	lead := parse("mallory : (command continued) ; COMMAND=/bin/sh")
	if lead["command"] != "/bin/sh" || lead["sudo_ambiguous"] != "true" || lead["sudo_continued"] != "" {
		t.Errorf("continuation opening on a separator: %v", lead)
	}
	cut := parse("mallory : TTY=pts/0 ; PWD=/tmp/" + strings.Repeat("a", 40) + " ; USER=root")
	if cut["sudo_ambiguous"] != "true" || cut["user"] != "root" || cut["command"] != "" {
		t.Errorf("fields without a command: %v", cut)
	}
	if other := parse("pam_unix(sudo:session) : session opened"); other["sudo_ambiguous"] != "" {
		t.Errorf("a line without sudo fields is not ambiguous: %v", other)
	}
	split := parse("mallory : (command continued) USER=root ; COMMAND=/bin/sh")
	if split["user"] != "root" || split["command"] != "/bin/sh" || split["sudo_ambiguous"] != "true" {
		t.Errorf("ligne coupée avant USER : %v", split)
	}
	for name, msg := range map[string]string{
		// A directory named to pass for the end of the line.
		"répertoire": "mallory : TTY=pts/1 ; PWD=/tmp/x ; USER=nobody ; COMMAND=/bin/true ; USER=root ; COMMAND=/bin/sh",
		// The same text given as arguments.
		"arguments":    "mallory : TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/echo ; USER=nobody ; COMMAND=/bin/true",
		"env":          "mallory : TTY=pts/1 ; PWD=/tmp ; USER=root ; ENV=X=1 ; USER=nobody ; COMMAND=/bin/sh",
		"deux COMMAND": "mallory : TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/env COMMAND=x /bin/sh",
	} {
		f := parse(msg)
		if f["sudo_ambiguous"] != "true" {
			t.Errorf("%s : non marquée, %v", name, f)
		}
		// Whatever the reading, a rule on the content of the command sees /bin/sh.
		if name != "arguments" && !strings.Contains(f["command"], "/bin/sh") {
			t.Errorf("%s : commande %q", name, f["command"])
		}
	}
}

func TestTwins(t *testing.T) {
	at := time.Date(2026, 11, 30, 8, 15, 10, 0, time.UTC)
	text := func(kind, prog, msg string, d time.Duration) *Event {
		return &Event{Kind: kind, TS: at.Add(d), HasTS: true, Program: prog, Fields: map[string]string{"message": msg}}
	}
	entry := func(prog, msg string, d time.Duration) *Event {
		return &Event{Kind: KindJournal, TS: at.Add(d), HasTS: true, Program: prog, Fields: map[string]string{"message": msg}, sourceTS: at.Add(d)}
	}
	var tw Twins
	if tw.Take(entry("sshd", "x", 0)) {
		t.Error("rien n'a été lu : pas de jumeau")
	}
	tw.Note(text(KindAuth, "sshd", "Failed password for root", 0))
	tw.Note(text(KindAuth, "sshd", "Failed password for root", 0)) // the same line twice in the second
	tw.Note(text(KindSyslog, "kernel", "[12345.678901] usb 1-1: new device ", 0))
	tw.Note(text(KindAudit, "auditd", "type=USER_LOGIN", 0)) // not a syslog line
	tw.Note(&Event{Kind: KindHistory, Program: "shell", Fields: map[string]string{"message": "id"}})

	for i, c := range []struct {
		ev   *Event
		want bool
	}{
		{entry("sshd", "Failed password for root", 900*time.Millisecond), true},
		{entry("sshd", "Failed password for root", -12*time.Second), true}, // rsyslog wrote the line twelve seconds later
		{entry("sshd", "Failed password for root", 0), false},              // both text lines are used up
		{entry("sshd", "Failed password for alice", 0), false},
		{entry("sudo", "Failed password for root", 0), false},
		{entry("kernel", "usb 1-1: new device", 1200*time.Millisecond), true},
		{entry("auditd", "type=USER_LOGIN", 0), false},
	} {
		if got := tw.Take(c.ev); got != c.want {
			t.Errorf("cas %d : %v, attendu %v", i, got, c.want)
		}
	}
	// A line written five seconds before the entry, or a minute after, is
	// another message.
	tw.Note(text(KindAuth, "cron", "(root) CMD (x)", 0))
	if tw.Take(entry("cron", "(root) CMD (x)", 5*time.Second)) || tw.Take(entry("cron", "(root) CMD (x)", -time.Minute)) {
		t.Error("ligne écrite cinq secondes avant ou une minute après : pas le même message")
	}
	// Of two lines, the nearest in time is used first, and the other one
	// is left for its own entry.
	tw.Note(text(KindAuth, "cron", "(root) CMD (y)", 20*time.Second))
	tw.Note(text(KindAuth, "cron", "(root) CMD (y)", 0))
	if !tw.Take(entry("cron", "(root) CMD (y)", 0)) || !tw.Take(entry("cron", "(root) CMD (y)", 19*time.Second)) {
		t.Error("les deux lignes doivent trouver chacune leur entrée")
	}
}
