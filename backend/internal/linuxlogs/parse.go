package linuxlogs

import (
	"context"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/hbriffaux/dfir-orc/backend/internal/logfiles"
)

// Event is one parsed log line.
type Event struct {
	TS     time.Time
	HasTS  bool   // false for shell history lines without timestamp
	TZNote string // how the time was placed (zone, deduced year)
	Kind   string
	File   string // path relative to the collection root
	Line   int
	Raw    string
	// Program is the syslog program, lower-cased and normalised (sshd,
	// sudo, cron...), or "auditd", "vsftpd", "shell".
	Program string
	// Fields use lower-case names. Syslog lines have host, program, pid
	// and message, plus parsed fields for sshd and sudo; auditd records
	// have their own key=value fields (type, a0..aN, exe, syscall...).
	Fields map[string]string
	// Decoded holds values decoded from auditd hexadecimal encoding, so
	// keyword rules also see them.
	Decoded string
	// sourceTS is set on journal entries: when the program logged them.
	sourceTS time.Time
}

// Search is the text keyword rules are matched against.
func (e *Event) Search() string {
	if e.Decoded == "" {
		return e.Raw
	}
	return e.Raw + " " + e.Decoded
}

// Parse streams the events of one log file. loc places syslog lines that
// carry local time; zoneNote describes it. Lines that do not parse are
// counted as skipped.
func Parse(ctx context.Context, lf LogFile, loc *time.Location, zoneNote string, fn func(Event) error) (parsed, skipped int, err error) {
	ref := referenceTime(lf.Path)
	var hist historyState
	err = logfiles.Lines(ctx, lf.Path, func(n int, line string) error {
		var ev *Event
		switch lf.Kind {
		case KindAudit:
			ev = ParseAudit(line)
		case KindVsftpd:
			ev = parseVsftpd(line, loc, zoneNote)
		case KindHistory:
			ev = hist.parse(line)
			if ev == nil {
				return nil // timestamp line, not a command
			}
		default:
			ev = ParseSyslog(line, loc, zoneNote, ref)
		}
		if ev == nil {
			skipped++
			return nil
		}
		ev.Kind, ev.File, ev.Line, ev.Raw = lf.Kind, lf.Rel, n, line
		if err := fn(*ev); err != nil {
			return err
		}
		parsed++
		return nil
	})
	return parsed, skipped, err
}

// referenceTime anchors the year of syslog timestamps, which have none: the
// file's modification time when plausible, otherwise now.
func referenceTime(p string) time.Time {
	now := time.Now()
	if st, err := os.Stat(p); err == nil {
		mt := st.ModTime()
		if mt.Year() >= 2000 && mt.Before(now.Add(24*time.Hour)) {
			return mt
		}
	}
	return now
}

// ------------------------------------------------------------------ syslog

var (
	// "Jan  2 15:04:05 host rest" (RFC 3164, local time, no year).
	reBSD = regexp.MustCompile(`^([A-Z][a-z]{2}) +(\d{1,2}) (\d{2}:\d{2}:\d{2}) (\S+) (.*)$`)
	// "2024-01-02T15:04:05.123456+01:00 host rest" (rsyslog RFC 3339).
	reISO = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})) (\S+) (.*)$`)
	// "program[pid]: message" or "program: message".
	reTag = regexp.MustCompile(`^([^\s:\[]+)(?:\[(\d+)\])?: ?(.*)$`)
)

// ParseSyslog parses a syslog file line. ref anchors the year of RFC 3164
// timestamps: a date later than ref (plus two days of tolerance) belongs to
// the previous year.
func ParseSyslog(line string, loc *time.Location, zoneNote string, ref time.Time) *Event {
	var ts time.Time
	var host, rest, note string
	if m := reISO.FindStringSubmatch(line); m != nil {
		t, err := time.Parse(time.RFC3339Nano, m[1])
		if err != nil {
			return nil
		}
		ts, host, rest, note = t, m[2], m[3], "fuseau du journal"
	} else if m := reBSD.FindStringSubmatch(line); m != nil {
		year := ref.In(loc).Year()
		t, err := time.ParseInLocation("2006 Jan 2 15:04:05", strconv.Itoa(year)+" "+m[1]+" "+m[2]+" "+m[3], loc)
		if err != nil {
			return nil
		}
		if t.After(ref.Add(48 * time.Hour)) {
			t = t.AddDate(-1, 0, 0)
		}
		ts, host, rest, note = t, m[4], m[5], zoneNote+", année déduite de la date du fichier"
	} else {
		return nil
	}
	f := map[string]string{"host": host, "message": rest}
	prog := ""
	if m := reTag.FindStringSubmatch(rest); m != nil {
		prog = normProgram(m[1])
		f["program"], f["message"] = prog, m[3]
		if m[2] != "" {
			f["pid"] = m[2]
		}
	}
	switch prog {
	case "sshd":
		parseSSHD(f["message"], f)
	case "sudo":
		parseSudo(f["message"], f)
	}
	return &Event{TS: ts.UTC(), HasTS: true, TZNote: note, Program: prog, Fields: f}
}

// normProgram lower-cases a syslog tag and folds variants of a daemon.
func normProgram(tag string) string {
	p := strings.ToLower(path.Base(tag))
	switch {
	case strings.HasPrefix(p, "sshd"): // sshd, sshd-session, sshd-auth (OpenSSH ≥ 9.8)
		return "sshd"
	case p == "crond" || p == "anacron" || p == "crontab":
		return "cron"
	case strings.HasPrefix(p, "clam") || p == "freshclam":
		return "clamav"
	case p == "guacd" || strings.HasPrefix(p, "guacamole"):
		return "guacamole"
	}
	return p
}

var (
	reSSHAuth    = regexp.MustCompile(`^(Accepted|Failed) (\S+) for (?:invalid user )?(\S*) from (\S+) port (\d+)`)
	reSSHInvalid = regexp.MustCompile(`^Invalid user (\S*) from (\S+)(?: port (\d+))?`)
	reSSHPam     = regexp.MustCompile(`authentication failure;.*\brhost=(\S+)(?:\s+user=(\S+))?`)
)

// parseSSHD extracts the authentication outcome of sshd messages.
func parseSSHD(msg string, f map[string]string) {
	if m := reSSHAuth.FindStringSubmatch(msg); m != nil {
		f["auth_method"], f["user"], f["source_ip"], f["source_port"] = m[2], m[3], m[4], m[5]
		if m[1] == "Accepted" {
			f["outcome"] = "success"
		} else {
			f["outcome"] = "failure"
		}
		return
	}
	if m := reSSHInvalid.FindStringSubmatch(msg); m != nil {
		f["user"], f["source_ip"], f["source_port"], f["outcome"] = m[1], m[2], m[3], "failure"
		f["reason"] = "invalid_user"
		return
	}
	if m := reSSHPam.FindStringSubmatch(msg); m != nil {
		f["source_ip"], f["user"], f["outcome"] = m[1], m[2], "failure"
	}
}

// A second field of sudo's own inside what should be the command.
var reSudoFieldInCommand = regexp.MustCompile(`COMMAND=| ; (?:TTY|PWD|USER|GROUP|TSID|ENV)=`)

// A field of sudo's at the start of a text or after a separator, the
// separator itself being allowed to open the text (a line cut just before
// it).
var reSudoField = regexp.MustCompile(`(?:^;? ?| ; ?)(?:TTY|PWD|USER|GROUP|TSID|ENV|COMMAND)=`)

const sudoContinued = "(command continued)"

// parseSudo splits "alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ;
// COMMAND=/bin/bash". USER is the target account (Sigma sudo rules),
// sudo_user the account that ran sudo.
//
// The message is whatever a program chose to log under the name sudo: its
// keys never replace a field set before it was read (host, pid, and for
// journald the fields journald itself filled in).
//
// sudo writes its fields in a fixed order but escapes neither the current
// directory nor the command. "PWD=/tmp/x ; USER=nobody ; COMMAND=/bin/true
// ; USER=root ; COMMAND=/bin/sh" is either a strange directory or strange
// arguments, and nothing in the line tells which. The line is then marked
// sudo_ambiguous, which a platform rule reports (rules/sudo.yml): COMMAND
// holds everything from the first "COMMAND=" on, so that a rule on its
// content still sees both readings, and USER is the last one before it.
func parseSudo(msg string, f map[string]string) {
	who, rest, ok := strings.Cut(msg, " : ")
	if !ok {
		return
	}
	own := map[string]string{"sudo_user": strings.TrimSpace(who)}
	ambiguous := false
	// sudo cuts a long line in several, the next ones starting with this
	// mark. What follows is normally the end of the command; when fields
	// are there, the cut fell before them (a very long directory does
	// it), and neither line can be read alone.
	if tail, cont := strings.CutPrefix(strings.TrimSpace(rest), sudoContinued); cont {
		tail = strings.TrimSpace(tail)
		if !reSudoField.MatchString(tail) {
			if _, set := f["command"]; !set {
				f["command"] = tail
			}
			f["sudo_continued"] = "true"
			if _, set := f["sudo_user"]; !set {
				f["sudo_user"] = own["sudo_user"]
			}
			return
		}
		rest, ambiguous = tail, true
	}
	cmd := ""
	if i := strings.Index(rest, "COMMAND="); i >= 0 {
		cmd, rest = rest[i+len("COMMAND="):], rest[:i]
		ambiguous = ambiguous || reSudoFieldInCommand.MatchString(cmd)
	} else if reSudoField.MatchString(rest) {
		// sudo always ends its line with COMMAND (list, validate and
		// sudoedit included): fields without it are a line cut before the
		// command, whose rest is in a continuation line or lost.
		ambiguous = true
	}
	for _, part := range strings.Split(rest, " ; ") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok && k != "" && !strings.Contains(k, " ") {
			k = strings.ToLower(k)
			if _, twice := own[k]; twice {
				ambiguous = true
			}
			own[k] = strings.TrimSpace(strings.TrimSuffix(v, ";"))
		}
	}
	if cmd != "" {
		own["command"] = strings.TrimSpace(cmd)
	}
	if ambiguous {
		own["sudo_ambiguous"] = "true"
	}
	for k, v := range own {
		if _, set := f[k]; !set {
			f[k] = v
		}
	}
}

// ------------------------------------------------------------------ vsftpd

var reVsftpd = regexp.MustCompile(`^([A-Z][a-z]{2} [A-Z][a-z]{2} +\d{1,2} \d{2}:\d{2}:\d{2} \d{4}) (.*)$`)

func parseVsftpd(line string, loc *time.Location, zoneNote string) *Event {
	m := reVsftpd.FindStringSubmatch(line)
	if m == nil {
		return nil
	}
	t, err := time.ParseInLocation("Mon Jan _2 15:04:05 2006", m[1], loc)
	if err != nil {
		return nil
	}
	return &Event{TS: t.UTC(), HasTS: true, TZNote: zoneNote, Program: "vsftpd",
		Fields: map[string]string{"program": "vsftpd", "message": m[2]}}
}

// ------------------------------------------------------------------ shell history

var reZshExtended = regexp.MustCompile(`^: (\d{9,11}):\d+;(.*)$`)

// historyState carries the "#<epoch>" line bash writes before a command
// when HISTTIMEFORMAT is set.
type historyState struct {
	next *time.Time
}

func (h *historyState) parse(line string) *Event {
	if len(line) > 1 && line[0] == '#' {
		if sec, err := strconv.ParseInt(line[1:], 10, 64); err == nil && sec > 0 {
			t := time.Unix(sec, 0).UTC()
			h.next = &t
			return nil
		}
	}
	ev := &Event{Program: "shell", TZNote: "horodatage de l'historique", Fields: map[string]string{"program": "shell"}}
	cmd := line
	if m := reZshExtended.FindStringSubmatch(line); m != nil {
		sec, _ := strconv.ParseInt(m[1], 10, 64)
		ev.TS, ev.HasTS, cmd = time.Unix(sec, 0).UTC(), true, m[2]
	} else if h.next != nil {
		ev.TS, ev.HasTS = *h.next, true
	} else {
		ev.TZNote = "historique sans horodatage"
	}
	h.next = nil
	ev.Fields["command"], ev.Fields["message"] = cmd, cmd
	return ev
}
