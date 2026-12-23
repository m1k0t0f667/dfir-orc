package linuxlogs

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/hbriffaux/dfir-orc/backend/internal/journald"
)

// The syslog facilities, by number.
var facilities = []string{"kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron",
	"authpriv", "ftp", "ntp", "audit", "alert", "clock", "local0", "local1", "local2", "local3", "local4",
	"local5", "local6", "local7"}

// journalFields are the journald fields copied into an event, under the
// names used for the other logs. An entry carries twenty or so, most of
// them identical from one entry to the next.
var journalFields = [][2]string{
	{"_UID", "uid"}, {"_SYSTEMD_UNIT", "unit"}, {"_EXE", "exe"}, {"_CMDLINE", "cmdline"},
	{"PRIORITY", "priority"}, {"_TRANSPORT", "transport"},
}

// Names a journal event always sets itself, even to nothing, so that the
// text of a message cannot put a value of its own there.
var journalOwn = []string{"host", "program", "pid", "uid", "unit", "exe", "cmdline", "comm", "priority",
	"transport", "facility"}

const maxJournalCmdline = 2000

// ParseJournal streams the entries of a journald file as events shaped
// like the syslog lines of the same messages: same fields, same sshd and
// sudo parsing. The time is the one journald stamped, in UTC. Line is the
// position of the entry in the file. Entries without a message are counted
// as skipped.
func ParseJournal(ctx context.Context, lf LogFile, fn func(Event) error) (parsed, skipped int, st journald.Stats, err error) {
	n := 0
	st, err = journald.Read(ctx, lf.Path, func(e *journald.Entry) error {
		n++
		ev := journalEvent(e)
		if ev == nil {
			skipped++
			return nil
		}
		ev.Kind, ev.File, ev.Line = KindJournal, lf.Rel, n
		if err := fn(*ev); err != nil {
			return err
		}
		parsed++
		return nil
	})
	return parsed, skipped, st, err
}

func journalEvent(e *journald.Entry) *Event {
	in := e.Fields
	msg, ok := in["MESSAGE"]
	if !ok {
		return nil
	}
	tag := in["SYSLOG_IDENTIFIER"]
	if tag == "" {
		tag = in["_COMM"]
	}
	if tag == "" && in["_TRANSPORT"] == "kernel" {
		tag = "kernel"
	}
	pid := in["_PID"]
	if pid == "" {
		pid = in["SYSLOG_PID"]
	}
	f := map[string]string{"message": msg, "seqnum": strconv.FormatUint(e.Seqnum, 10), "boot_id": e.BootID}
	if h := in["_HOSTNAME"]; h != "" {
		f["host"] = h
	}
	prog := ""
	if tag != "" {
		prog = normProgram(tag)
		f["program"] = prog
	}
	if pid != "" {
		f["pid"] = pid
	}
	for _, m := range journalFields {
		if v := in[m[0]]; v != "" {
			if len(v) > maxJournalCmdline {
				v = v[:maxJournalCmdline]
			}
			f[m[1]] = v
		}
	}
	if n, err := strconv.Atoi(in["SYSLOG_FACILITY"]); err == nil && n >= 0 && n < len(facilities) {
		f["facility"] = facilities[n]
	}
	// SYSLOG_IDENTIFIER is what the program says it is, _COMM what the
	// kernel says: worth showing when they disagree (logger -t sshd).
	if comm := in["_COMM"]; comm != "" && !strings.EqualFold(comm, tag) {
		f["comm"] = comm
	}
	// The parsers read text the program wrote: the fields above come first
	// and are not theirs to set.
	reserved := map[string]bool{}
	for _, k := range journalOwn {
		if _, set := f[k]; !set {
			f[k], reserved[k] = "", true
		}
	}
	switch prog {
	case "sshd":
		parseSSHD(msg, f)
	case "sudo":
		parseSudo(msg, f)
	}
	for k := range reserved {
		delete(f, k)
	}

	var raw strings.Builder
	raw.WriteString(e.Realtime.Format("2006-01-02T15:04:05.000000Z"))
	if h := f["host"]; h != "" {
		raw.WriteString(" " + h)
	}
	if tag != "" {
		raw.WriteString(" " + tag)
		if pid != "" {
			raw.WriteString("[" + pid + "]")
		}
		raw.WriteString(":")
	}
	raw.WriteString(" " + msg)
	// When the program logged the entry: the time a syslog daemon writes
	// for the same message.
	source := e.Realtime
	if us, err := strconv.ParseInt(in["_SOURCE_REALTIME_TIMESTAMP"], 10, 64); err == nil && us > 0 {
		if t := time.UnixMicro(us).UTC(); t.Sub(e.Realtime).Abs() < time.Hour {
			source = t
		}
	}
	return &Event{TS: e.Realtime, HasTS: true, TZNote: "heure de journald (UTC)", Program: prog, Fields: f,
		Raw: raw.String(), sourceTS: source}
}
