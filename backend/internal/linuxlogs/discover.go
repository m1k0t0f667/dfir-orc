// Package linuxlogs finds Linux system logs inside a collection (syslog,
// auth/secure, cron, auditd, vsftpd, journald, shell histories) and parses them into
// events carrying the fields used by the Sigma "product: linux" rules.
package linuxlogs

import (
	"io/fs"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/hbriffaux/dfir-orc/backend/internal/logfiles"
)

// Log kinds. Auth, Syslog and Cron share the syslog line format.
const (
	KindAuth    = "auth"    // auth.log (Debian), secure (RHEL)
	KindSyslog  = "syslog"  // syslog, messages, kern.log, daemon.log, user.log
	KindCron    = "cron"    // /var/log/cron (RHEL)
	KindAudit   = "audit"   // auditd audit.log
	KindVsftpd  = "vsftpd"  // vsftpd.log
	KindHistory = "history" // shell histories
	KindJournal = "journal" // journald binary files
)

// LogFile is a Linux log discovered in a collection.
type LogFile struct {
	Path string // absolute
	Rel  string // relative to the collection root
	Kind string
}

// Rotations: auth.log.1, auth.log.2.gz, secure-20240101, messages-20240101.gz.
var reRotation = regexp.MustCompile(`(\.\d+)?(-\d{8})?(\.gz)?$`)

var logNames = map[string]string{
	"auth.log":   KindAuth,
	"secure":     KindAuth,
	"syslog":     KindSyslog,
	"messages":   KindSyslog,
	"kern.log":   KindSyslog,
	"daemon.log": KindSyslog,
	"user.log":   KindSyslog,
	"cron":       KindCron,
	"cron.log":   KindCron,
	"audit.log":  KindAudit,
	"vsftpd.log": KindVsftpd,
}

var historyNames = map[string]bool{
	".bash_history": true, ".zsh_history": true, ".sh_history": true, ".ash_history": true,
}

// kindOf classifies a collection-relative path (slash-separated, decoded).
func kindOf(rel string) string {
	lower := strings.ToLower(rel)
	base := lower[strings.LastIndex(lower, "/")+1:]
	if historyNames[base] {
		return KindHistory
	}
	if !strings.Contains(lower, "/log/") && !strings.HasPrefix(lower, "log/") {
		return ""
	}
	// Web server logs belong to the weblogs engine.
	for _, d := range []string{"/httpd/", "/apache2/", "/apache/", "/nginx/"} {
		if strings.Contains(lower, d) {
			return ""
		}
	}
	// var/log/journal/<machine id>/system.journal, system@….journal,
	// user-1000.journal; "~" marks a file journald found not closed properly.
	if strings.Contains(lower, "/journal/") && (strings.HasSuffix(base, ".journal") || strings.HasSuffix(base, ".journal~")) {
		return KindJournal
	}
	return logNames[reRotation.ReplaceAllString(base, "")]
}

// Discover lists the Linux logs under root. Identical copies stored under
// several paths are returned once, the others listed as duplicates.
func Discover(root string) ([]LogFile, []logfiles.Duplicate, error) {
	var out []LogFile
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		relSlash := filepath.ToSlash(rel)
		dec, uerr := url.PathUnescape(relSlash)
		if uerr != nil {
			dec = relSlash
		}
		if kind := kindOf(dec); kind != "" {
			out = append(out, LogFile{Path: p, Rel: relSlash, Kind: kind})
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return logfiles.Dedupe(out, func(f LogFile) string { return f.Path }, func(f LogFile) string { return f.Rel })
}
