package linuxlogs

import (
	"encoding/hex"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

var reAudit = regexp.MustCompile(`^type=(\S+) msg=audit\((\d+)\.(\d+):(\d+)\): ?(.*)$`)

// ParseAudit parses one auditd record. Fields keep the auditd key names
// (lower-cased): type, a0..aN, exe, comm, name, key... Values auditd
// hex-encodes (arguments with spaces or special characters) are decoded.
// The ENRICHED log format appends interpreted values after a 0x1D
// separator; SYSCALL=<name> from it fills "syscall", the other ones are
// stored with a "_name" suffix when the raw key exists (AUID -> auid_name).
// Without it, the syscall number is translated for x86_64 and aarch64.
func ParseAudit(line string) *Event {
	m := reAudit.FindStringSubmatch(line)
	if m == nil {
		return nil
	}
	sec, _ := strconv.ParseInt(m[2], 10, 64)
	ms, _ := strconv.Atoi(m[3])
	typ := m[1]
	f := map[string]string{"type": typ, "serial": m[4]}
	var decoded []string

	raw, enriched, _ := strings.Cut(m[5], "\x1d")
	for _, kv := range splitKV(raw) {
		k := strings.ToLower(kv.key)
		v := kv.value
		if !kv.quoted && hexField(typ, k) {
			if d, ok := decodeHex(v); ok {
				v = d
				decoded = append(decoded, d)
			}
		}
		if _, dup := f[k]; !dup { // first occurrence wins over nested msg='...' keys
			f[k] = v
		}
	}
	for _, kv := range splitKV(enriched) {
		k := strings.ToLower(kv.key)
		if k == "syscall" {
			f["syscall_nr"], f["syscall"] = f["syscall"], kv.value
			continue
		}
		if _, exists := f[k]; exists {
			k += "_name"
		}
		f[k] = kv.value
	}
	if nr, ok := f["syscall"]; ok && f["syscall_nr"] == "" {
		if name := syscallName(f["arch"], nr); name != "" {
			f["syscall_nr"], f["syscall"] = nr, name
		}
	}
	if typ == "EXECVE" {
		f["cmdline"] = execveCmdline(f)
	}
	return &Event{
		TS: time.Unix(sec, int64(ms)*int64(time.Millisecond)).UTC(), HasTS: true, TZNote: "horodatage auditd (UTC)",
		Program: "auditd", Fields: f, Decoded: strings.Join(decoded, " "),
	}
}

type kv struct {
	key, value string
	quoted     bool
}

// splitKV reads key=value pairs. Values are "double-quoted", 'single-quoted'
// (USER_* records nest a key=value list in msg='...', flattened here) or
// bare up to the next space.
func splitKV(s string) []kv {
	var out []kv
	for i := 0; i < len(s); {
		for i < len(s) && (s[i] == ' ' || s[i] == '\x1d') {
			i++
		}
		eq := strings.IndexByte(s[i:], '=')
		if eq <= 0 {
			break
		}
		key := s[i : i+eq]
		if strings.ContainsAny(key, " '\"") {
			// Not a key: skip the word.
			if sp := strings.IndexByte(s[i:], ' '); sp > 0 {
				i += sp
				continue
			}
			break
		}
		i += eq + 1
		switch {
		case i < len(s) && (s[i] == '"' || s[i] == '\''):
			q := s[i]
			end := strings.IndexByte(s[i+1:], q)
			if end < 0 {
				end = len(s) - i - 1
			}
			val := s[i+1 : i+1+end]
			i += end + 2
			if q == '\'' {
				out = append(out, kv{key: key, value: val, quoted: true})
				out = append(out, splitKV(val)...)
				continue
			}
			out = append(out, kv{key: key, value: val, quoted: true})
		default:
			end := strings.IndexAny(s[i:], " \x1d")
			if end < 0 {
				end = len(s) - i
			}
			out = append(out, kv{key: key, value: s[i : i+end]})
			i += end
		}
	}
	return out
}

var reArg = regexp.MustCompile(`^a\d+$`)

// hexField lists the fields auditd hex-encodes when they hold special
// characters. SYSCALL a0..a3 are register values, not strings.
func hexField(typ, key string) bool {
	switch key {
	case "name", "exe", "comm", "proctitle", "cwd", "cmd", "data", "acct", "path", "old", "new":
		return true
	}
	return typ == "EXECVE" && reArg.MatchString(key)
}

func decodeHex(v string) (string, bool) {
	if len(v) < 2 || len(v)%2 != 0 {
		return "", false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= '0' && c <= '9' || c >= 'A' && c <= 'F') {
			return "", false
		}
	}
	b, err := hex.DecodeString(v)
	if err != nil {
		return "", false
	}
	// proctitle separates arguments with NUL.
	return strings.ToValidUTF8(strings.TrimRight(strings.ReplaceAll(string(b), "\x00", " "), " "), "?"), true
}

// execveCmdline joins a0..aN (argc of them).
func execveCmdline(f map[string]string) string {
	n, err := strconv.Atoi(f["argc"])
	if err != nil {
		var idx []int
		for k := range f {
			if reArg.MatchString(k) {
				i, _ := strconv.Atoi(k[1:])
				idx = append(idx, i)
			}
		}
		sort.Ints(idx)
		if len(idx) > 0 {
			n = idx[len(idx)-1] + 1
		}
	}
	parts := make([]string, 0, n)
	for i := 0; i < n; i++ {
		if v, ok := f["a"+strconv.Itoa(i)]; ok {
			parts = append(parts, v)
		}
	}
	return strings.Join(parts, " ")
}

// Syscalls used by detection rules or useful to read, for the RAW log
// format which only records numbers.
var syscalls = map[string]map[string]string{
	"c000003e": { // x86_64
		"2": "open", "41": "socket", "42": "connect", "49": "bind", "59": "execve", "62": "kill",
		"82": "rename", "87": "unlink", "90": "chmod", "99": "sysinfo", "101": "ptrace", "103": "syslog",
		"105": "setuid", "133": "mknod", "135": "personality", "165": "mount", "175": "init_module",
		"176": "delete_module", "257": "openat", "263": "unlinkat", "268": "fchmodat", "313": "finit_module",
		"319": "memfd_create", "321": "bpf", "322": "execveat",
	},
	"c00000b7": { // aarch64
		"33": "mknodat", "35": "unlinkat", "40": "mount", "53": "fchmodat", "56": "openat", "92": "personality",
		"105": "init_module", "106": "delete_module", "116": "syslog", "117": "ptrace", "129": "kill",
		"146": "setuid", "179": "sysinfo", "198": "socket", "200": "bind", "203": "connect", "221": "execve",
		"273": "finit_module", "279": "memfd_create", "280": "bpf", "281": "execveat",
	},
}

func syscallName(arch, nr string) string {
	return syscalls[strings.ToLower(arch)][nr]
}
