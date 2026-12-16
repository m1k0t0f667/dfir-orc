package proctree

import (
	"context"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Velocidex/ordereddict"
	"www.velocidex.com/golang/evtx"
)

// Channels holding process events.
const (
	chanSysmon   = "microsoft-windows-sysmon/operational"
	chanSecurity = "security"
)

// ReadEVTX streams the process records of an EVTX file (Sysmon 1 and 5,
// Security 4688 and 4689). rel names the file in the records' Ref. Files
// of other channels are skipped after their first chunk.
func ReadEVTX(ctx context.Context, path, rel string, fn func(Record) error) (n int, err error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	return readEVTX(ctx, f, rel, fn)
}

func readEVTX(ctx context.Context, f io.ReadSeeker, rel string, fn func(Record) error) (n int, err error) {
	defer func() {
		// The parser panics on some corrupted chunks.
		if r := recover(); r != nil {
			err = fmt.Errorf("EVTX illisible : %v", r)
		}
	}()
	chunks, err := evtx.GetChunks(f)
	if err != nil {
		return 0, err
	}
	for ci, chunk := range chunks {
		if err := ctx.Err(); err != nil {
			return n, err
		}
		records, err := chunk.Parse(0)
		if err != nil {
			continue // a damaged chunk: keep the others
		}
		relevant := false
		for _, rec := range records {
			m, ok := rec.Event.(*ordereddict.Dict)
			if !ok {
				continue
			}
			ev, ok := ordereddict.GetMap(m, "Event")
			if !ok {
				continue
			}
			channel, _ := ordereddict.GetString(ev, "System.Channel")
			channel = strings.ToLower(channel)
			if channel == chanSysmon || channel == chanSecurity {
				relevant = true
			}
			r, ok := toRecord(ev, channel, rel)
			if !ok {
				continue
			}
			if err := fn(r); err != nil {
				return n, err
			}
			n++
		}
		// One chunk is enough to know the channel of the file.
		if ci == 0 && !relevant && len(records) > 0 {
			return n, nil
		}
	}
	return n, nil
}

func toRecord(ev *ordereddict.Dict, channel, rel string) (Record, bool) {
	id, _ := ordereddict.GetInt(ev, "System.EventID.Value")
	host, _ := ordereddict.GetString(ev, "System.Computer")
	recID, _ := ordereddict.GetInt(ev, "System.EventRecordID")
	created := sysTime(ev)
	data, _ := ordereddict.GetMap(ev, "EventData")
	get := func(k string) string {
		if data == nil {
			return ""
		}
		v, ok := data.Get(k)
		if !ok || v == nil {
			return ""
		}
		return strings.TrimSpace(fmt.Sprint(v))
	}
	r := Record{Host: host, Ref: fmt.Sprintf("%s#%d", rel, recID), Key: fmt.Sprintf("%s|%s|%d", strings.ToLower(host), channel, recID)}
	switch {
	case channel == chanSysmon && id == 1:
		r.Source = SourceSysmon
		r.GUID, r.ParentGUID = trimGUID(get("ProcessGuid")), trimGUID(get("ParentProcessGuid"))
		r.PID, r.PPID = parsePID(get("ProcessId")), parsePID(get("ParentProcessId"))
		r.Image, r.ParentImage = get("Image"), get("ParentImage")
		r.CommandLine, r.ParentCmd = get("CommandLine"), get("ParentCommandLine")
		r.User, r.LogonID, r.Integrity = get("User"), get("LogonId"), get("IntegrityLevel")
		r.Hashes, r.CWD = get("Hashes"), get("CurrentDirectory")
		r.Start = sysmonTime(get("UtcTime"), created)
	case channel == chanSysmon && id == 5:
		r.Source, r.Exit = SourceSysmon, true
		r.GUID, r.PID, r.Image = trimGUID(get("ProcessGuid")), parsePID(get("ProcessId")), get("Image")
		r.End = sysmonTime(get("UtcTime"), created)
	case channel == chanSecurity && id == 4688:
		r.Source = SourceSecurity
		r.PID, r.PPID = parsePID(get("NewProcessId")), parsePID(get("ProcessId"))
		r.Image, r.ParentImage, r.CommandLine = get("NewProcessName"), get("ParentProcessName"), get("CommandLine")
		// TargetUser* (Windows 10+) is the account of the new process when it
		// differs from the creator's.
		user, domain, logon := get("TargetUserName"), get("TargetDomainName"), get("TargetLogonId")
		if user == "" || user == "-" {
			user, domain = get("SubjectUserName"), get("SubjectDomainName")
		}
		if logon == "" || logon == "0" || logon == "0x0" {
			logon = get("SubjectLogonId")
		}
		r.User = joinUser(domain, user)
		r.LogonID = hexID(logon)
		r.Integrity = integrityLabel(get("MandatoryLabel"))
		r.Start = created
	case channel == chanSecurity && id == 4689:
		r.Source, r.Exit = SourceSecurity, true
		r.PID, r.Image = parsePID(get("ProcessId")), get("ProcessName")
		r.End = created
	default:
		return r, false
	}
	return r, r.PID != 0 || r.GUID != ""
}

func sysTime(ev *ordereddict.Dict) time.Time {
	v, ok := ordereddict.GetAny(ev, "System.TimeCreated.SystemTime")
	if !ok {
		return time.Time{}
	}
	switch x := v.(type) {
	case float64:
		sec, frac := math.Modf(x)
		return time.Unix(int64(sec), int64(frac*1e9)).UTC().Round(time.Microsecond)
	case uint64:
		return time.Unix(int64(x), 0).UTC()
	case int64:
		return time.Unix(x, 0).UTC()
	}
	return time.Time{}
}

// sysmonTime parses UtcTime ("2026-12-01 08:00:01.123"), falling back to
// the event time.
func sysmonTime(s string, fallback time.Time) time.Time {
	if t, err := time.Parse("2006-01-02 15:04:05.999", s); err == nil {
		return t.UTC()
	}
	return fallback
}

// parsePID reads a PID written in decimal or, by Security, in hexadecimal.
func parsePID(s string) int64 {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0
	}
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		v, _ := strconv.ParseInt(s[2:], 16, 64)
		return v
	}
	v, _ := strconv.ParseInt(s, 10, 64)
	return v
}

func hexID(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || strings.HasPrefix(s, "0x") {
		return s
	}
	if v, err := strconv.ParseUint(s, 10, 64); err == nil {
		return fmt.Sprintf("0x%x", v)
	}
	return s
}

func trimGUID(s string) string { return strings.ToUpper(strings.Trim(s, "{}")) }

func joinUser(domain, user string) string {
	if user == "" || user == "-" {
		return ""
	}
	if domain == "" || domain == "-" {
		return user
	}
	return domain + `\` + user
}

// integrityLabel turns a mandatory label SID into a level name.
func integrityLabel(sid string) string {
	switch strings.ToUpper(sid) {
	case "S-1-16-0":
		return "Untrusted"
	case "S-1-16-4096":
		return "Low"
	case "S-1-16-8192":
		return "Medium"
	case "S-1-16-8448":
		return "MediumPlus"
	case "S-1-16-12288":
		return "High"
	case "S-1-16-16384":
		return "System"
	}
	return sid
}
