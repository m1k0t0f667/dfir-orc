package orc

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"regexp"
	"strings"
	"testing"
	"time"
)

func day(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.DateOnly, s)
	if err != nil {
		panic(err)
	}
	return t
}

// ORC matches name_regex against the whole name, case-insensitively.
func orcMatch(t *testing.T, re string) func(string) bool {
	t.Helper()
	r := regexp.MustCompile(`(?i)^(?:` + re + `)$`)
	return r.MatchString
}

func TestIISLogNameRegex(t *testing.T) {
	cases := []struct {
		from, to string
		yes, no  []string
	}{
		{
			from: "2026-11-25", to: "2026-12-03",
			yes: []string{
				"u_ex261125.log", "u_ex261130.log", "u_ex261201.log", "u_ex261203.log",
				"U_EX261202.LOG", "u_ex26120314.log", // hourly
				"u_ex2611.log", "u_ex2612.log", // monthly
				"u_ex261104.log", // week 4 of November (also day 4: over-collects, by design)
				"u_ex261201_x.log", "u_extend12.log",
			},
			no: []string{
				"u_ex261124.log", "u_ex261204.log", "u_ex261210.log", "u_ex2610.log",
				"u_ex251201.log", "u_ex271201.log", "u_ex261124.log.gz", "ex261201.log", "u_in261201.log",
				"u_ex2612031.log",
			},
		},
		{
			// Year boundary, whole months in the middle.
			from: "2025-12-31", to: "2026-02-01",
			yes: []string{"u_ex251231.log", "u_ex260101.log", "u_ex260115.log", "u_ex2601.log", "u_ex260201.log", "u_ex2602.log", "u_ex26011523.log"},
			no:  []string{"u_ex251230.log", "u_ex260202.log", "u_ex260301.log", "u_ex2603.log"},
		},
		{
			// Open start: everything up to the day.
			to:  "2026-03-10",
			yes: []string{"u_ex000101.log", "u_ex191231.log", "u_ex260310.log", "u_ex2603.log", "u_ex260102.log"},
			no:  []string{"u_ex260311.log", "u_ex2604.log", "u_ex270101.log"},
		},
		{
			// Open end.
			from: "2026-12-01",
			yes:  []string{"u_ex261201.log", "u_ex2612.log", "u_ex990101.log", "u_ex300615.log"},
			no:   []string{"u_ex261130.log", "u_ex2611.log", "u_ex251231.log"},
		},
		{
			// Single day.
			from: "2026-02-28", to: "2026-02-28",
			yes: []string{"u_ex260228.log", "u_ex2602.log", "u_ex26022800.log", "u_ex260204.log"},
			no:  []string{"u_ex260227.log", "u_ex260301.log", "u_ex260203.log"},
		},
	}
	for _, c := range cases {
		re := IISLogNameRegex(day(c.from), day(c.to))
		match := orcMatch(t, re)
		for _, n := range c.yes {
			if !match(n) {
				t.Errorf("[%s..%s] %s should match %s", c.from, c.to, n, re)
			}
		}
		for _, n := range c.no {
			if match(n) {
				t.Errorf("[%s..%s] %s should not match %s", c.from, c.to, n, re)
			}
		}
		// Must fit an XML attribute unescaped.
		if strings.ContainsAny(re, `<>&"'`) {
			t.Errorf("regex needs XML escaping: %s", re)
		}
	}
}

// Every day of a long interval matches, and only those.
func TestIISLogNameRegexExhaustive(t *testing.T) {
	from, to := day("2024-02-10"), day("2025-03-20")
	match := orcMatch(t, IISLogNameRegex(from, to))
	for d := day("2023-12-01"); d.Before(day("2025-06-01")); d = d.AddDate(0, 0, 1) {
		in := !d.Before(from) && !d.After(to)
		name := "u_ex" + d.Format("060102") + ".log"
		// Days 01 to 05 double as weekly files (u_exYYMMWW) in the months
		// holding a bound: collected on purpose.
		if !in && d.Day() <= 5 && (sameMonth(d, from) || sameMonth(d, to)) {
			continue
		}
		if match(name) != in {
			t.Errorf("%s: match=%v, want %v", name, !in, in)
		}
	}
	if re := IISLogNameRegex(day("2001-01-01"), day("2099-12-31")); len(re) > 400 {
		t.Errorf("regex too long for a century (%d bytes): %s", len(re), re)
	}
}

const getThisDefault = `<getthis reportall="" resurrect="resident">
  <samples MaxSampleCount="4294967294">
    <sample name="ps_jobs" MaxTotalBytes="10MB">
      <ntfs_find path_match="*\Microsoft\Windows\PowerShell\ScheduledJobs\*" />
    </sample>

    <sample name="IIS_log" MaxTotalBytes="1500MB">
      <ntfs_find name_match="u_ex*.log" />
    </sample>

    <sample name="dhcp" MaxTotalBytes="200MB">
      <ntfs_find path_match="*\system32\dhcp\*.log" />
    </sample>
</samples>
</getthis>`

func TestApplyIISLogOptions(t *testing.T) {
	out, notes, found := ApplyIISLogOptions([]byte(getThisDefault), IISLogOptions{Unlimited: true})
	s := string(out)
	if !found || len(notes) != 1 {
		t.Fatalf("found=%v notes=%v", found, notes)
	}
	if !strings.Contains(s, `<sample name="IIS_log">`) || !strings.Contains(s, `name_match="u_ex*.log"`) {
		t.Errorf("size cap not removed or criterion lost:\n%s", s)
	}
	// Other samples keep their caps.
	if !strings.Contains(s, `<sample name="dhcp" MaxTotalBytes="200MB">`) || !strings.Contains(s, `<sample name="ps_jobs" MaxTotalBytes="10MB">`) {
		t.Errorf("other samples changed:\n%s", s)
	}

	out, notes, _ = ApplyIISLogOptions([]byte(getThisDefault), IISLogOptions{From: day("2026-11-01"), To: day("2026-12-12")})
	s = string(out)
	if len(notes) != 1 || !strings.Contains(notes[0], "du 2026-11-01 au 2026-12-12") {
		t.Errorf("notes = %v", notes)
	}
	if !strings.Contains(s, `<sample name="IIS_log" MaxTotalBytes="1500MB">`) || strings.Contains(s, `name_match="u_ex*.log"`) ||
		!strings.Contains(s, `<ntfs_find name_regex="u_ex(?:`) {
		t.Errorf("interval not applied:\n%s", s)
	}
	if err := wellFormed(out); err != nil {
		t.Errorf("result is not well-formed XML: %v", err)
	}

	// Nothing requested, or no IIS_log sample: unchanged.
	if out, _, found := ApplyIISLogOptions([]byte(getThisDefault), IISLogOptions{}); string(out) != getThisDefault || !found {
		t.Error("config changed without options")
	}
	other := `<getthis><samples><sample name="x"><ntfs_find name="a" /></sample></samples></getthis>`
	if out, _, found := ApplyIISLogOptions([]byte(other), IISLogOptions{Unlimited: true}); string(out) != other || found {
		t.Error("config without IIS_log changed")
	}
}

func TestIISLogOptionsValidate(t *testing.T) {
	if err := (IISLogOptions{From: day("2026-12-12"), To: day("2026-12-01")}).Validate(); err == nil {
		t.Error("reversed interval accepted")
	}
	if err := (IISLogOptions{From: day("1999-12-31")}).Validate(); err == nil {
		t.Error("date before 2000 accepted")
	}
	if err := (IISLogOptions{From: day("2026-12-01"), To: day("2026-12-01")}).Validate(); err != nil {
		t.Error(err)
	}
}

func wellFormed(b []byte) error {
	d := xml.NewDecoder(bytes.NewReader(b))
	for {
		if _, err := d.Token(); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

func sameMonth(a, b time.Time) bool { return a.Year() == b.Year() && a.Month() == b.Month() }
