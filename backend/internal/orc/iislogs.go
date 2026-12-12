package orc

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// IISLogOptions tunes the stock "IIS_log" GetThis sample
// (GetThis_Default.xml: <sample name="IIS_log" MaxTotalBytes="1500MB">,
// ntfs_find name_match="u_ex*.log").
//
// DFIR-ORC's ntfs_find has no timestamp criterion, so a date interval is
// applied to the file names: IIS writes the date of each W3C log in its
// name (u_exYYMMDD.log daily, u_exYYMMDDHH.log hourly, u_exYYMM.log
// monthly, u_exYYMMWW.log weekly), in UTC unless localTimeRollover is set.
type IISLogOptions struct {
	// Unlimited removes the sample's size caps (MaxTotalBytes,
	// MaxPerSampleBytes): a busy server easily exceeds 1.5 GB of logs and
	// ORC then silently stops collecting the rest.
	Unlimited bool
	// From and To bound the collected days, inclusive. A zero value leaves
	// that side open.
	From, To time.Time
}

func (o IISLogOptions) active() bool { return o.Unlimited || !o.From.IsZero() || !o.To.IsZero() }

// Dates outside the two-digit years IIS writes cannot be expressed.
var (
	iisMinDay = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	iisMaxDay = time.Date(2099, 12, 31, 0, 0, 0, 0, time.UTC)
)

// Validate checks the interval.
func (o IISLogOptions) Validate() error {
	for _, d := range []time.Time{o.From, o.To} {
		if !d.IsZero() && (d.Before(iisMinDay) || d.After(iisMaxDay)) {
			return fmt.Errorf("date %s hors de la plage gérée (2000 à 2099)", d.Format(time.DateOnly))
		}
	}
	if !o.From.IsZero() && !o.To.IsZero() && o.To.Before(o.From) {
		return errors.New("la date de fin des journaux IIS précède la date de début")
	}
	return nil
}

// IISLogNameRegex returns an ntfs_find name_regex (ECMAScript, matched
// against the whole file name, case-insensitive) selecting the IIS W3C logs
// whose name falls within [from, to]. Partially covered months also match
// their monthly and weekly files, which hold the requested days. Size-based
// rollover files (u_extendN.log) carry no date and always match.
func IISLogNameRegex(from, to time.Time) string {
	if from.IsZero() || from.Before(iisMinDay) {
		from = iisMinDay
	}
	if to.IsZero() || to.After(iisMaxDay) {
		to = iisMaxDay
	}
	from = truncDay(from)
	to = truncDay(to)

	var alts, fullYears []string
	for y := from.Year(); y <= to.Year(); y++ {
		yy := fmt.Sprintf("%02d", y%100)
		m1, m2 := time.January, time.December
		if y == from.Year() {
			m1 = from.Month()
		}
		if y == to.Year() {
			m2 = to.Month()
		}
		yearStart := time.Date(y, 1, 1, 0, 0, 0, 0, time.UTC)
		yearEnd := time.Date(y, 12, 31, 0, 0, 0, 0, time.UTC)
		if !from.After(yearStart) && !to.Before(yearEnd) {
			// Whole year: any month, day and hour (grouped below).
			fullYears = append(fullYears, yy)
			continue
		}
		var full []string
		for m := m1; m <= m2; m++ {
			first := time.Date(y, m, 1, 0, 0, 0, 0, time.UTC)
			last := first.AddDate(0, 1, -1)
			d1, d2 := 1, last.Day()
			if first.Before(from) {
				d1 = from.Day()
			}
			if last.After(to) {
				d2 = to.Day()
			}
			mm := fmt.Sprintf("%02d", int(m))
			if d1 == 1 && d2 == last.Day() {
				full = append(full, mm)
				continue
			}
			// Monthly file (no day), weekly file (week 1 to 5 of the
			// month, which the day list mostly covers), daily and hourly.
			alts = append(alts, yy+mm+`(?:(?:`+dayAlternation(d1, d2)+`)(?:\d{2})?)?`)
		}
		if len(full) > 0 {
			alts = append(alts, yy+`(?:`+strings.Join(full, "|")+`)(?:\d{2}){0,2}`)
		}
	}
	if len(fullYears) > 0 {
		alts = append(alts, `(?:`+twoDigitAlternation(fullYears)+`)\d{2}(?:\d{2}){0,2}`)
	}
	return `u_ex(?:` + strings.Join(alts, "|") + `|tend\d+)(?:_[^.]*)?\.log`
}

// twoDigitAlternation joins two-digit numbers, writing a whole decade
// as "N\d".
func twoDigitAlternation(nums []string) string {
	byTen := map[byte][]string{}
	var tens []byte
	for _, n := range nums {
		if _, ok := byTen[n[0]]; !ok {
			tens = append(tens, n[0])
		}
		byTen[n[0]] = append(byTen[n[0]], n)
	}
	var out []string
	for _, t := range tens {
		if len(byTen[t]) == 10 {
			out = append(out, string(t)+`\d`)
		} else {
			out = append(out, byTen[t]...)
		}
	}
	return strings.Join(out, "|")
}

// dayAlternation lists the days d1..d2 as two-digit alternatives, also
// matching weeks 01 to 05 when the range covers the first days.
func dayAlternation(d1, d2 int) string {
	days := make([]string, 0, d2-d1+6)
	seen := map[int]bool{}
	for d := d1; d <= d2; d++ {
		days = append(days, fmt.Sprintf("%02d", d))
		seen[d] = true
	}
	// Weekly files (u_exYYMMWW) number the weeks 1 to 5 of the month: keep
	// every week that can overlap the requested days.
	for w := (d1-1)/7 + 1; w <= (d2-1)/7+1 && w <= 5; w++ {
		if !seen[w] {
			days = append(days, fmt.Sprintf("%02d", w))
			seen[w] = true
		}
	}
	return strings.Join(days, "|")
}

func truncDay(t time.Time) time.Time {
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
}

var (
	reIISLogSample = regexp.MustCompile(`(?is)<sample\b[^>]*\bname\s*=\s*"IIS_log"[^>]*>(.*?)</sample>`)
	reSizeCapAttr  = regexp.MustCompile(`(?i)\s+(?:MaxTotalBytes|MaxPerSampleBytes)\s*=\s*"[^"]*"`)
	reIISNameMatch = regexp.MustCompile(`(?is)<ntfs_find\b[^>]*\bname_match\s*=\s*"u_ex\*\.log"[^>]*/>`)
)

// ApplyIISLogOptions rewrites the "IIS_log" sample of a GetThis
// configuration. It reports whether the sample was found and what changed.
func ApplyIISLogOptions(cfg []byte, o IISLogOptions) ([]byte, []string, bool) {
	loc := reIISLogSample.FindSubmatchIndex(cfg)
	if loc == nil || !o.active() {
		return cfg, nil, loc != nil
	}
	openEnd := bytes.IndexByte(cfg[loc[0]:], '>') + loc[0] + 1
	open := cfg[loc[0]:openEnd]
	body := cfg[loc[2]:loc[3]]
	var notes []string

	if o.Unlimited {
		if caps := reSizeCapAttr.FindAll(open, -1); len(caps) > 0 {
			open = reSizeCapAttr.ReplaceAll(open, nil)
			var c []string
			for _, b := range caps {
				c = append(c, strings.TrimSpace(string(b)))
			}
			notes = append(notes, "journaux IIS : limite de taille retirée ("+strings.Join(c, ", ")+")")
		}
	}
	if !o.From.IsZero() || !o.To.IsZero() {
		find := []byte(`<ntfs_find name_regex="` + IISLogNameRegex(o.From, o.To) + `" />`)
		if reIISNameMatch.Match(body) {
			body = reIISNameMatch.ReplaceAllLiteral(body, find)
			notes = append(notes, "journaux IIS : intervalle "+describeInterval(o)+" (par nom de fichier, jours UTC)")
		} else {
			notes = append(notes, `journaux IIS : critère name_match="u_ex*.log" introuvable dans l'échantillon IIS_log, intervalle ignoré`)
		}
	}

	out := make([]byte, 0, len(cfg)+256)
	out = append(out, cfg[:loc[0]]...)
	out = append(out, open...)
	out = append(out, body...)
	out = append(out, cfg[loc[3]:]...)
	return out, notes, true
}

func describeInterval(o IISLogOptions) string {
	switch {
	case o.From.IsZero():
		return "jusqu'au " + o.To.Format(time.DateOnly)
	case o.To.IsZero():
		return "à partir du " + o.From.Format(time.DateOnly)
	default:
		return "du " + o.From.Format(time.DateOnly) + " au " + o.To.Format(time.DateOnly)
	}
}
