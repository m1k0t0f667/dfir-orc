package webconf

import (
	"fmt"
	"strings"
	"time"
)

// Dates outside the two-digit years IIS writes cannot be expressed.
var (
	minDay = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	maxDay = time.Date(2099, 12, 31, 0, 0, 0, 0, time.UTC)
)

// LogNameRegex returns an ntfs_find name_regex (ECMAScript, matched
// against the whole file name, case-insensitive) selecting the IIS logs
// whose name, after prefix (a regular expression: "u_ex" for UTF-8 W3C
// logs), falls within [from, to]. Partially covered months also match
// their monthly and weekly files, which hold the requested days. Size-based
// rollover files (u_extendN.log) carry no date and always match.
func LogNameRegex(prefix string, from, to time.Time) string {
	if from.IsZero() || from.Before(minDay) {
		from = minDay
	}
	if to.IsZero() || to.After(maxDay) {
		to = maxDay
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
	return prefix + `(?:` + strings.Join(alts, "|") + `|tend\d+)(?:_[^.]*)?\.log`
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
