package orc

import (
	"bytes"
	"errors"
	"fmt"
	"github.com/hbriffaux/dfir-orc/backend/internal/webconf"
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
	return webconf.LogNameRegex("u_ex", from, to)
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
