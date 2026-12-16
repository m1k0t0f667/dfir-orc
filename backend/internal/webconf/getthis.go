package webconf

import (
	"encoding/xml"
	"fmt"
	"sort"
	"strings"
	"time"
)

// CollectOptions mirrors the collector's IIS log options.
type CollectOptions struct {
	// Unlimited removes the size cap of the log samples.
	Unlimited bool
	// From and To bound the collected days by file name (see LogNameRegex).
	From, To time.Time
}

// Sample names of the generated configuration. The analysis recognises
// the collected files by them (GetThis.csv, SampleName column).
const (
	SampleConfig  = "dfirlab_webconf_config"
	SampleLogs    = "dfirlab_webconf_logs"
	SampleHTTPErr = "dfirlab_webconf_httperr"
	SampleFREB    = "dfirlab_webconf_freb"
	SampleContent = "dfirlab_webconf_content"
)

// Extensions of the files a web shell hides in.
var contentExtensions = []string{
	"aspx", "ashx", "asmx", "asax", "ascx", "axd", "svc", "cshtml", "vbhtml", "asp", "cer", "cdx", "asa",
	"php", "phtml", "jsp", "jspx", "config",
}

// otherLogsRegex selects the log files the stock IIS_log sample of
// GetThis_Default (name_match="u_ex*.log", every NTFS volume) does not
// already collect: ANSI W3C logs (ex*.log), IIS and NCSA formats, binary
// logs and anything else a site log directory holds.
func otherLogsRegex(o CollectOptions) string {
	if o.From.IsZero() && o.To.IsZero() {
		return `(?!u_ex).*`
	}
	return `(?!u_ex)` + LogNameRegex(`(?:u_)?(?:ex|in|nc)`, o.From, o.To)
}

// GetThisConfig writes a DFIR-ORC GetThis configuration collecting the
// collectable targets of the report, on every volume they live on, with
// the oldest, middle and newest shadow copies (deleted logs).
func (r *Report) GetThisConfig(o CollectOptions) []byte {
	type find struct{ attrs [][2]string }
	samples := map[string][]find{}
	volumes := map[string]bool{}
	for _, t := range r.Targets {
		if !t.Collectable {
			continue
		}
		vol, rest, ok := SplitVolume(t.Path)
		if !ok {
			continue
		}
		volumes[vol] = true
		dir := strings.TrimRight(rest, `\`)
		switch t.Kind {
		case KindConfig:
			samples[SampleConfig] = append(samples[SampleConfig], find{[][2]string{{"path", rest}}})
		case KindLogs, KindFTPLogs:
			samples[SampleLogs] = append(samples[SampleLogs],
				find{[][2]string{{"path_match", dir + `\*`}, {"name_regex", otherLogsRegex(o)}}},
				find{[][2]string{{"path_match", dir + `\*.ibl`}}})
		case KindHTTPErr:
			samples[SampleHTTPErr] = append(samples[SampleHTTPErr], find{[][2]string{{"path_match", dir + `\*`}}})
		case KindFREB:
			samples[SampleFREB] = append(samples[SampleFREB], find{[][2]string{{"path_match", dir + `\*`}}})
		case KindContent:
			for _, ext := range contentExtensions {
				samples[SampleContent] = append(samples[SampleContent], find{[][2]string{{"path_match", dir + `\*.` + ext}}})
			}
			samples[SampleContent] = append(samples[SampleContent], find{[][2]string{{"path_match", dir + `\*\bin\*.dll`}}},
				find{[][2]string{{"path_match", dir + `\bin\*.dll`}}})
		}
	}
	// Always look for the local configuration, even without IIS: GetThis
	// needs at least one sample.
	if len(samples[SampleConfig]) == 0 {
		samples[SampleConfig] = append(samples[SampleConfig], find{[][2]string{{"path", `\Windows\System32\inetsrv\config\applicationHost.config`}}})
		volumes["%SystemDrive%"] = true
	}

	caps := map[string]string{
		SampleConfig:  ` MaxPerSampleBytes="50MB" MaxTotalBytes="200MB"`,
		SampleLogs:    ` MaxTotalBytes="1500MB"`,
		SampleHTTPErr: ` MaxPerSampleBytes="50MB" MaxTotalBytes="500MB"`,
		SampleFREB:    ` MaxPerSampleBytes="5MB" MaxTotalBytes="200MB"`,
		SampleContent: ` MaxPerSampleBytes="20MB" MaxTotalBytes="500MB"`,
	}
	if o.Unlimited {
		caps[SampleLogs] = ""
	}

	var b strings.Builder
	b.WriteString("<?xml version=\"1.0\"?>\n<!-- DFIR Lab : collecte guidée par la configuration IIS (dfirlab-webconf) -->\n")
	b.WriteString("<getthis reportall=\"\" resurrect=\"resident\">\n")
	vols := make([]string, 0, len(volumes))
	for v := range volumes {
		vols = append(vols, v)
	}
	sort.Strings(vols)
	for _, v := range vols {
		fmt.Fprintf(&b, "  <location shadows=\"oldest,mid,newest\">%s</location>\n", esc(v))
	}
	b.WriteString("  <samples MaxSampleCount=\"4294967294\">\n")
	for _, name := range []string{SampleConfig, SampleLogs, SampleHTTPErr, SampleFREB, SampleContent} {
		finds := samples[name]
		if len(finds) == 0 {
			continue
		}
		fmt.Fprintf(&b, "    <sample name=\"%s\"%s>\n", name, caps[name])
		seen := map[string]bool{}
		for _, f := range finds {
			var line strings.Builder
			line.WriteString("      <ntfs_find")
			for _, a := range f.attrs {
				fmt.Fprintf(&line, " %s=\"%s\"", a[0], esc(a[1]))
			}
			line.WriteString(" />\n")
			if k := strings.ToLower(line.String()); !seen[k] {
				seen[k] = true
				b.WriteString(line.String())
			}
		}
		b.WriteString("    </sample>\n")
	}
	b.WriteString("  </samples>\n</getthis>\n")
	return []byte(b.String())
}

func esc(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return strings.ReplaceAll(b.String(), `"`, "&quot;")
}
