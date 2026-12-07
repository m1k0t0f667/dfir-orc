package linuxlogs

import (
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Location returns the time zone of the collected machine, used to place
// syslog lines (local time without offset). It reads, in order,
// etc/localtime (TZif data), etc/timezone (Debian) and
// etc/sysconfig/clock (RHEL 6). The second value says where it came from.
func Location(root string) (*time.Location, string) {
	found := map[string]string{} // etc/... -> absolute path
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		dec, uerr := url.PathUnescape(filepath.ToSlash(rel))
		if uerr != nil {
			dec = filepath.ToSlash(rel)
		}
		for _, k := range []string{"etc/localtime", "etc/timezone", "etc/sysconfig/clock"} {
			if dec == k || strings.HasSuffix(dec, "/"+k) {
				if _, seen := found[k]; !seen {
					found[k] = p
				}
			}
		}
		return nil
	})
	if p, ok := found["etc/localtime"]; ok {
		if b, err := os.ReadFile(p); err == nil && len(b) > 4 && string(b[:4]) == "TZif" {
			if loc, err := time.LoadLocationFromTZData("localtime", b); err == nil {
				return loc, "fuseau de la machine (etc/localtime)"
			}
		}
	}
	if p, ok := found["etc/timezone"]; ok {
		if b, err := os.ReadFile(p); err == nil {
			if loc, ok := loadNamed(strings.TrimSpace(string(b))); ok {
				return loc, "fuseau de la machine " + loc.String() + " (etc/timezone)"
			}
		}
	}
	if p, ok := found["etc/sysconfig/clock"]; ok {
		if b, err := os.ReadFile(p); err == nil {
			if m := reClockZone.FindSubmatch(b); m != nil {
				if loc, ok := loadNamed(string(m[1])); ok {
					return loc, "fuseau de la machine " + loc.String() + " (etc/sysconfig/clock)"
				}
			}
		}
	}
	return time.UTC, "UTC supposé (fuseau de la machine introuvable dans la collecte)"
}

var reClockZone = regexp.MustCompile(`(?m)^ZONE="?([A-Za-z0-9_+/-]+)"?`)

func loadNamed(name string) (*time.Location, bool) {
	if name == "" || strings.Contains(name, "..") {
		return nil, false
	}
	loc, err := time.LoadLocation(name)
	return loc, err == nil
}
