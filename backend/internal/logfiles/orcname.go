package logfiles

import (
	"path/filepath"
	"regexp"
)

// DFIR-ORC GetThis stores each collected file under a collision-proof name:
// <volume serial>_<parent FRN>_<FRN>_<n>_<original name>_{<snapshot>}.data
var reORCData = regexp.MustCompile(`(?i)^[0-9a-f]{16}_[0-9a-f]+_[0-9a-f]+_[0-9]+_(.+)_\{[0-9a-f-]{36}\}\.data$`)

// OriginalName returns the name a file had on the collected system: the
// embedded name for a DFIR-ORC GetThis sample, the base name otherwise.
func OriginalName(path string) string {
	base := filepath.Base(path)
	if m := reORCData.FindStringSubmatch(base); m != nil {
		return m[1]
	}
	return base
}
