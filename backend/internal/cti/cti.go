// Package cti exchanges indicators with threat-intelligence platforms
// (ADR 0016): export of a case's IOCs as a MISP event or a STIX 2.1 bundle,
// and extraction of indicators from MISP or STIX documents for import.
//
// Only indicators leave the platform: no hostname, collection name, event or
// finding detail of the case, which may hold personal or health data.
package cti

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

// Indicator is the platform's IOC as seen by this package. Types are those of
// analysis.IOCTypes.
type Indicator struct {
	Type        string
	Value       string
	Description string
	Severity    string
	Source      string
	Hits        int // findings that are not false positive / benign / suppressed
	Created     time.Time
	Updated     time.Time
}

// Export describes what is exported.
type Export struct {
	CaseID     int64
	CaseName   string
	CaseStatus string
	Created    time.Time
	Generated  time.Time
	TLP        string // clear, green, amber, amber+strict, red
	Indicators []Indicator
}

// TLPs accepted, TLP 2.0 names.
var TLPs = []string{"clear", "green", "amber", "amber+strict", "red"}

// ValidTLP reports whether t is a TLP 2.0 level.
func ValidTLP(t string) bool {
	for _, x := range TLPs {
		if x == t {
			return true
		}
	}
	return false
}

// namespace of the platform's deterministic UUIDs (UUIDv5), so that exporting
// a case again updates the same MISP event and STIX objects.
var namespace = [16]byte{0x6b, 0x2d, 0x1f, 0x0e, 0x6c, 0x3a, 0x4f, 0x51, 0x9a, 0x77, 0x0d, 0xf1, 0x2c, 0x5e, 0x83, 0x4a}

// UUID5 returns the RFC 9562 version 5 UUID of name in the platform namespace.
func UUID5(name string) string {
	h := sha1.New()
	h.Write(namespace[:])
	h.Write([]byte(name))
	b := h.Sum(nil)[:16]
	b[6] = b[6]&0x0f | 0x50
	b[8] = b[8]&0x3f | 0x80
	s := hex.EncodeToString(b)
	return s[0:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:32]
}

func caseKey(e *Export) string {
	return fmt.Sprintf("case:%d:%s", e.CaseID, e.Created.UTC().Format(time.RFC3339Nano))
}

func indicatorKey(e *Export, i Indicator) string { return caseKey(e) + ":" + i.Type + ":" + i.Value }

// hashAlgo names a hash by its length.
func hashAlgo(v string) string {
	switch len(v) {
	case 32:
		return "md5"
	case 40:
		return "sha1"
	case 64:
		return "sha256"
	case 128:
		return "sha512"
	}
	return ""
}

// splitPath returns the directory and the base name of a Windows or Unix path.
func splitPath(p string) (dir, base string) {
	i := strings.LastIndexAny(p, `/\`)
	if i < 0 {
		return "", p
	}
	return p[:i], p[i+1:]
}

// severityRank orders severities, most severe first.
var severityRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
