package cti

import (
	"encoding/json"
	"strconv"
)

// MISP event format (https://www.misp-standard.org/rfc/misp-standard-core.html).

type mispTag struct {
	Name string `json:"name"`
}

type mispAttribute struct {
	UUID         string `json:"uuid"`
	Type         string `json:"type"`
	Category     string `json:"category"`
	Value        string `json:"value"`
	ToIDS        bool   `json:"to_ids"`
	Comment      string `json:"comment"`
	Distribution string `json:"distribution"`
	Timestamp    string `json:"timestamp"`
	FirstSeen    string `json:"first_seen,omitempty"`
}

type mispEvent struct {
	UUID          string          `json:"uuid"`
	Info          string          `json:"info"`
	Date          string          `json:"date"`
	ThreatLevelID string          `json:"threat_level_id"`
	Analysis      string          `json:"analysis"`
	Distribution  string          `json:"distribution"`
	Published     bool            `json:"published"`
	Timestamp     string          `json:"timestamp"`
	Tag           []mispTag       `json:"Tag"`
	Attribute     []mispAttribute `json:"Attribute"`
}

// mispType maps a platform IOC to a MISP attribute type, category and IDS flag.
func mispType(i Indicator) (typ, category string, ids bool) {
	switch i.Type {
	case "ip":
		return "ip-dst", "Network activity", true
	case "domain":
		return "domain", "Network activity", true
	case "url":
		return "url", "Network activity", true
	case "hash":
		return hashAlgo(i.Value), "Payload delivery", true
	case "filename", "path":
		return "filename", "Artifacts dropped", false
	case "user":
		return "target-user", "Targeting data", false
	case "hostname":
		return "hostname", "Network activity", false
	case "registry":
		return "regkey", "Persistence mechanism", false
	}
	return "text", "Other", false
}

// MISP renders the export as a MISP event, importable through "Add event
// from JSON" or the /events/add API. Distribution is "your organisation only":
// sharing further is decided in MISP.
func MISP(e *Export) ([]byte, error) {
	ts := strconv.FormatInt(e.Generated.Unix(), 10)
	ev := mispEvent{
		UUID:          UUID5(caseKey(e)),
		Info:          e.CaseName,
		Date:          e.Created.UTC().Format("2006-01-02"),
		ThreatLevelID: "4",
		Analysis:      "1",
		Distribution:  "0",
		Timestamp:     ts,
		Tag:           []mispTag{{Name: "tlp:" + e.TLP}},
		Attribute:     []mispAttribute{},
	}
	if e.CaseStatus == "closed" {
		ev.Analysis = "2"
	}
	best := 5
	for _, i := range e.Indicators {
		if r, ok := severityRank[i.Severity]; ok && i.Hits > 0 && r < best {
			best = r
		}
		typ, cat, ids := mispType(i)
		if typ == "" {
			continue
		}
		a := mispAttribute{
			UUID:         UUID5(indicatorKey(e, i)),
			Type:         typ,
			Category:     cat,
			Value:        i.Value,
			ToIDS:        ids,
			Comment:      i.Description,
			Distribution: "5", // inherit the event's
			Timestamp:    strconv.FormatInt(i.Updated.Unix(), 10),
		}
		ev.Attribute = append(ev.Attribute, a)
	}
	// Threat level from the most severe indicator actually seen in the case.
	switch best {
	case 0, 1:
		ev.ThreatLevelID = "1"
	case 2:
		ev.ThreatLevelID = "2"
	case 3:
		ev.ThreatLevelID = "3"
	}
	return json.MarshalIndent(map[string]any{"Event": ev}, "", "  ")
}
