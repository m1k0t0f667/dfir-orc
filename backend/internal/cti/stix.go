package cti

import (
	"encoding/json"
	"net/netip"
	"strings"
	"time"
)

// STIX 2.1 (https://docs.oasis-open.org/cti/stix/v2.1/stix-v2.1.html).

const stixTime = "2006-01-02T15:04:05.000Z"

func stixTS(t time.Time) string { return t.UTC().Format(stixTime) }

// tlpMarkings are the TLP marking definitions predefined by STIX 2.1 (§7.2.1.4).
// TLP 2.0 "clear" is TLP 1.0 "white"; "amber+strict" has no predefined marking:
// it is exported as amber plus a statement that restricts it.
var tlpMarkings = map[string]struct{ id, name string }{
	"white": {"marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9", "TLP:WHITE"},
	"green": {"marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da", "TLP:GREEN"},
	"amber": {"marking-definition--f88d31f6-486f-44da-b317-01333bde0b82", "TLP:AMBER"},
	"red":   {"marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed", "TLP:RED"},
}

// stixQuote escapes a string literal of a STIX pattern.
func stixQuote(v string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(v) + "'"
}

// stixHashName is the hash-algorithm-ov name of a hash.
var stixHashName = map[string]string{"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256", "sha512": "SHA-512"}

// StixPattern returns the STIX pattern of an indicator, "" when the type has
// no STIX equivalent (free strings).
func StixPattern(i Indicator) string {
	switch i.Type {
	case "ip":
		a, err := netip.ParseAddr(i.Value)
		if err != nil {
			return ""
		}
		if a.Is4() {
			return "[ipv4-addr:value = " + stixQuote(i.Value) + "]"
		}
		return "[ipv6-addr:value = " + stixQuote(i.Value) + "]"
	case "domain":
		return "[domain-name:value = " + stixQuote(i.Value) + "]"
	case "url":
		return "[url:value = " + stixQuote(i.Value) + "]"
	case "hash":
		if n := stixHashName[hashAlgo(i.Value)]; n != "" {
			return "[file:hashes.'" + n + "' = " + stixQuote(i.Value) + "]"
		}
	case "filename":
		return "[file:name = " + stixQuote(i.Value) + "]"
	case "path":
		dir, base := splitPath(i.Value)
		switch {
		case dir != "" && base != "":
			return "[file:parent_directory_ref.path = " + stixQuote(dir) + " AND file:name = " + stixQuote(base) + "]"
		case base == "":
			return "[directory:path = " + stixQuote(strings.TrimRight(i.Value, `/\`)) + "]"
		}
		return "[file:name = " + stixQuote(base) + "]"
	case "user":
		return "[user-account:account_login = " + stixQuote(i.Value) + "]"
	case "registry":
		return "[windows-registry-key:key = " + stixQuote(longHive(i.Value)) + "]"
	}
	return ""
}

// stixHives gives the long hive names STIX 2.1 requires in registry keys.
var stixHives = map[string]string{"HKLM": "HKEY_LOCAL_MACHINE", "HKCU": "HKEY_CURRENT_USER", "HKU": "HKEY_USERS",
	"HKCR": "HKEY_CLASSES_ROOT", "HKCC": "HKEY_CURRENT_CONFIG"}

func longHive(key string) string {
	hive, rest, _ := strings.Cut(key, `\`)
	if long, ok := stixHives[strings.ToUpper(hive)]; ok {
		return long + `\` + rest
	}
	return key
}

// STIX renders the export as a STIX 2.1 bundle: the platform identity, the
// TLP marking, one indicator per IOC and a report that groups them. Free
// strings have no STIX pattern and are left out; their count is returned.
func STIX(e *Export) ([]byte, int, error) {
	identity := "identity--" + UUID5("identity")
	created := stixTS(e.Created)
	now := stixTS(e.Generated)

	level := e.TLP
	if level == "clear" {
		level = "white"
	}
	strict := level == "amber+strict"
	if strict {
		level = "amber"
	}
	tlp := tlpMarkings[level]
	markings := []string{tlp.id}

	objects := []map[string]any{
		{
			"type": "identity", "spec_version": "2.1", "id": identity,
			"created": "2026-01-01T00:00:00.000Z", "modified": "2026-01-01T00:00:00.000Z",
			"name": "DFIR Lab", "identity_class": "system",
		},
		{
			"type": "marking-definition", "spec_version": "2.1", "id": tlp.id,
			"created": "2017-01-20T00:00:00.000Z", "definition_type": "tlp", "name": tlp.name,
			"definition": map[string]string{"tlp": level},
		},
	}
	if strict {
		id := "marking-definition--" + UUID5("tlp:amber+strict")
		objects = append(objects, map[string]any{
			"type": "marking-definition", "spec_version": "2.1", "id": id,
			"created": "2026-01-01T00:00:00.000Z", "name": "TLP:AMBER+STRICT",
			"definition_type": "statement",
			"definition":      map[string]string{"statement": "TLP:AMBER+STRICT : diffusion limitée à l'organisation du destinataire."},
		})
		markings = append(markings, id)
	}

	var refs []string
	skipped := 0
	for _, i := range e.Indicators {
		pattern := StixPattern(i)
		if pattern == "" {
			skipped++
			continue
		}
		id := "indicator--" + UUID5(indicatorKey(e, i))
		o := map[string]any{
			"type": "indicator", "spec_version": "2.1", "id": id,
			"created": stixTS(i.Created), "modified": stixTS(i.Updated), "created_by_ref": identity,
			"name": i.Type + " : " + i.Value, "indicator_types": []string{"malicious-activity"},
			"pattern": pattern, "pattern_type": "stix", "valid_from": stixTS(i.Created),
			"object_marking_refs": markings,
		}
		if i.Description != "" {
			o["description"] = i.Description
		}
		if i.Hits > 0 {
			o["labels"] = []string{"observed", "severity:" + i.Severity}
		} else {
			o["labels"] = []string{"severity:" + i.Severity}
		}
		objects = append(objects, o)
		refs = append(refs, id)
	}
	if len(refs) == 0 {
		refs = []string{identity} // a report must reference at least one object
	}
	rep := map[string]any{
		"type": "report", "spec_version": "2.1", "id": "report--" + UUID5(caseKey(e)),
		"created": created, "modified": now, "created_by_ref": identity,
		"name": e.CaseName, "report_types": []string{"threat-report"},
		"published": now, "object_refs": refs, "object_marking_refs": markings,
	}
	objects = append(objects, rep)

	b, err := json.MarshalIndent(map[string]any{
		"type": "bundle", "id": "bundle--" + UUID5(caseKey(e)+":"+now), "objects": objects,
	}, "", "  ")
	return b, skipped, err
}
