package analysis

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// IOC types (ADR 0011).
const (
	IOCIP       = "ip"
	IOCDomain   = "domain"
	IOCURL      = "url"
	IOCHash     = "hash"
	IOCFilename = "filename"
	IOCPath     = "path"
	IOCUser     = "user"
	IOCHostname = "hostname"
	IOCRegistry = "registry"
	IOCString   = "string"
)

var IOCTypes = []string{IOCIP, IOCDomain, IOCHostname, IOCURL, IOCHash, IOCFilename, IOCPath, IOCRegistry, IOCUser, IOCString}

// iocTypeAliases are other names accepted for a type (API, CSV import).
var iocTypeAliases = map[string]string{
	"user_account": IOCUser, "account": IOCUser, "username": IOCUser,
	"host": IOCHostname, "computer": IOCHostname, "machine": IOCHostname,
	"regkey": IOCRegistry, "registry_key": IOCRegistry, "registery": IOCRegistry, "reg": IOCRegistry,
}

// CanonicalIOCType returns the type a name stands for, "" when unknown.
func CanonicalIOCType(t string) string {
	t = strings.ToLower(strings.TrimSpace(t))
	if a, ok := iocTypeAliases[t]; ok {
		return a
	}
	for _, x := range IOCTypes {
		if x == t {
			return t
		}
	}
	return ""
}

// maxIOCHits caps the findings created per IOC and per collection.
const maxIOCHits = 500

type IOC struct {
	ID          int64
	Type        string
	Value       string
	Description string
	Severity    string
	Source      string
}

var (
	reHex    = regexp.MustCompile(`^[0-9a-f]+$`)
	reDomain = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$`)
	// A machine name: NetBIOS (WKS-042) or fully qualified (wks-042.corp.local).
	reHostname = regexp.MustCompile(`^[a-z0-9_](?:[a-z0-9_-]{0,62})(?:\.[a-z0-9_](?:[a-z0-9_-]{0,62}))*$`)
	// Registry hives, long and short forms, as tools write them.
	regHives = []struct{ prefix, short string }{
		{`hkey_local_machine`, "HKLM"}, {`\registry\machine`, "HKLM"}, {`registry\machine`, "HKLM"}, {`hklm`, "HKLM"},
		{`hkey_current_user`, "HKCU"}, {`hkcu`, "HKCU"},
		{`hkey_users`, "HKU"}, {`\registry\user`, "HKU"}, {`registry\user`, "HKU"}, {`hku`, "HKU"},
		{`hkey_classes_root`, "HKCR"}, {`hkcr`, "HKCR"},
		{`hkey_current_config`, "HKCC"}, {`hkcc`, "HKCC"},
	}
	fileExts   = map[string]bool{}
	pgRegexEsc = strings.NewReplacer(`\`, `\\`, `.`, `\.`, `^`, `\^`, `$`, `\$`, `|`, `\|`, `?`, `\?`, `*`, `\*`,
		`+`, `\+`, `(`, `\(`, `)`, `\)`, `[`, `\[`, `]`, `\]`, `{`, `\{`, `}`, `\}`)
)

func init() {
	for _, e := range strings.Fields(`exe dll sys scr com bat cmd ps1 psm1 vbs vbe js jse wsf hta lnk msi msp cpl
		jar war class py pl rb sh elf so ko php php3 php4 php5 php7 phtml phar jsp jspx asp aspx ashx asmx cgi
		zip rar 7z gz tgz tar bz2 xz iso img vhd vhdx doc docx docm xls xlsx xlsm ppt pptx pptm pdf rtf one
		txt log tmp dat bin conf ini cfg xml json yml yaml`) {
		fileExts[e] = true
	}
}

// Refang undoes the usual defanging of shared indicators (hxxp, [.], (.)).
func Refang(v string) string {
	v = strings.TrimSpace(v)
	r := strings.NewReplacer("[.]", ".", "(.)", ".", "{.}", ".", "[dot]", ".", "(dot)", ".", "[:]", ":", "[://]", "://")
	v = r.Replace(v)
	lv := strings.ToLower(v)
	for _, p := range []string{"hxxps://", "hxxp://", "fxp://"} {
		if strings.HasPrefix(lv, p) {
			v = strings.Replace(p, "x", "t", 2)[:len(p)] + v[len(p):]
			break
		}
	}
	return v
}

// GuessIOCType classifies a raw indicator.
func GuessIOCType(v string) string {
	lv := strings.ToLower(v)
	if _, err := netip.ParseAddr(v); err == nil {
		return IOCIP
	}
	if reHex.MatchString(lv) && (len(lv) == 32 || len(lv) == 40 || len(lv) == 64 || len(lv) == 128) {
		return IOCHash
	}
	if strings.Contains(lv, "://") {
		return IOCURL
	}
	if hive, _ := splitHive(v); hive != "" {
		return IOCRegistry
	}
	if strings.ContainsAny(v, `/\`) {
		return IOCPath
	}
	if i := strings.LastIndexByte(lv, '.'); i > 0 && fileExts[lv[i+1:]] {
		return IOCFilename
	}
	if reDomain.MatchString(lv) {
		return IOCDomain
	}
	return IOCString
}

// NormalizeIOC validates an indicator and returns its canonical value.
func NormalizeIOC(typ, v string) (string, error) {
	v = Refang(v)
	if len(v) < 3 {
		return "", fmt.Errorf("valeur trop courte (3 caractères minimum)")
	}
	if len(v) > 2000 {
		return "", fmt.Errorf("valeur trop longue")
	}
	switch typ {
	case IOCIP:
		a, err := netip.ParseAddr(v)
		if err != nil {
			return "", fmt.Errorf("adresse IP invalide : %s", v)
		}
		return a.String(), nil
	case IOCHash:
		lv := strings.ToLower(v)
		if !reHex.MatchString(lv) || (len(lv) != 32 && len(lv) != 40 && len(lv) != 64 && len(lv) != 128) {
			return "", fmt.Errorf("hash invalide (MD5, SHA-1, SHA-256 ou SHA-512 attendu) : %s", v)
		}
		return lv, nil
	case IOCDomain:
		lv := strings.TrimSuffix(strings.ToLower(v), ".")
		if !reDomain.MatchString(lv) {
			return "", fmt.Errorf("domaine invalide : %s", v)
		}
		return lv, nil
	case IOCHostname:
		lv := strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(v), `\\`), ".")
		if len(lv) > 253 || !reHostname.MatchString(lv) {
			return "", fmt.Errorf("nom de machine invalide : %s", v)
		}
		return lv, nil
	case IOCRegistry:
		v = strings.Trim(strings.ReplaceAll(v, "/", `\`), `\`)
		if hive, rest := splitHive(v); hive != "" {
			if rest == "" {
				return "", fmt.Errorf("clé de registre incomplète, une ruche seule correspondrait à tout : %s", v)
			}
			v = hive + `\` + rest
		}
		if len(v) < 3 {
			return "", fmt.Errorf("clé de registre trop courte : %s", v)
		}
		return v, nil
	case IOCURL, IOCFilename, IOCPath, IOCUser, IOCString:
		return v, nil
	}
	return "", fmt.Errorf("type d'IOC inconnu %q", typ)
}

// splitHive separates the hive of a registry key (as HKLM, HKCU…) from the
// rest of the key; hive is "" when the value does not start with one.
func splitHive(v string) (hive, rest string) {
	lv := strings.ToLower(v)
	for _, h := range regHives {
		if !strings.HasPrefix(lv, h.prefix) {
			continue
		}
		r := v[len(h.prefix):]
		if r == "" {
			return h.short, ""
		}
		if r[0] == '\\' || r[0] == ':' {
			return h.short, strings.TrimLeft(r, `\:`)
		}
	}
	return "", ""
}

// IOCMatch returns the SQL operator and the pattern that find an indicator
// in a text column, respecting the boundaries of its type: 10.1.2.3 must not
// match 10.1.2.30, a domain matches its subdomains, a hash must stand alone.
// Regular expressions are PostgreSQL ARE, served by the pg_trgm index.
func IOCMatch(typ, v string) (op, pattern string) {
	esc := pgRegexEsc.Replace(v)
	switch typ {
	case IOCIP:
		if strings.Contains(v, ":") {
			return "~*", `(?<![0-9a-f:])` + esc + `(?![0-9a-f:])`
		}
		return "~", `(?<![0-9.])` + esc + `(?![0-9]|\.[0-9])`
	case IOCDomain:
		return "~*", `(?<![a-z0-9-])` + esc + `(?![a-z0-9-]|\.[a-z0-9])`
	case IOCHash:
		return "~*", `(?<![0-9a-f])` + esc + `(?![0-9a-f])`
	case IOCUser:
		return "~*", `(?<![a-z0-9_.$-])` + esc + `(?![a-z0-9_$-])`
	case IOCHostname:
		// wks-042 matches \\wks-042\c$, wks-042.corp.local and WKS-042$, not wks-0420.
		return "~*", `(?<![a-z0-9_.-])` + esc + `(?![a-z0-9_-])`
	case IOCRegistry:
		// Tools write the hive in many ways (HKLM, HKEY_LOCAL_MACHINE,
		// \REGISTRY\MACHINE) or leave it out (offline hives, NTUSER.DAT):
		// the key is looked up without it.
		if hive, rest := splitHive(v); hive != "" && rest != "" {
			v = rest
		}
		return "ILIKE", likePattern(v)
	}
	return "ILIKE", likePattern(v)
}

func likePattern(v string) string {
	return "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(v) + "%"
}

// ApplicableIOCs returns the enabled IOCs hunted in a collection: global ones
// and those of its case.
func ApplicableIOCs(ctx context.Context, db *pgxpool.Pool, collectionID int64) ([]IOC, error) {
	rows, err := db.Query(ctx, `SELECT i.id, i.type, i.value, i.description, i.severity, i.source FROM iocs i
		WHERE i.enabled AND (i.case_id IS NULL OR i.case_id = (SELECT case_id FROM collections WHERE id=$1))
		ORDER BY i.id`, collectionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []IOC
	for rows.Next() {
		var i IOC
		if err := rows.Scan(&i.ID, &i.Type, &i.Value, &i.Description, &i.Severity, &i.Source); err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

// iocSetVersion fingerprints the IOC set used by a run, so that results are
// flagged outdated when it changes.
func iocSetVersion(list []IOC) string {
	if len(list) == 0 {
		return "aucun"
	}
	keys := make([]string, 0, len(list))
	for _, i := range list {
		keys = append(keys, fmt.Sprintf("%d|%s|%s|%s", i.ID, i.Type, i.Value, i.Severity))
	}
	sort.Strings(keys)
	h := sha256.Sum256([]byte(strings.Join(keys, "\n")))
	return fmt.Sprintf("%d IOC · %s", len(list), hex.EncodeToString(h[:])[:12])
}

func iocRuleTitle(i IOC) string { return fmt.Sprintf("IOC %s : %s", i.Type, i.Value) }

// runIOC hunts every applicable IOC in the events and in the findings of the
// other engines of a collection.
func runIOC(ctx context.Context, db *pgxpool.Pool, collID int64, host string, list []IOC, sink findingSink, log io.Writer) (map[string]any, error) {
	hits, truncated := 0, 0
	per := map[string]int{}
	for _, i := range list {
		op, pat := IOCMatch(i.Type, i.Value)
		n := 0
		base := map[string]any{"ioc_id": i.ID, "ioc_type": i.Type, "ioc_value": i.Value,
			"ioc_description": i.Description, "ioc_source": i.Source}

		rows, err := db.Query(ctx, `SELECT ts, artifact, message FROM events
			WHERE collection_id=$1 AND message `+op+` $2 ORDER BY ts NULLS LAST, id LIMIT $3`, collID, pat, maxIOCHits+1)
		if err != nil {
			return nil, fmt.Errorf("IOC %s : %w", i.Value, err)
		}
		for rows.Next() {
			var ts *time.Time
			var artifact, msg string
			if err := rows.Scan(&ts, &artifact, &msg); err != nil {
				rows.Close()
				return nil, err
			}
			n++
			if n > maxIOCHits {
				continue
			}
			d := cloneMap(base)
			d["matched_in"], d["artifact"] = "event", artifact
			data, _ := json.Marshal(d)
			if err := sink.add(Finding{TS: ts, Severity: i.Severity, RuleTitle: iocRuleTitle(i), RuleID: fmt.Sprintf("ioc:%d", i.ID),
				Host: host, Target: msg, Data: data}); err != nil {
				rows.Close()
				return nil, err
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
		if n > maxIOCHits {
			var total int
			_ = db.QueryRow(ctx, `SELECT count(*) FROM events WHERE collection_id=$1 AND message `+op+` $2`, collID, pat).Scan(&total)
			fmt.Fprintf(log, "%s : %d événements correspondants, %d retenus\n", i.Value, total, maxIOCHits)
			truncated++
			n = maxIOCHits
		}

		rows, err = db.Query(ctx, `SELECT ts, engine, rule_title, target, host FROM findings
			WHERE collection_id=$1 AND engine<>$4 AND (rule_title `+op+` $2 OR target `+op+` $2 OR data::text `+op+` $2)
			ORDER BY ts NULLS LAST, id LIMIT $3`, collID, pat, maxIOCHits, EngineIOC)
		if err != nil {
			return nil, fmt.Errorf("IOC %s : %w", i.Value, err)
		}
		nf := 0
		for rows.Next() {
			var ts *time.Time
			var engine, rule, target, fhost string
			if err := rows.Scan(&ts, &engine, &rule, &target, &fhost); err != nil {
				rows.Close()
				return nil, err
			}
			nf++
			d := cloneMap(base)
			d["matched_in"], d["engine"], d["rule"] = "finding", engine, rule
			data, _ := json.Marshal(d)
			if fhost == "" {
				fhost = host
			}
			if err := sink.add(Finding{TS: ts, Severity: i.Severity, RuleTitle: iocRuleTitle(i), RuleID: fmt.Sprintf("ioc:%d", i.ID),
				Host: fhost, Target: rule + " — " + target, Data: data}); err != nil {
				rows.Close()
				return nil, err
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
		if n+nf > 0 {
			per[i.Type+" "+i.Value] = n + nf
			fmt.Fprintf(log, "%s %s : %d événement(s), %d détection(s)\n", i.Type, i.Value, n, nf)
		}
		hits += n + nf
	}
	fmt.Fprintf(log, "%d IOC cherchés, %d avec correspondances, %d correspondances\n", len(list), len(per), hits)
	return map[string]any{"iocs": len(list), "iocs_matched": len(per), "detections": hits, "truncated": truncated, "matches": per}, nil
}

func cloneMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m)+3)
	for k, v := range m {
		out[k] = v
	}
	return out
}
