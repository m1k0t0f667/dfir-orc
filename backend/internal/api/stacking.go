package api

import (
	"encoding/json"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/hbriffaux/dfir-orc/backend/internal/httpx"
)

// Stacking (least frequency of occurrence, ADR 0015): the values of one
// field of one artifact, grouped across the machines of a case, rarest
// first. What runs on a single machine out of twenty (a service, a task, an
// executable) is where an intrusion usually stands out.

// stackFieldPriority lists the fields worth stacking, most telling first;
// the first one present in most rows of an artifact is suggested.
var stackFieldPriority = []string{
	"PathName", "ImagePath", "ServiceDll", "Command", "CommandLine", "Arguments", "Executable", "Binary", "Image",
	"FullPath", "OSPath", "Path", "FileName", "Name", "DisplayName", "Publisher", "Hash", "SHA256", "SHA1", "MD5",
	"fields.cmdline", "fields.command", "fields.exe", "fields.user", "fields.source_ip", "fields.program",
	"client", "user_agent", "uri", "path", "url", "user",
}

// validSegment bounds a jsonb path segment; values are passed as query
// parameters, never interpolated.
func validSegment(k string) bool { return k != "" && len(k) <= 120 && !strings.ContainsRune(k, 0) }

type stackField struct {
	Field     string   `json:"field"` // display name, "a.b" for a nested key
	Path      []string `json:"path"`  // jsonb path, sent back as repeated field=
	FillRate  float64 `json:"fill_rate"`
	Distinct  int     `json:"distinct"`
	Example   string  `json:"example"`
	Suggested bool    `json:"suggested"`
}

// stackFields lists the scalar fields of an artifact (one nesting level),
// from a sample of its rows, with the suggested one first.
func (s *Server) stackFields(w http.ResponseWriter, r *http.Request) error {
	caseID, err := httpx.PathID(r, "case")
	if err != nil {
		return err
	}
	artifact := r.URL.Query().Get("artifact")
	if artifact == "" {
		return httpx.Errorf(http.StatusBadRequest, "artefact requis")
	}
	ids, err := s.caseCollectionIDs(r, caseID)
	if err != nil {
		return err
	}
	rows, err := s.DB.Query(r.Context(), `SELECT data FROM events WHERE collection_id = ANY($1) AND artifact=$2
		ORDER BY random() LIMIT 1000`, ids, artifact)
	if err != nil {
		return err
	}
	defer rows.Close()
	type acc struct {
		path    []string
		n       int
		values  map[string]bool
		example string
	}
	fields := map[string]*acc{}
	total := 0
	note := func(v any, path ...string) {
		sv, ok := scalarString(v)
		if !ok || sv == "" {
			return
		}
		for _, p := range path {
			if !validSegment(p) {
				return
			}
		}
		k := strings.Join(path, ".")
		a := fields[k]
		if a == nil {
			a = &acc{path: path, values: map[string]bool{}, example: sv}
			fields[k] = a
		}
		a.n++
		if len(a.values) < 1000 {
			a.values[strings.ToLower(sv)] = true
		}
	}
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return err
		}
		var m map[string]any
		if json.Unmarshal(raw, &m) != nil {
			continue
		}
		total++
		for k, v := range m {
			if sub, ok := v.(map[string]any); ok {
				for k2, v2 := range sub {
					note(v2, k, k2)
				}
				continue
			}
			note(v, k)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	out := []stackField{}
	for k, a := range fields {
		out = append(out, stackField{Field: k, Path: a.path, FillRate: float64(a.n) / float64(max(total, 1)), Distinct: len(a.values), Example: truncateRunes(a.example, 200)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Field < out[j].Field })
	if best := suggestField(out); best >= 0 {
		out[best].Suggested = true
		out[0], out[best] = out[best], out[0]
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"artifact": artifact, "sampled": total, "fields": out})
	return nil
}

// suggestField picks the first priority field filled in most rows and not
// constant; otherwise the most varied well-filled field.
func suggestField(fs []stackField) int {
	idx := map[string]int{}
	for i, f := range fs {
		idx[strings.ToLower(f.Field)] = i
	}
	for _, p := range stackFieldPriority {
		if i, ok := idx[strings.ToLower(p)]; ok && fs[i].FillRate >= 0.5 && fs[i].Distinct > 1 {
			return i
		}
	}
	best := -1
	for i, f := range fs {
		if f.FillRate >= 0.5 && f.Distinct > 1 && !looksLikeTime(f.Example) && (best < 0 || f.Distinct > fs[best].Distinct) {
			best = i
		}
	}
	return best
}

func looksLikeTime(s string) bool {
	_, err := time.Parse(time.RFC3339Nano, s)
	return err == nil || (len(s) >= 10 && s[4] == '-' && s[7] == '-')
}

func scalarString(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64), true
	case bool:
		return strconv.FormatBool(x), true
	}
	return "", false
}

func truncateRunes(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// normalizeSQL is applied to stacked values when normalize=1: per-user
// profile directories, GUIDs and long hexadecimal identifiers vary from one
// machine to another without changing what the value means.
const normalizeSQL = `regexp_replace(regexp_replace(regexp_replace(lower(%s),
	'(\\users\\|/home/|/users/)[^\\/]+', '\1*', 'g'),
	'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', '{guid}', 'g'),
	'\m[0-9a-f]{16,}\M', '{hex}', 'g')`

type stackItem struct {
	Value    string     `json:"value"`
	Example  string     `json:"example"`
	Count    int64      `json:"count"`
	Machines []string   `json:"machines"`
	First    *time.Time `json:"first"`
	Last     *time.Time `json:"last"`
}

// stack groups the values of a field across the machines of the case and
// returns those present on at most max_hosts machines, rarest first.
func (s *Server) stack(w http.ResponseWriter, r *http.Request) error {
	caseID, err := httpx.PathID(r, "case")
	if err != nil {
		return err
	}
	q := r.URL.Query()
	artifact, path := q.Get("artifact"), q["field"]
	if artifact == "" || len(path) == 0 {
		return httpx.Errorf(http.StatusBadRequest, "artefact et champ requis")
	}
	if len(path) > 2 || !validSegment(path[0]) || (len(path) == 2 && !validSegment(path[1])) {
		return httpx.Errorf(http.StatusBadRequest, "champ invalide")
	}
	maxHosts, _ := strconv.Atoi(q.Get("max_hosts"))
	if maxHosts < 1 {
		maxHosts = 1
	}
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit < 1 || limit > 1000 {
		limit = 200
	}
	ids, err := s.caseCollectionIDs(r, caseID)
	if err != nil {
		return err
	}
	ctx := r.Context()

	// Machines: a host imported twice counts once.
	const machineSQL = `SELECT id, COALESCE(NULLIF(hostname,''), name) AS machine FROM collections WHERE id = ANY($1)`
	var machinesTotal, machinesWith int
	if err := s.DB.QueryRow(ctx, `SELECT count(DISTINCT m.machine),
		count(DISTINCT m.machine) FILTER (WHERE EXISTS (SELECT 1 FROM events e WHERE e.collection_id=m.id AND e.artifact=$2))
		FROM (`+machineSQL+`) m`, ids, artifact).Scan(&machinesTotal, &machinesWith); err != nil {
		return err
	}

	val := `(e.data #>> $3::text[])`
	key := "lower(" + val + ")"
	if q.Get("normalize") == "1" {
		key = strings.Replace(normalizeSQL, "%s", val, 1)
	}
	args := []any{ids, artifact, path, maxHosts, limit}
	filter := ""
	if v := strings.TrimSpace(q.Get("q")); v != "" {
		args = append(args, like(v))
		filter = ` AND ` + val + ` ILIKE $6`
	}
	rows, err := s.DB.Query(ctx, `SELECT `+key+` AS k, min(`+val+`), count(*), array_agg(DISTINCT m.machine ORDER BY m.machine),
			min(e.ts), max(e.ts), count(*) OVER ()
		FROM events e JOIN (`+machineSQL+`) m ON m.id = e.collection_id
		WHERE e.collection_id = ANY($1) AND e.artifact = $2 AND `+val+` <> ''`+filter+`
		GROUP BY 1
		HAVING count(DISTINCT m.machine) <= $4
		ORDER BY count(DISTINCT m.machine), count(*), 1
		LIMIT $5`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	items := []stackItem{}
	var rare int64
	for rows.Next() {
		var it stackItem
		if err := rows.Scan(&it.Value, &it.Example, &it.Count, &it.Machines, &it.First, &it.Last, &rare); err != nil {
			return err
		}
		it.Value = truncateRunes(it.Value, 1000)
		it.Example = truncateRunes(it.Example, 1000)
		items = append(items, it)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	httpx.JSON(w, http.StatusOK, map[string]any{
		"artifact": artifact, "field": strings.Join(path, "."), "max_hosts": maxHosts,
		"machines": machinesTotal, "machines_with_artifact": machinesWith,
		"rare_values": rare, "items": items,
	})
	return nil
}
