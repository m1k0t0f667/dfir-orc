package collreport

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

// Velociraptor's offline collector writes collection_context.json: the
// requested artifacts, those that returned rows, and one status per query
// (status 0 or "OK" when it succeeded, 10 or "GENERIC_ERROR" otherwise).

type veloContext struct {
	Request struct {
		Artifacts []string `json:"artifacts"`
	} `json:"request"`
	CreateTime           int64           `json:"create_time"`
	ActiveTime           int64           `json:"active_time"`
	State                json.RawMessage `json:"state"`
	Status               string          `json:"status"`
	Backtrace            string          `json:"backtrace"`
	ArtifactsWithResults []string        `json:"artifacts_with_results"`
	QueryStats           []struct {
		Status            json.RawMessage `json:"status"`
		ErrorMessage      string          `json:"error_message"`
		Duration          int64           `json:"duration"`
		NamesWithResponse []string        `json:"names_with_response"`
		Artifact          string          `json:"Artifact"`
		ResultRows        int64           `json:"result_rows"`
		UploadedFiles     int64           `json:"uploaded_files"`
		QueryID           int64           `json:"query_id"`
	} `json:"query_stats"`
}

func buildVelociraptor(dir string) (*Report, error) {
	s, err := readText(filepath.Join(dir, "collection_context.json"), 64<<20)
	if err != nil {
		return nil, nil
	}
	var cc veloContext
	if err := json.Unmarshal([]byte(s), &cc); err != nil {
		return &Report{Format: "velociraptor", Notes: []string{"collection_context.json illisible : " + err.Error()},
			Sources: []string{"collection_context.json"}}, nil
	}
	r := &Report{Format: "velociraptor", Notes: []string{}, Sources: []string{"collection_context.json"}}
	if cc.CreateTime > 0 {
		r.Start = nanoTime(cc.CreateTime)
	}
	if cc.ActiveTime > 0 {
		r.End = nanoTime(cc.ActiveTime)
	}
	if st := strings.Trim(string(cc.State), `"`); st == "3" || strings.EqualFold(st, "ERROR") {
		r.Notes = append(r.Notes, "Velociraptor signale la collecte en erreur : "+firstNonEmpty(cc.Status, "sans message"))
	}

	type acc struct {
		item    Item
		rows    int64
		files   int64
		errs    []string
		results bool
		seen    bool
	}
	byName := map[string]*acc{}
	var order []string
	get := func(name string) *acc {
		a := byName[name]
		if a == nil {
			a = &acc{item: Item{Name: name}}
			byName[name] = a
			order = append(order, name)
		}
		return a
	}
	for _, name := range cc.Request.Artifacts {
		get(name)
	}
	for _, name := range cc.ArtifactsWithResults {
		get(baseArtifact(name)).results = true
	}
	for i, q := range cc.QueryStats {
		name := q.Artifact
		if name == "" && len(q.NamesWithResponse) > 0 {
			name = baseArtifact(q.NamesWithResponse[0])
		}
		if name == "" && q.QueryID > 0 && int(q.QueryID) <= len(cc.Request.Artifacts) {
			name = cc.Request.Artifacts[q.QueryID-1]
		}
		if name == "" {
			name = fmt.Sprintf("Requête %d", i+1)
		}
		a := get(name)
		a.seen = true
		a.rows += q.ResultRows
		a.files += q.UploadedFiles
		if st := strings.Trim(string(q.Status), `"`); st != "" && st != "0" && !strings.EqualFold(st, "OK") && !strings.EqualFold(st, "PROGRESS") && st != "4" {
			a.errs = append(a.errs, firstNonEmpty(q.ErrorMessage, "erreur "+st))
		}
	}
	var items []Item
	for _, name := range order {
		a := byName[name]
		it := a.item
		if a.seen {
			it.Rows, it.Files = i64(a.rows), i64(a.files)
		}
		for _, e := range a.errs {
			addMessage(&it, e)
		}
		switch {
		case len(a.errs) > 0 && (a.results || a.rows > 0):
			it.Status = Partial
		case len(a.errs) > 0:
			it.Status = Failed
		case a.results || a.rows > 0 || a.files > 0:
			it.Status = Collected
		case !a.seen && len(cc.QueryStats) > 0:
			it.Status = Unknown
			it.Detail = "aucune statistique de requête pour cet artefact"
		default:
			it.Status = NotFound
			it.Detail = "aucun résultat"
		}
		items = append(items, it)
	}
	if len(items) == 0 {
		r.Notes = append(r.Notes, "Aucun artefact listé dans collection_context.json.")
		return r, nil
	}
	r.Groups = []Group{{Name: "Artefacts", Status: worst(items), Items: items}}
	r.Totals = []Total{tally("Artefacts", items)}
	return r, nil
}

// baseArtifact drops the source of "Artifact/Source".
func baseArtifact(name string) string {
	if i := strings.Index(name, "/"); i > 0 {
		return name[:i]
	}
	return name
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// nanoTime reads a Velociraptor timestamp, in nanoseconds or microseconds since the epoch.
func nanoTime(v int64) string {
	var t time.Time
	switch {
	case v > 1e17:
		t = time.Unix(0, v)
	case v > 1e14:
		t = time.UnixMicro(v)
	default:
		t = time.Unix(v, 0)
	}
	return t.UTC().Format(time.RFC3339)
}
