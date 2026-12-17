package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Case-wide investigation, triage and IOC tools (ADR 0009 to 0011).

type caseFindingsInput struct {
	CaseID        int64    `json:"case_id" jsonschema:"identifiant du dossier"`
	CollectionIDs []int64  `json:"collection_ids,omitempty" jsonschema:"limiter à ces collectes du dossier"`
	Status        []string `json:"status,omitempty" jsonschema:"statuts de tri : new, in_progress, true_positive, false_positive, benign, suppressed, ou all (défaut : ouvertes = new, in_progress, true_positive)"`
	Severity      []string `json:"severity,omitempty" jsonschema:"filtrer : critical, high, medium, low, informational"`
	Engine        string   `json:"engine,omitempty" jsonschema:"filtrer par moteur : hayabusa, chainsaw, yara, weblogs, linuxlogs, memory, processes, ioc"`
	Query         string   `json:"query,omitempty" jsonschema:"recherche texte (règle, cible, contenu)"`
	Rule          string   `json:"rule,omitempty" jsonschema:"titre exact de règle"`
	SortByTime    bool     `json:"sort_by_time,omitempty" jsonschema:"trier chronologiquement au lieu de par sévérité"`
	Limit         int      `json:"limit,omitempty" jsonschema:"nombre de résultats (défaut 50, maximum 500)"`
	Offset        int      `json:"offset,omitempty" jsonschema:"pagination"`
	IncludeData   bool     `json:"include_data,omitempty" jsonschema:"inclure le détail brut de chaque détection (volumineux)"`
}

type caseSummaryInput struct {
	CaseID int64    `json:"case_id" jsonschema:"identifiant du dossier"`
	Status []string `json:"status,omitempty" jsonschema:"statuts de tri (défaut : ouvertes ; all pour tout)"`
}

type caseTimelineInput struct {
	CaseID        int64    `json:"case_id" jsonschema:"identifiant du dossier"`
	CollectionIDs []int64  `json:"collection_ids,omitempty" jsonschema:"limiter à ces collectes du dossier"`
	Query         string   `json:"query,omitempty" jsonschema:"texte recherché dans le message de l'événement"`
	Artifacts     []string `json:"artifacts,omitempty" jsonschema:"limiter à ces artefacts"`
	From          string   `json:"from,omitempty" jsonschema:"début (RFC 3339, UTC)"`
	To            string   `json:"to,omitempty" jsonschema:"fin (RFC 3339, UTC)"`
	Descending    bool     `json:"descending,omitempty" jsonschema:"plus récents d'abord"`
	Limit         int      `json:"limit,omitempty" jsonschema:"nombre d'événements (défaut 100, maximum 1000)"`
	Offset        int      `json:"offset,omitempty" jsonschema:"pagination (offset + limit ≤ 10000 : resserrer la période au-delà)"`
	IncludeData   bool     `json:"include_data,omitempty" jsonschema:"inclure les champs complets de chaque événement (volumineux)"`
}

type stackInput struct {
	CaseID   int64  `json:"case_id" jsonschema:"identifiant du dossier"`
	Artifact string `json:"artifact,omitempty" jsonschema:"artefact à empiler (vide : liste des artefacts du dossier)"`
	Field    string `json:"field,omitempty" jsonschema:"champ (nom tel que listé, a.b pour un champ imbriqué ; vide : champ suggéré)"`
	MaxHosts int    `json:"max_hosts,omitempty" jsonschema:"valeurs présentes sur au plus N machines (défaut 1)"`
	Exact    bool   `json:"exact,omitempty" jsonschema:"ne pas normaliser (profils utilisateur, GUID, identifiants hexadécimaux)"`
	Query    string `json:"query,omitempty" jsonschema:"filtrer les valeurs contenant ce texte"`
	Limit    int    `json:"limit,omitempty" jsonschema:"nombre de valeurs (défaut 100, maximum 1000)"`
}

type pivotInput struct {
	CaseID int64  `json:"case_id" jsonschema:"identifiant du dossier"`
	Value  string `json:"value" jsonschema:"indicateur : IP, domaine, URL, hash, compte, texte (3 caractères minimum ; hxxp et [.] acceptés)"`
	Type   string `json:"type,omitempty" jsonschema:"auto (défaut), ip, domain, hostname (nom de machine), hash, user (compte), url, path, filename, registry (clé de registre), ou string pour une simple sous-chaîne"`
}

type triageInput struct {
	FindingIDs   []int64 `json:"finding_ids,omitempty" jsonschema:"détections à qualifier (identifiants renvoyés par list_findings / list_case_findings, numérotées dans chaque dossier : indiquer aussi case_id ou collection_id)"`
	RuleTitle    string  `json:"rule_title,omitempty" jsonschema:"ou : toutes les détections de cette règle (avec engine et case_id ou collection_id)"`
	Engine       string  `json:"engine,omitempty" jsonschema:"moteur de la règle"`
	CaseID       int64   `json:"case_id,omitempty" jsonschema:"périmètre : dossier"`
	CollectionID int64   `json:"collection_id,omitempty" jsonschema:"périmètre : collecte"`
	Status       string  `json:"status,omitempty" jsonschema:"new, in_progress, true_positive, false_positive, benign"`
	Note         *string `json:"note,omitempty" jsonschema:"commentaire (remplace le précédent)"`
}

type listIOCsInput struct {
	CaseID int64 `json:"case_id,omitempty" jsonschema:"IOC du dossier et IOC globaux (vide : tous)"`
}

type exportIOCsInput struct {
	CaseID int64  `json:"case_id"`
	Format string `json:"format" jsonschema:"misp (événement MISP) ou stix (bundle STIX 2.1)"`
	TLP    string `json:"tlp,omitempty" jsonschema:"clear, green, amber (défaut), amber+strict ou red"`
	Seen   bool   `json:"seen,omitempty" jsonschema:"seulement les IOC retrouvés dans le dossier"`
}

type addIOCsInput struct {
	CaseID   int64    `json:"case_id" jsonschema:"dossier dans lequel chasser (les IOC globaux sont réservés aux administrateurs, via l'interface)"`
	Values   []string `json:"values" jsonschema:"indicateurs, un par élément : valeur seule (type deviné) ou « type,valeur,description » ; ou un seul élément contenant un événement MISP ou un bundle STIX (JSON)"`
	Severity string   `json:"severity,omitempty" jsonschema:"sévérité des correspondances (défaut high)"`
	Source   string   `json:"source,omitempty" jsonschema:"provenance (rapport, CERT, analyse...)"`
}

func (t *tools) registerInvestigation(s *mcp.Server) {
	add(s, "case_report", "Rapport d'incident du dossier en Markdown : synthèse, machines, détections confirmées (vrai positif) avec notes d'analyse, chronologie, IOC neutralisés et versions des règles. Signale les détections encore à qualifier. Base pour rédiger le rapport final.",
		ro("Rapport d'incident"), func(ctx context.Context, in idInput) (any, error) {
			md, err := t.c.Text(ctx, fmt.Sprintf("/cases/%d/report", in.ID), url.Values{"format": {"md"}}, 4<<20)
			if err != nil {
				return nil, err
			}
			return map[string]any{"case_id": in.ID, "markdown": md}, nil
		})

	add(s, "case_findings_summary", "Détections de toutes les machines d'un dossier regroupées par règle, avec le nombre de machines touchées et le nombre de détections encore ouvertes. Point de départ d'une enquête multi-machines.",
		ro("Synthèse des détections du dossier"), func(ctx context.Context, in caseSummaryInput) (any, error) {
			q := url.Values{}
			for _, v := range in.Status {
				q.Add("status", v)
			}
			return t.list(ctx, fmt.Sprintf("/cases/%d/findings/summary", in.CaseID), q, "rules", nil)
		})

	add(s, "list_case_findings", "Détections de toutes les machines d'un dossier, avec leur statut de tri, l'analyste assigné et le commentaire. Par défaut, seules les détections ouvertes sont renvoyées (les faux positifs et règles supprimées sont masqués).",
		ro("Lister les détections du dossier"), func(ctx context.Context, in caseFindingsInput) (any, error) {
			q := url.Values{}
			for _, v := range in.Severity {
				q.Add("severity", v)
			}
			for _, v := range in.Status {
				q.Add("status", v)
			}
			for _, id := range in.CollectionIDs {
				q.Add("collection_id", strconv.FormatInt(id, 10))
			}
			set(q, "engine", in.Engine)
			set(q, "q", in.Query)
			set(q, "rule", in.Rule)
			if in.SortByTime {
				q.Set("sort", "time")
			}
			q.Set("limit", strconv.Itoa(clamp(in.Limit, 50, 500)))
			q.Set("offset", strconv.Itoa(max(in.Offset, 0)))
			var out struct {
				Total int64            `json:"total"`
				Items []map[string]any `json:"items"`
			}
			if err := t.c.JSON(ctx, "GET", fmt.Sprintf("/cases/%d/findings", in.CaseID), q, nil, &out); err != nil {
				return nil, err
			}
			if !in.IncludeData {
				for _, it := range out.Items {
					delete(it, "data")
				}
			}
			return map[string]any{"total": out.Total, "offset": in.Offset, "findings": out.Items}, nil
		})

	add(s, "search_case_timeline", "Timeline fusionnée de toutes les machines d'un dossier, triée par date ; chaque événement indique sa machine. Idéal pour suivre un attaquant d'une machine à l'autre.",
		ro("Timeline du dossier"), func(ctx context.Context, in caseTimelineInput) (any, error) {
			q := url.Values{}
			set(q, "q", in.Query)
			for _, a := range in.Artifacts {
				q.Add("artifact", a)
			}
			for _, id := range in.CollectionIDs {
				q.Add("collection_id", strconv.FormatInt(id, 10))
			}
			set(q, "from", in.From)
			set(q, "to", in.To)
			q.Set("dated", "1")
			if in.Descending {
				q.Set("order", "desc")
			}
			q.Set("limit", strconv.Itoa(clamp(in.Limit, 100, 1000)))
			q.Set("offset", strconv.Itoa(max(in.Offset, 0)))
			var out struct {
				Total       int64            `json:"total"`
				TotalCapped bool             `json:"total_capped"`
				Items       []map[string]any `json:"items"`
			}
			if err := t.c.JSON(ctx, "GET", fmt.Sprintf("/cases/%d/timeline", in.CaseID), q, nil, &out); err != nil {
				return nil, err
			}
			if !in.IncludeData {
				for _, it := range out.Items {
					delete(it, "data")
				}
			}
			return map[string]any{"total": out.Total, "total_is_lower_bound": out.TotalCapped, "offset": in.Offset, "events": out.Items}, nil
		})

	add(s, "stack_values", "Valeurs rares d'un champ d'artefact entre les machines d'un dossier (stacking) : par exemple les services, tâches planifiées ou exécutables présents sur une seule machine. Sans artefact, liste les artefacts du dossier ; sans champ, utilise le champ suggéré.",
		ro("Valeurs rares entre machines"), func(ctx context.Context, in stackInput) (any, error) {
			base := fmt.Sprintf("/cases/%d", in.CaseID)
			if in.Artifact == "" {
				var arts []map[string]any
				if err := t.c.JSON(ctx, "GET", base+"/artifacts", nil, nil, &arts); err != nil {
					return nil, err
				}
				return map[string]any{"artifacts": arts, "hint": "rappeler stack_values avec un artefact"}, nil
			}
			var fl struct {
				Fields []struct {
					Field string   `json:"field"`
					Path  []string `json:"path"`
				} `json:"fields"`
			}
			if err := t.c.JSON(ctx, "GET", base+"/stack/fields", url.Values{"artifact": {in.Artifact}}, nil, &fl); err != nil {
				return nil, err
			}
			var path []string
			var names []string
			for i, f := range fl.Fields {
				names = append(names, f.Field)
				if (in.Field == "" && i == 0) || f.Field == in.Field {
					path = f.Path
				}
			}
			if path == nil {
				return nil, fmt.Errorf("champ %q absent de %s ; champs disponibles : %s", in.Field, in.Artifact, strings.Join(names, ", "))
			}
			q := url.Values{"artifact": {in.Artifact}, "field": path}
			q.Set("max_hosts", strconv.Itoa(max(in.MaxHosts, 1)))
			q.Set("limit", strconv.Itoa(clamp(in.Limit, 100, 1000)))
			if !in.Exact {
				q.Set("normalize", "1")
			}
			set(q, "q", in.Query)
			var out map[string]any
			if err := t.c.JSON(ctx, "GET", base+"/stack", q, nil, &out); err != nil {
				return nil, err
			}
			out["available_fields"] = names
			return out, nil
		})

	add(s, "pivot", "Pour un indicateur (IP, domaine, hash, compte...), indique sur chaque machine du dossier le nombre d'événements et de détections qui le contiennent, avec la première et la dernière apparition. Les types ip/domain/hostname/hash/user respectent les frontières (10.1.2.3 ne trouve pas 10.1.2.30) ; registry cherche la clé quelle que soit la façon d'écrire la ruche (HKLM, HKEY_LOCAL_MACHINE…).",
		ro("Pivot sur un indicateur"), func(ctx context.Context, in pivotInput) (any, error) {
			q := url.Values{}
			q.Set("q", in.Value)
			typ := in.Type
			if typ == "" {
				typ = "auto"
			}
			if typ != "string" {
				q.Set("type", typ)
			}
			var out map[string]any
			if err := t.c.JSON(ctx, "GET", fmt.Sprintf("/cases/%d/search", in.CaseID), q, nil, &out); err != nil {
				return nil, err
			}
			return out, nil
		})

	add(s, "triage_findings", "Qualifie des détections (statut, commentaire) : une sélection par identifiants, ou toutes les détections d'une règle sur une collecte ou un dossier. Le tri survit aux relances d'analyse.",
		write("Qualifier des détections", true), func(ctx context.Context, in triageInput) (any, error) {
			body := map[string]any{}
			if in.Status != "" {
				body["status"] = in.Status
			}
			if in.Note != nil {
				body["note"] = *in.Note
			}
			if in.CaseID <= 0 && in.CollectionID <= 0 {
				return nil, fmt.Errorf("indiquer case_id ou collection_id")
			}
			switch {
			case len(in.FindingIDs) > 0:
				body["finding_ids"], body["case_id"], body["collection_id"] = in.FindingIDs, in.CaseID, in.CollectionID
			case in.RuleTitle != "":
				body["rule"] = map[string]any{"engine": in.Engine, "rule_title": in.RuleTitle, "case_id": in.CaseID, "collection_id": in.CollectionID}
			default:
				return nil, fmt.Errorf("indiquer finding_ids ou rule_title")
			}
			var out map[string]any
			if err := t.c.JSON(ctx, "POST", "/findings/triage", nil, body, &out); err != nil {
				return nil, err
			}
			return out, nil
		})

	add(s, "list_iocs", "Indicateurs de compromission enregistrés, avec le nombre de correspondances trouvées et de machines touchées.",
		ro("Lister les IOC"), func(ctx context.Context, in listIOCsInput) (any, error) {
			q := url.Values{}
			if in.CaseID > 0 {
				q.Set("case_id", strconv.FormatInt(in.CaseID, 10))
			}
			return t.list(ctx, "/iocs", q, "iocs", nil)
		})

	add(s, "export_iocs", "Exporte les IOC du dossier (et les IOC globaux qui y ont été retrouvés) en événement MISP ou en bundle STIX 2.1, avec marquage TLP. Seuls les indicateurs sortent : ni machines, ni événements, ni comptes utilisateurs. Pour importer un document MISP ou STIX reçu, le passer tel quel en unique valeur de add_iocs.",
		ro("Exporter les IOC (MISP/STIX)"), func(ctx context.Context, in exportIOCsInput) (any, error) {
			q := url.Values{"format": {in.Format}}
			if in.TLP != "" {
				q.Set("tlp", in.TLP)
			}
			if in.Seen {
				q.Set("scope", "seen")
			}
			doc, err := t.c.Text(ctx, fmt.Sprintf("/cases/%d/export", in.CaseID), q, 8<<20)
			if err != nil {
				return nil, err
			}
			return map[string]any{"case_id": in.CaseID, "format": in.Format, "document": json.RawMessage(doc)}, nil
		})

	add(s, "add_iocs", "Ajoute des IOC à un dossier. Ils sont aussitôt cherchés dans toutes ses collectes, puis dans chaque nouvelle collecte ; les correspondances deviennent des détections du moteur « ioc » (suivre avec wait_for_collection puis list_case_findings engine=ioc).",
		write("Ajouter des IOC", true), func(ctx context.Context, in addIOCsInput) (any, error) {
			text := ""
			for _, v := range in.Values {
				text += v + "\n"
			}
			var out map[string]any
			if err := t.c.JSON(ctx, "POST", "/iocs/import", nil, map[string]any{"case_id": in.CaseID, "text": text,
				"severity": in.Severity, "source": in.Source}, &out); err != nil {
				return nil, err
			}
			return out, nil
		})
}
