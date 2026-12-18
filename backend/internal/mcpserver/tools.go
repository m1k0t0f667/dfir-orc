package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Version of the MCP server (reported to clients).
const Version = "0.1.0"

type Options struct {
	// DownloadDir is the only directory files are written to.
	DownloadDir string
}

const instructions = `DFIR Lab : plateforme de collecte et d'analyse forensique (collecteurs Velociraptor / DFIR-ORC, analyses Hayabusa, Chainsaw, YARA, logs web Sigma, timeline).
Flux habituel : list_cases / create_case -> upload_collection (fichier local) -> wait_for_collection -> findings_summary puis list_findings -> search_timeline pour le contexte.
Enquête multi-machines : case_findings_summary, search_case_timeline et pivot travaillent sur toutes les collectes d'un dossier ; add_iocs chasse des indicateurs partout (liste, événement MISP ou bundle STIX) et export_iocs les exporte pour MISP ou STIX ; triage_findings qualifie les détections (les listes masquent par défaut faux positifs et règles supprimées). case_report produit le rapport d'incident à partir des détections confirmées. stack_values fait ressortir ce qui n'existe que sur une ou deux machines.
Les horodatages sont en UTC. Les analyses se lancent automatiquement à l'import ; analyze_collection sert à les relancer (par exemple après mise à jour des règles : champ "outdated" de get_collection).
Aucune suppression n'est possible via ce serveur.`

// New builds the MCP server with every DFIR Lab tool.
func New(c *Client, opt Options) *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: "dfirlab", Title: "DFIR Lab", Version: Version},
		&mcp.ServerOptions{Instructions: instructions})
	t := &tools{c: c, opt: opt}
	t.register(s)
	return s
}

type tools struct {
	c   *Client
	opt Options
}

func ro(title string) *mcp.ToolAnnotations {
	return &mcp.ToolAnnotations{Title: title, ReadOnlyHint: true, OpenWorldHint: ptr(false)}
}

func write(title string, idempotent bool) *mcp.ToolAnnotations {
	return &mcp.ToolAnnotations{Title: title, DestructiveHint: ptr(false), IdempotentHint: idempotent, OpenWorldHint: ptr(false)}
}

func ptr[T any](v T) *T { return &v }

// add registers a tool whose handler only returns structured output.
func add[In any](s *mcp.Server, name, desc string, ann *mcp.ToolAnnotations, fn func(context.Context, In) (any, error)) {
	mcp.AddTool(s, &mcp.Tool{Name: name, Description: desc, Annotations: ann},
		func(ctx context.Context, _ *mcp.CallToolRequest, in In) (*mcp.CallToolResult, any, error) {
			out, err := fn(ctx, in)
			if err != nil {
				return nil, nil, err
			}
			return nil, out, nil
		})
}

// ------------------------------------------------------------------ inputs

type noInput struct{}

type idInput struct {
	ID int64 `json:"id" jsonschema:"identifiant numérique"`
}

type createCaseInput struct {
	Name        string `json:"name" jsonschema:"nom du dossier, par exemple CMNSMS"`
	Description string `json:"description,omitempty" jsonschema:"description libre"`
}

type listCollectionsInput struct {
	CaseID int64 `json:"case_id,omitempty" jsonschema:"ne lister que les collectes de ce dossier"`
}

type uploadInput struct {
	Path     string `json:"path" jsonschema:"chemin local du fichier à importer (zip Velociraptor, archives ORC_*.7z, zip d'EVTX)"`
	CaseID   int64  `json:"case_id" jsonschema:"dossier auquel la collecte appartient (obligatoire, voir list_cases / create_case)"`
	Name     string `json:"name,omitempty" jsonschema:"nom affiché (par défaut le nom du fichier)"`
	Hostname string `json:"hostname,omitempty" jsonschema:"machine, si elle n'est pas détectée automatiquement"`
	Password string `json:"password,omitempty" jsonschema:"mot de passe si l'archive est chiffrée par mot de passe (inutile pour une collecte scellée par certificat)"`
}

type updateCollectionInput struct {
	ID       int64  `json:"id" jsonschema:"identifiant de la collecte"`
	CaseID   *int64 `json:"case_id,omitempty" jsonschema:"déplacer vers ce dossier (en arrière-plan, la collecte passe à l'état moving)"`
	Name     string `json:"name,omitempty" jsonschema:"nouveau nom"`
	Hostname string `json:"hostname,omitempty" jsonschema:"nouveau nom de machine"`
}

type analyzeInput struct {
	ID       int64    `json:"id" jsonschema:"identifiant de la collecte"`
	Engines  []string `json:"engines,omitempty" jsonschema:"moteurs : timeline, hayabusa, chainsaw, yara, weblogs, linuxlogs, memory, processes, ioc (vide = tous sauf ioc, qui suit automatiquement les autres)"`
	Reingest bool     `json:"reingest,omitempty" jsonschema:"ré-extraire l'archive puis relancer toutes les analyses"`
}

type waitInput struct {
	ID             int64 `json:"id" jsonschema:"identifiant de la collecte"`
	TimeoutSeconds int   `json:"timeout_seconds,omitempty" jsonschema:"attente maximale en secondes (défaut 600, maximum 1800)"`
}

type findingsInput struct {
	ID          int64    `json:"id" jsonschema:"identifiant de la collecte"`
	Severity    []string `json:"severity,omitempty" jsonschema:"filtrer : critical, high, medium, low, informational"`
	Engine      string   `json:"engine,omitempty" jsonschema:"filtrer par moteur : hayabusa, chainsaw, yara, weblogs, linuxlogs, memory, processes, ioc"`
	Status      []string `json:"status,omitempty" jsonschema:"statuts de tri : new, in_progress, true_positive, false_positive, benign, suppressed, ou all (défaut : ouvertes)"`
	Query       string   `json:"query,omitempty" jsonschema:"recherche texte (règle, cible, contenu)"`
	Rule        string   `json:"rule,omitempty" jsonschema:"titre exact de règle"`
	From        string   `json:"from,omitempty" jsonschema:"début (RFC 3339, UTC)"`
	To          string   `json:"to,omitempty" jsonschema:"fin (RFC 3339, UTC)"`
	SortByTime  bool     `json:"sort_by_time,omitempty" jsonschema:"trier chronologiquement au lieu de par sévérité"`
	Limit       int      `json:"limit,omitempty" jsonschema:"nombre de résultats (défaut 50, maximum 500)"`
	Offset      int      `json:"offset,omitempty" jsonschema:"pagination"`
	IncludeData bool     `json:"include_data,omitempty" jsonschema:"inclure le détail brut de chaque détection (volumineux)"`
}

type timelineInput struct {
	ID          int64    `json:"id" jsonschema:"identifiant de la collecte"`
	Query       string   `json:"query,omitempty" jsonschema:"texte recherché dans le message de l'événement"`
	Artifacts   []string `json:"artifacts,omitempty" jsonschema:"limiter à ces artefacts (voir list_artifacts)"`
	From        string   `json:"from,omitempty" jsonschema:"début (RFC 3339, UTC)"`
	To          string   `json:"to,omitempty" jsonschema:"fin (RFC 3339, UTC)"`
	DatedOnly   bool     `json:"dated_only,omitempty" jsonschema:"ignorer les événements sans horodatage"`
	Descending  bool     `json:"descending,omitempty" jsonschema:"plus récents d'abord"`
	Limit       int      `json:"limit,omitempty" jsonschema:"nombre d'événements (défaut 100, maximum 1000)"`
	Offset      int      `json:"offset,omitempty" jsonschema:"pagination"`
	IncludeData bool     `json:"include_data,omitempty" jsonschema:"inclure les champs complets de chaque événement (volumineux)"`
}

type filesInput struct {
	ID   int64  `json:"id" jsonschema:"identifiant de la collecte"`
	Path string `json:"path,omitempty" jsonschema:"dossier à lister, relatif à la racine de la collecte"`
}

type downloadFileInput struct {
	ID   int64  `json:"id" jsonschema:"identifiant de la collecte"`
	Path string `json:"path" jsonschema:"fichier à télécharger, relatif à la racine de la collecte"`
}

type buildCollectorInput struct {
	ProfileID  int64  `json:"profile_id,omitempty" jsonschema:"profil de collecte Velociraptor (voir list_profiles)"`
	UACProfile string `json:"uac_profile,omitempty" jsonschema:"à la place d'un profil : collecteur UAC (Linux, macOS, ESXi, AIX, Solaris, BSD) avec ce profil UAC, par exemple ir_triage ou full"`
	UACMemory  bool   `json:"uac_memory,omitempty" jsonschema:"collecteur UAC : capturer aussi la mémoire vive avec AVML (Linux x86_64), analysée par Volatility à l'import"`
	OS         string `json:"os,omitempty" jsonschema:"cible : windows, linux ou darwin (défaut : celle du profil)"`
	Arch       string `json:"arch,omitempty" jsonschema:"amd64 ou arm64 (défaut : celle du profil)"`
	Name       string `json:"name,omitempty" jsonschema:"nom du collecteur (défaut : nom du profil)"`
	CaseID     int64  `json:"case_id" jsonschema:"dossier auquel le collecteur appartient (obligatoire)"`
	Wait       bool   `json:"wait,omitempty" jsonschema:"attendre la fin de la génération (jusqu'à 10 minutes)"`
}

// ------------------------------------------------------------------ tools

func (t *tools) register(s *mcp.Server) {
	t.registerInvestigation(s)
	add(s, "dashboard", "Vue d'ensemble : dossiers ouverts, collectes, détections par sévérité, état des sources de règles.",
		ro("Tableau de bord"), func(ctx context.Context, _ noInput) (any, error) {
			var out any
			return out, t.c.JSON(ctx, "GET", "/dashboard", nil, nil, &out)
		})

	add(s, "list_cases", "Liste les dossiers (cases) avec leurs nombres de collectes et de détections critiques/élevées.",
		ro("Lister les dossiers"), func(ctx context.Context, _ noInput) (any, error) {
			return t.list(ctx, "/cases", nil, "cases", nil)
		})

	add(s, "create_case", "Crée un dossier d'investigation.", write("Créer un dossier", false),
		func(ctx context.Context, in createCaseInput) (any, error) {
			if strings.TrimSpace(in.Name) == "" {
				return nil, errors.New("name est requis")
			}
			var out any
			return out, t.c.JSON(ctx, "POST", "/cases", nil, in, &out)
		})

	add(s, "list_collections", "Liste les collectes importées (état, machine, format, détections par sévérité, analyses en cours).",
		ro("Lister les collectes"), func(ctx context.Context, in listCollectionsInput) (any, error) {
			q := url.Values{}
			if in.CaseID > 0 {
				q.Set("case_id", strconv.FormatInt(in.CaseID, 10))
			}
			return t.list(ctx, "/collections", q, "collections", nil)
		})

	add(s, "get_collection", "Détail d'une collecte : état, métadonnées, dernière exécution de chaque moteur (versions de règles, statistiques, erreurs) et moteurs dont les règles ont changé depuis (outdated).",
		ro("Détail d'une collecte"), func(ctx context.Context, in idInput) (any, error) {
			var out any
			return out, t.c.JSON(ctx, "GET", fmt.Sprintf("/collections/%d", in.ID), nil, nil, &out)
		})

	add(s, "upload_collection", "Importe un fichier local dans DFIR Lab. Extraction, déchiffrement (certificat ou mot de passe) et analyses démarrent automatiquement ; utiliser ensuite wait_for_collection.",
		write("Importer une collecte", false), func(ctx context.Context, in uploadInput) (any, error) {
			if in.Path == "" {
				return nil, errors.New("path est requis")
			}
			if in.CaseID <= 0 {
				return nil, errors.New("case_id est requis : toute collecte appartient à un dossier")
			}
			fields := map[string]string{"name": in.Name, "hostname": in.Hostname, "password": in.Password,
				"case_id": strconv.FormatInt(in.CaseID, 10)}
			var out map[string]any
			if err := t.c.Upload(ctx, in.Path, fields, &out); err != nil {
				return nil, err
			}
			delete(out, "meta")
			return out, nil
		})

	add(s, "update_collection", "Renomme une collecte, change sa machine ou la déplace vers un autre dossier.",
		write("Modifier une collecte", true), func(ctx context.Context, in updateCollectionInput) (any, error) {
			body := map[string]any{}
			if in.CaseID != nil {
				body["case_id"] = *in.CaseID
			}
			if in.Name != "" {
				body["name"] = in.Name
			}
			if in.Hostname != "" {
				body["hostname"] = in.Hostname
			}
			if len(body) == 0 {
				return nil, errors.New("rien à modifier")
			}
			var out map[string]any
			if err := t.c.JSON(ctx, "PATCH", fmt.Sprintf("/collections/%d", in.ID), nil, body, &out); err != nil {
				return nil, err
			}
			return summarizeCollection(out), nil
		})

	add(s, "analyze_collection", "Relance des moteurs d'analyse sur une collecte prête (ou ré-extrait l'archive avec reingest). Les analyses tournent en arrière-plan : suivre avec wait_for_collection.",
		write("Lancer une analyse", true), func(ctx context.Context, in analyzeInput) (any, error) {
			body := map[string]any{"engines": in.Engines, "reingest": in.Reingest}
			var out any
			if err := t.c.JSON(ctx, "POST", fmt.Sprintf("/collections/%d/analyze", in.ID), nil, body, &out); err != nil {
				return nil, err
			}
			return map[string]any{"accepted": true, "result": out}, nil
		})

	add(s, "wait_for_collection", "Attend qu'une collecte soit extraite et que toutes ses analyses soient terminées, puis renvoie son état et le résultat de chaque moteur.",
		ro("Attendre la fin des analyses"), func(ctx context.Context, in waitInput) (any, error) {
			timeout := time.Duration(in.TimeoutSeconds) * time.Second
			if timeout <= 0 {
				timeout = 10 * time.Minute
			}
			if timeout > 30*time.Minute {
				timeout = 30 * time.Minute
			}
			deadline := time.Now().Add(timeout)
			for {
				var c map[string]any
				if err := t.c.JSON(ctx, "GET", fmt.Sprintf("/collections/%d", in.ID), nil, nil, &c); err != nil {
					return nil, err
				}
				status, _ := c["status"].(string)
				active, _ := c["active_runs"].(float64)
				done := (status == "ready" && active == 0) || status == "failed"
				if done || time.Now().After(deadline) {
					out := summarizeCollection(c)
					out["finished"] = done
					return out, nil
				}
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-time.After(pollInterval):
				}
			}
		})

	add(s, "collection_report", "Bilan de collecte : pour chaque commande ou artefact du collecteur (DFIR-ORC, UAC, Velociraptor), collecté, introuvable, en échec ou interrompu, avec code de sortie et règles de recherche GetThis sans correspondance. À consulter avant de conclure à l'absence d'une trace.",
		ro("Bilan de collecte"), func(ctx context.Context, in idInput) (any, error) {
			var out any
			return out, t.c.JSON(ctx, "GET", fmt.Sprintf("/collections/%d/report", in.ID), nil, nil, &out)
		})

	add(s, "findings_summary", "Détections d'une collecte regroupées par règle (sévérité, moteur, nombre, première et dernière occurrence). Point de départ recommandé.",
		ro("Synthèse des détections"), func(ctx context.Context, in idInput) (any, error) {
			return t.list(ctx, fmt.Sprintf("/collections/%d/findings/summary", in.ID), nil, "rules", nil)
		})

	add(s, "list_findings", "Liste les détections d'une collecte avec filtres (sévérité, moteur, texte, règle, période).",
		ro("Lister les détections"), func(ctx context.Context, in findingsInput) (any, error) {
			q := url.Values{}
			for _, s := range in.Severity {
				q.Add("severity", s)
			}
			for _, v := range in.Status {
				q.Add("status", v)
			}
			set(q, "engine", in.Engine)
			set(q, "q", in.Query)
			set(q, "rule", in.Rule)
			set(q, "from", in.From)
			set(q, "to", in.To)
			if in.SortByTime {
				q.Set("sort", "time")
			}
			q.Set("limit", strconv.Itoa(clamp(in.Limit, 50, 500)))
			q.Set("offset", strconv.Itoa(max(in.Offset, 0)))
			var out struct {
				Total int64            `json:"total"`
				Items []map[string]any `json:"items"`
			}
			if err := t.c.JSON(ctx, "GET", fmt.Sprintf("/collections/%d/findings", in.ID), q, nil, &out); err != nil {
				return nil, err
			}
			if !in.IncludeData {
				for _, it := range out.Items {
					delete(it, "data")
				}
			}
			return map[string]any{"total": out.Total, "offset": in.Offset, "findings": out.Items}, nil
		})

	add(s, "list_artifacts", "Artefacts présents dans la timeline d'une collecte (nombre d'événements, période couverte).",
		ro("Artefacts de la timeline"), func(ctx context.Context, in idInput) (any, error) {
			return t.list(ctx, fmt.Sprintf("/collections/%d/artifacts", in.ID), nil, "artifacts", nil)
		})

	add(s, "search_timeline", "Recherche dans la timeline d'une collecte (résultats d'artefacts, journaux web...), triée par date.",
		ro("Rechercher dans la timeline"), func(ctx context.Context, in timelineInput) (any, error) {
			q := url.Values{}
			set(q, "q", in.Query)
			for _, a := range in.Artifacts {
				q.Add("artifact", a)
			}
			set(q, "from", in.From)
			set(q, "to", in.To)
			if in.DatedOnly {
				q.Set("dated", "1")
			}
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
			if err := t.c.JSON(ctx, "GET", fmt.Sprintf("/collections/%d/timeline", in.ID), q, nil, &out); err != nil {
				return nil, err
			}
			if !in.IncludeData {
				for _, it := range out.Items {
					delete(it, "data")
				}
			}
			return map[string]any{"total": out.Total, "total_is_lower_bound": out.TotalCapped, "offset": in.Offset, "events": out.Items}, nil
		})

	add(s, "list_files", "Liste un dossier des fichiers extraits d'une collecte.",
		ro("Parcourir les fichiers"), func(ctx context.Context, in filesInput) (any, error) {
			q := url.Values{}
			set(q, "path", in.Path)
			return t.list(ctx, fmt.Sprintf("/collections/%d/files", in.ID), q, "entries", map[string]any{"path": in.Path})
		})

	add(s, "download_file", "Télécharge un fichier extrait d'une collecte dans le dossier de téléchargement local du serveur MCP.",
		write("Télécharger un fichier", true), func(ctx context.Context, in downloadFileInput) (any, error) {
			if in.Path == "" {
				return nil, errors.New("path est requis")
			}
			dest, err := t.destination(fmt.Sprintf("collection-%d", in.ID), filepath.Base(in.Path))
			if err != nil {
				return nil, err
			}
			q := url.Values{}
			q.Set("path", in.Path)
			n, err := t.c.Download(ctx, fmt.Sprintf("/collections/%d/files/download", in.ID), q, dest)
			if err != nil {
				return nil, err
			}
			return map[string]any{"saved_to": dest, "bytes": n}, nil
		})

	add(s, "list_profiles", "Profils de collecte enregistrés (artefacts, cible par défaut, chiffrement).",
		ro("Profils de collecte"), func(ctx context.Context, _ noInput) (any, error) {
			var out []map[string]any
			if err := t.c.JSON(ctx, "GET", "/collector-profiles", nil, nil, &out); err != nil {
				return nil, err
			}
			var list []map[string]any
			for _, p := range out {
				item := map[string]any{"id": p["id"], "name": p["name"], "description": p["description"], "tool": p["tool"]}
				if opts, ok := p["options"].(map[string]any); ok {
					if v, ok := opts["velociraptor"].(map[string]any); ok {
						item["os"], item["arch"] = v["os"], v["arch"]
						if arts, ok := v["artifacts"].([]any); ok {
							item["artifacts"] = len(arts)
						}
						item["sealed_by_certificate"] = v["encryption_key_id"] != nil
					}
				}
				list = append(list, item)
			}
			return map[string]any{"profiles": list}, nil
		})

	add(s, "list_collectors", "Collecteurs générés (outil, cible, état, taille, SHA-256, outils mis à jour depuis).",
		ro("Lister les collecteurs"), func(ctx context.Context, _ noInput) (any, error) {
			var out []map[string]any
			if err := t.c.JSON(ctx, "GET", "/collectors", nil, nil, &out); err != nil {
				return nil, err
			}
			for _, c := range out {
				delete(c, "options")
				delete(c, "log")
			}
			return map[string]any{"collectors": out}, nil
		})

	add(s, "build_collector", "Génère un collecteur à partir d'un profil, pour la cible demandée (windows/linux/darwin, amd64/arm64), ou un collecteur UAC en shell (uac_profile) pour les Unix où Velociraptor ne tourne pas : ESXi, AIX, Solaris, BSD, Linux anciens.",
		write("Générer un collecteur", false), func(ctx context.Context, in buildCollectorInput) (any, error) {
			return t.buildCollector(ctx, in)
		})

	add(s, "download_collector", "Télécharge un collecteur prêt dans le dossier de téléchargement local du serveur MCP.",
		write("Télécharger un collecteur", true), func(ctx context.Context, in idInput) (any, error) {
			var c map[string]any
			if err := t.c.JSON(ctx, "GET", fmt.Sprintf("/collectors/%d", in.ID), nil, nil, &c); err != nil {
				return nil, err
			}
			if c["status"] != "ready" {
				return nil, fmt.Errorf("collecteur non prêt (état : %v)", c["status"])
			}
			name, _ := c["file_name"].(string)
			dest, err := t.destination("collectors", filepath.Base(name))
			if err != nil {
				return nil, err
			}
			n, err := t.c.Download(ctx, fmt.Sprintf("/collectors/%d/download", in.ID), nil, dest)
			if err != nil {
				return nil, err
			}
			return map[string]any{"saved_to": dest, "bytes": n, "sha256": c["sha256"]}, nil
		})

	add(s, "list_sources", "Sources de règles et d'outils (version active, dernière disponible, erreurs de mise à jour).",
		ro("Sources de détection"), func(ctx context.Context, _ noInput) (any, error) {
			var out struct {
				Sources []map[string]any `json:"sources"`
			}
			if err := t.c.JSON(ctx, "GET", "/sources", nil, nil, &out); err != nil {
				return nil, err
			}
			var list []map[string]any
			for _, s := range out.Sources {
				list = append(list, map[string]any{"id": s["id"], "name": s["name"], "category": s["category"], "enabled": s["enabled"],
					"current_version": s["current_version"], "latest_version": s["latest_version"], "update_available": s["update_available"],
					"last_updated_at": s["last_updated_at"], "last_error": s["last_error"]})
			}
			return map[string]any{"sources": list}, nil
		})
}

// list fetches a JSON array and wraps it under key (MCP structured output
// must be an object). The request completes before the result is built.
func (t *tools) list(ctx context.Context, path string, q url.Values, key string, extra map[string]any) (any, error) {
	out := []map[string]any{}
	if err := t.c.JSON(ctx, "GET", path, q, nil, &out); err != nil {
		return nil, err
	}
	res := map[string]any{key: out}
	for k, v := range extra {
		res[k] = v
	}
	return res, nil
}

func (t *tools) buildCollector(ctx context.Context, in buildCollectorInput) (any, error) {
	if in.CaseID <= 0 {
		return nil, errors.New("case_id est requis : tout collecteur appartient à un dossier")
	}
	var body map[string]any
	if in.UACProfile != "" {
		name := in.Name
		if name == "" {
			name = "uac-" + in.UACProfile
		}
		body = map[string]any{"name": name, "tool": "uac", "options": map[string]any{"uac": map[string]any{"profile": in.UACProfile, "memory_dump": in.UACMemory}}}
	} else {
		b, err := t.profileCollector(ctx, in)
		if err != nil {
			return nil, err
		}
		body = b
	}
	body["case_id"] = in.CaseID
	return t.createCollector(ctx, body, in.Wait)
}

// profileCollector prepares a Velociraptor collector from a saved profile.
func (t *tools) profileCollector(ctx context.Context, in buildCollectorInput) (map[string]any, error) {
	if in.ProfileID == 0 {
		return nil, fmt.Errorf("indiquer profile_id ou uac_profile")
	}
	var profiles []map[string]any
	if err := t.c.JSON(ctx, "GET", "/collector-profiles", nil, nil, &profiles); err != nil {
		return nil, err
	}
	var profile map[string]any
	for _, p := range profiles {
		if id, _ := p["id"].(float64); int64(id) == in.ProfileID {
			profile = p
		}
	}
	if profile == nil {
		return nil, fmt.Errorf("profil %d introuvable", in.ProfileID)
	}
	opts, _ := profile["options"].(map[string]any)
	if v, ok := opts["velociraptor"].(map[string]any); ok {
		if in.OS != "" {
			v["os"] = in.OS
		}
		if in.Arch != "" {
			v["arch"] = in.Arch
		}
	}
	name := in.Name
	if name == "" {
		name, _ = profile["name"].(string)
	}
	return map[string]any{"name": name, "tool": profile["tool"], "options": opts}, nil
}

func (t *tools) createCollector(ctx context.Context, body map[string]any, wait bool) (any, error) {
	var created map[string]any
	if err := t.c.JSON(ctx, "POST", "/collectors", nil, body, &created); err != nil {
		return nil, err
	}
	id, _ := created["id"].(float64)
	if wait {
		deadline := time.Now().Add(10 * time.Minute)
		for time.Now().Before(deadline) {
			if err := t.c.JSON(ctx, "GET", fmt.Sprintf("/collectors/%d", int64(id)), nil, nil, &created); err != nil {
				return nil, err
			}
			if st := created["status"]; st == "ready" || st == "failed" {
				break
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(pollInterval):
			}
		}
	}
	delete(created, "options")
	delete(created, "log")
	return created, nil
}

// destination returns a path inside the download directory; file names come
// from the API but are reduced to their base name.
func (t *tools) destination(sub, name string) (string, error) {
	if t.opt.DownloadDir == "" {
		return "", errors.New("téléchargements désactivés (DFIRLAB_MCP_DOWNLOAD_DIR non défini)")
	}
	name = filepath.Base(name)
	if name == "." || name == "/" || name == ".." || name == "" {
		return "", errors.New("nom de fichier invalide")
	}
	dir := filepath.Join(t.opt.DownloadDir, sub)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	return filepath.Join(dir, name), nil
}

func summarizeCollection(c map[string]any) map[string]any {
	out := map[string]any{}
	for _, k := range []string{"id", "name", "status", "error", "format", "hostname", "os", "case_id", "case_name",
		"findings", "events", "active_runs", "outdated", "sha256"} {
		if v, ok := c[k]; ok {
			out[k] = v
		}
	}
	if runs, ok := c["runs"].([]any); ok {
		var rs []map[string]any
		for _, r := range runs {
			if m, ok := r.(map[string]any); ok {
				rs = append(rs, map[string]any{"engine": m["engine"], "status": m["status"], "stats": m["stats"], "error": m["error"]})
			}
		}
		out["runs"] = rs
	}
	if meta, ok := c["meta"].(map[string]any); ok {
		for _, k := range []string{"sealed_with", "skipped_dir_links"} {
			if v, ok := meta[k]; ok {
				out[k] = v
			}
		}
	}
	return out
}

func set(q url.Values, k, v string) {
	if v != "" {
		q.Set(k, v)
	}
}

func clamp(v, def, maxV int) int {
	if v <= 0 {
		return def
	}
	if v > maxV {
		return maxV
	}
	return v
}
