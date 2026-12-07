package velo

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/hbriffaux/dfir-orc/backend/internal/execx"
	"github.com/hbriffaux/dfir-orc/backend/internal/sources"
)

// Definition is the YAML source of an artifact.
type Definition struct {
	Name string
	Raw  string
}

// NonBuiltinDefinitions returns the YAML of the given artifacts and of the
// artifacts they depend on, leaving out those compiled into Velociraptor:
// a Velociraptor server already knows them.
func (s *Service) NonBuiltinDefinitions(ctx context.Context, names []string) ([]Definition, error) {
	if len(names) == 0 {
		return nil, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	bin, err := s.reg.Primary(ctx, sources.RoleVelociraptorBin)
	if err != nil {
		return nil, err
	}
	defs, _, err := s.definitions(ctx)
	if err != nil {
		return nil, err
	}
	// Names go through the query environment, never into the VQL text.
	var out bytes.Buffer
	args := append(s.baseArgs(defs), "query", "--format", "jsonl", "--env", "Names="+strings.Join(names, ","),
		"SELECT name, raw, compiled_in FROM artifact_definitions(names=split(string=Names, sep=','), deps=TRUE)")
	if log, err := execx.Run(ctx, execx.Opts{Dir: s.dir, Stdout: &out}, bin.Entry, args...); err != nil {
		return nil, veloError(log, err)
	}
	seen := map[string]bool{}
	var res []Definition
	sc := bufio.NewScanner(&out)
	sc.Buffer(make([]byte, 1<<20), 64<<20)
	for sc.Scan() {
		var row struct {
			Name       string `json:"name"`
			Raw        string `json:"raw"`
			CompiledIn bool   `json:"compiled_in"`
		}
		if json.Unmarshal(sc.Bytes(), &row) != nil || row.Name == "" || row.CompiledIn || seen[row.Name] {
			continue
		}
		seen[row.Name] = true
		res = append(res, Definition{Name: row.Name, Raw: row.Raw})
	}
	sort.Slice(res, func(i, j int) bool { return res[i].Name < res[j].Name })
	return res, sc.Err()
}

var reExportName = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// ExportInfo describes the exported collector, for the README.
type ExportInfo struct {
	Name        string
	Description string
	// CertificateName labels the X.509 certificate when the collection is sealed.
	CertificateName string
	Version         string // Velociraptor version used by DFIR Lab
}

// WriteServerExport writes a ZIP that lets a Velociraptor server reproduce
// the collector: the CLI spec, the non built-in artifacts (also as an
// artifact pack for the GUI), the VQL for a server notebook (offline
// collector or hunt) and a README.
func (s *Service) WriteServerExport(ctx context.Context, req BuildRequest, info ExportInfo, w io.Writer) error {
	if err := req.Normalize(); err != nil {
		return err
	}
	names := make([]string, 0, len(req.Artifacts))
	for _, a := range req.Artifacts {
		names = append(names, a.Name)
	}
	defs, err := s.NonBuiltinDefinitions(ctx, names)
	if err != nil {
		return err
	}
	base := strings.Trim(reExportName.ReplaceAllString(info.Name, "_"), "_")
	if base == "" {
		base = "collector"
	}
	spec, err := yaml.Marshal(req.Spec(base))
	if err != nil {
		return err
	}
	vql, err := ServerVQL(req, base, info.Name)
	if err != nil {
		return err
	}
	var pack bytes.Buffer
	if len(defs) > 0 {
		pz := zip.NewWriter(&pack)
		for _, d := range defs {
			f, err := pz.Create(d.Name + ".yaml")
			if err != nil {
				return err
			}
			if _, err := io.WriteString(f, d.Raw); err != nil {
				return err
			}
		}
		if err := pz.Close(); err != nil {
			return err
		}
	}

	zw := zip.NewWriter(w)
	add := func(name string, data []byte) error {
		f, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: time.Now()})
		if err != nil {
			return err
		}
		_, err = f.Write(data)
		return err
	}
	if err := add("README.md", []byte(exportReadme(req, info, base, defs))); err != nil {
		return err
	}
	if err := add("spec.yaml", spec); err != nil {
		return err
	}
	if err := add("server.vql", []byte(vql)); err != nil {
		return err
	}
	if req.Certificate != "" {
		if err := add("certificate.pem", []byte(req.Certificate)); err != nil {
			return err
		}
	}
	for _, d := range defs {
		if err := add("artifacts/"+d.Name+".yaml", []byte(d.Raw)); err != nil {
			return err
		}
	}
	if len(defs) > 0 {
		if err := add("artifact-pack.zip", pack.Bytes()); err != nil {
			return err
		}
	}
	return zw.Close()
}

// vqlString quotes data as a VQL raw string literal.
func vqlString(data string) (string, error) {
	if data == "" {
		return `""`, nil
	}
	if strings.Contains(data, "'''") || strings.HasSuffix(data, "'") {
		return "", fmt.Errorf("valeur non exportable en VQL (contient ''')")
	}
	return "'''" + data + "'''", nil
}

func vqlJSON(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return vqlString(string(b))
}

func yn(b bool) string {
	if b {
		return `"Y"`
	}
	return `"N"`
}

// ServerVQL returns the notebook VQL that builds the same offline collector
// on a Velociraptor server, and the one that starts an equivalent hunt.
func ServerVQL(req BuildRequest, collectorName, label string) (string, error) {
	osName, _ := specOS(req.OS, req.Arch)
	label = strings.Join(strings.Fields(label), " ")
	names := make([]string, 0, len(req.Artifacts))
	for _, a := range req.Artifacts {
		names = append(names, a.Name)
	}
	params := req.ArtifactParams()
	scheme, encArgs := req.Encryption()
	jNames, err := vqlJSON(names)
	if err != nil {
		return "", err
	}
	jParams, err := vqlJSON(params)
	if err != nil {
		return "", err
	}
	jEnc, err := vqlJSON(encArgs)
	if err != nil {
		return "", err
	}
	desc, err := vqlString(label)
	if err != nil {
		return "", err
	}
	tmpl, err := vqlString(req.FilenameTemplate)
	if err != nil {
		return "", err
	}
	outDir, err := vqlString(req.OutputDirectory)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, `-- %s
-- Généré par DFIR Lab. À coller dans un notebook du serveur Velociraptor
-- (Notebooks > nouveau notebook > cellule VQL). Importer d'abord les
-- artefacts non intégrés (artifact-pack.zip), s'il y en a.

-- 1. Collecteur hors ligne identique (Server.Utils.CreateCollector).
--    Le binaire apparaît dans les « Uploaded Files » du résultat.
SELECT * FROM Artifact.Server.Utils.CreateCollector(
  OS=%q,
  artifacts=%s,
  parameters=%s,
  target="ZIP",
  encryption_scheme=%q,
  encryption_args=%s,
  opt_verbose="Y", opt_banner="Y", opt_prompt="N", opt_admin="Y", opt_tempdir="",
  opt_level=%d, opt_concurrency=%d, opt_format=%q,
  opt_output_directory=%s, opt_filename_template=%s,
  opt_collector_filename=%q,
  opt_cpu_limit=%d, opt_progress_timeout=%d, opt_timeout=%d,
  opt_delete_at_exit=%s)

-- 2. Hunt équivalente sur les clients connectés (les résultats arrivent sur
--    le serveur : pas de chiffrement d'archive). Décommenter pour l'utiliser ;
--    l'acquisition mémoire en hunt est lourde, à cibler (label, OS).
-- SELECT hunt(description=%s,
--             artifacts=parse_json_array(data=%s),
--             spec=parse_json(data=%s),
--             expires=now() + 7 * 86400) AS Hunt
-- FROM scope()
`, label, osName, jNames, jParams, scheme, jEnc,
		req.Level, req.Concurrency, req.Format, outDir, tmpl, collectorName,
		req.CPULimit, req.ProgressTimeout, req.Timeout, yn(false),
		desc, jNames, jParams)
	return b.String(), nil
}

func exportReadme(req BuildRequest, info ExportInfo, base string, defs []Definition) string {
	osName, _ := specOS(req.OS, req.Arch)
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", info.Name)
	if info.Description != "" {
		fmt.Fprintf(&b, "%s\n\n", info.Description)
	}
	fmt.Fprintf(&b, "Export DFIR Lab du %s — Velociraptor %s — cible %s/%s (`%s`), %d artefacts.\n\n",
		time.Now().UTC().Format("2006-01-02 15:04 UTC"), info.Version, req.OS, req.Arch, osName, len(req.Artifacts))
	scheme, _ := req.Encryption()
	switch scheme {
	case "X509":
		fmt.Fprintf(&b, "Chiffrement : X.509 (certificat « %s », `certificate.pem`). Seul le détenteur de la clé privée déchiffre les collectes.\n\n", info.CertificateName)
	case "Password":
		b.WriteString("Chiffrement : mot de passe (présent en clair dans `spec.yaml` et `server.vql` : ne pas diffuser).\n\n")
	default:
		b.WriteString("Chiffrement : aucun.\n\n")
	}
	b.WriteString("## Contenu\n\n")
	b.WriteString("| Fichier | Usage |\n|---|---|\n")
	b.WriteString("| `spec.yaml` | spécification du collecteur hors ligne (CLI `velociraptor collector`) |\n")
	b.WriteString("| `server.vql` | VQL de notebook : même collecteur via `Server.Utils.CreateCollector`, ou hunt équivalente |\n")
	if len(defs) > 0 {
		b.WriteString("| `artifacts/*.yaml` | artefacts non intégrés à Velociraptor (et leurs dépendances) |\n")
		b.WriteString("| `artifact-pack.zip` | les mêmes, à importer d'un bloc dans l'interface |\n")
	}
	if req.Certificate != "" {
		b.WriteString("| `certificate.pem` | certificat public de scellement |\n")
	}
	b.WriteString("\n## Sur un serveur Velociraptor\n\n")
	step := 1
	if len(defs) > 0 {
		fmt.Fprintf(&b, "%d. *View Artifacts* > *Upload Artifact Pack* : `artifact-pack.zip`.\n", step)
		step++
	}
	fmt.Fprintf(&b, "%d. Ouvrir un notebook, coller `server.vql` dans une cellule VQL et l'exécuter : le collecteur est téléchargeable dans le résultat.\n", step)
	fmt.Fprintf(&b, "%d. Pour une hunt sur les clients connectés, décommenter la seconde requête de `server.vql`.\n\n", step+1)
	b.WriteString("## En ligne de commande\n\n```sh\n")
	if len(defs) > 0 {
		fmt.Fprintf(&b, "velociraptor --definitions artifacts/ collector spec.yaml   # produit ./%s\n", base)
	} else {
		fmt.Fprintf(&b, "velociraptor collector spec.yaml   # produit ./%s\n", base)
	}
	b.WriteString("```\n\n## Artefacts\n\n")
	for _, a := range req.Artifacts {
		fmt.Fprintf(&b, "- `%s`", a.Name)
		if len(a.Params) > 0 {
			keys := make([]string, 0, len(a.Params))
			for k := range a.Params {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			fmt.Fprintf(&b, " (paramètres : %s)", strings.Join(keys, ", "))
		}
		b.WriteString("\n")
	}
	return b.String()
}
