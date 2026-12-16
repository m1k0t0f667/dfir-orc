package api

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/cases"
	"github.com/hbriffaux/dfir-orc/backend/internal/httpx"
	"github.com/hbriffaux/dfir-orc/backend/internal/jobs"
	"github.com/hbriffaux/dfir-orc/backend/internal/sealing"
	"github.com/hbriffaux/dfir-orc/backend/internal/velo"
)

// Portable bundle of collector profiles, to move them between DFIR Lab
// instances. Everything a profile references by local id (sealing
// certificate, custom artifacts, YARA rules) travels with it, by value.
// Private keys never leave the instance.
const (
	bundleFormat  = "dfirlab-collector-profiles"
	bundleVersion = 1
)

type profileBundle struct {
	Format          string           `json:"format"`
	Version         int              `json:"version"`
	ExportedAt      time.Time        `json:"exported_at"`
	Velociraptor    string           `json:"velociraptor_version,omitempty"`
	Profiles        []bundleProfile  `json:"profiles"`
	Certificates    []bundleCert     `json:"certificates,omitempty"`
	CustomArtifacts []bundleArtifact `json:"custom_artifacts,omitempty"`
	YaraRules       []bundleYara     `json:"yara_rules,omitempty"`
}

type bundleProfile struct {
	Name        string           `json:"name"`
	Description string           `json:"description"`
	Tool        string           `json:"tool"`
	Options     collectorOptions `json:"options"`
	// Fingerprint of the sealing certificate (replaces encryption_key_id).
	Certificate string `json:"certificate,omitempty"`
	// Names of the library YARA rules (replace yara_rule_ids).
	YaraRules []string `json:"yara_rules,omitempty"`
}

type bundleCert struct {
	Name        string `json:"name"`
	Fingerprint string `json:"fingerprint"`
	Certificate string `json:"certificate"`
}

type bundleArtifact struct {
	Name       string `json:"name"`
	Definition string `json:"definition"`
}

type bundleYara struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Content     string `json:"content"`
}

func queryIDs(r *http.Request) ([]int64, error) {
	var ids []int64
	for _, v := range r.URL.Query()["id"] {
		for _, part := range strings.Split(v, ",") {
			if part = strings.TrimSpace(part); part == "" {
				continue
			}
			id, err := strconv.ParseInt(part, 10, 64)
			if err != nil || id <= 0 {
				return nil, httpx.Errorf(http.StatusBadRequest, "identifiant invalide")
			}
			ids = append(ids, id)
		}
	}
	return ids, nil
}

// exportProfiles returns the selected profiles (?id=1&id=2, all by default)
// as a JSON bundle.
func (s *Server) exportProfiles(w http.ResponseWriter, r *http.Request) error {
	ids, err := queryIDs(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	rows, err := s.DB.Query(ctx, `SELECT name, description, tool, options FROM collector_profiles
		WHERE cardinality($1::bigint[]) = 0 OR id = ANY($1) ORDER BY name`, ids)
	if err != nil {
		return err
	}
	var profiles []profile
	for rows.Next() {
		var p profile
		if err := rows.Scan(&p.Name, &p.Description, &p.Tool, &p.Options); err != nil {
			rows.Close()
			return err
		}
		profiles = append(profiles, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if len(profiles) == 0 {
		return httpx.ErrNotFound
	}
	b, err := s.buildBundle(ctx, profiles)
	if err != nil {
		return err
	}
	name := "dfirlab-profils.json"
	if len(profiles) == 1 {
		name = "dfirlab-profil-" + reSafeName.ReplaceAllString(profiles[0].Name, "_") + ".json"
	}
	auth.Audit(ctx, s.DB, "profile.export", "", map[string]any{"profiles": len(profiles)})
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename=%q`, name))
	httpx.JSON(w, http.StatusOK, b)
	return nil
}

func (s *Server) buildBundle(ctx context.Context, profiles []profile) (*profileBundle, error) {
	b := &profileBundle{Format: bundleFormat, Version: bundleVersion, ExportedAt: time.Now().UTC()}
	if c := s.Velo.Catalog(); c != nil {
		b.Velociraptor = c.VelociraptorVersion
	}
	certs := map[int64]string{} // key id -> fingerprint
	yaraNames := map[int64]string{}
	referenced := map[string]bool{}
	for _, p := range profiles {
		bp := bundleProfile{Name: p.Name, Description: p.Description, Tool: p.Tool, Options: p.Options}
		if v := p.Options.Velociraptor; v != nil {
			cp := *v
			cp.Artifacts = slices.Clone(v.Artifacts)
			for _, a := range cp.Artifacts {
				referenced[a.Name] = true
			}
			if cp.EncryptionKeyID != 0 {
				fp, ok := certs[cp.EncryptionKeyID]
				if !ok {
					var c bundleCert
					err := s.DB.QueryRow(ctx, `SELECT name, fingerprint, certificate FROM encryption_keys WHERE id=$1`,
						cp.EncryptionKeyID).Scan(&c.Name, &c.Fingerprint, &c.Certificate)
					if err != nil {
						return nil, fmt.Errorf("profil « %s » : certificat de scellement introuvable", p.Name)
					}
					fp = c.Fingerprint
					certs[cp.EncryptionKeyID] = fp
					b.Certificates = append(b.Certificates, c)
				}
				bp.Certificate = fp
				cp.EncryptionKeyID = 0
			}
			bp.Options.Velociraptor = &cp
		}
		if o := p.Options.Orc; o != nil {
			cp := *o
			for _, id := range o.YaraRuleIDs {
				name, ok := yaraNames[id]
				if !ok {
					var y bundleYara
					if err := s.DB.QueryRow(ctx, `SELECT name, description, content FROM yara_rules WHERE id=$1`, id).
						Scan(&y.Name, &y.Description, &y.Content); err != nil {
						continue // rule deleted since: the collector build skips it too
					}
					name = y.Name
					yaraNames[id] = name
					b.YaraRules = append(b.YaraRules, y)
				}
				bp.YaraRules = append(bp.YaraRules, name)
			}
			cp.YaraRuleIDs = nil
			bp.Options.Orc = &cp
		}
		b.Profiles = append(b.Profiles, bp)
	}
	// Custom artifacts used by the profiles, and the custom artifacts those
	// refer to (by name in their source), until nothing new is found.
	rows, err := s.DB.Query(ctx, `SELECT name, definition FROM custom_artifacts ORDER BY name`)
	if err != nil {
		return nil, err
	}
	var all []bundleArtifact
	for rows.Next() {
		var a bundleArtifact
		if err := rows.Scan(&a.Name, &a.Definition); err != nil {
			rows.Close()
			return nil, err
		}
		all = append(all, a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	included := map[string]bool{}
	for changed := true; changed; {
		changed = false
		for _, a := range all {
			if included[a.Name] {
				continue
			}
			use := referenced[a.Name]
			for _, inc := range b.CustomArtifacts {
				if strings.Contains(inc.Definition, a.Name) {
					use = true
				}
			}
			if use {
				included[a.Name] = true
				b.CustomArtifacts = append(b.CustomArtifacts, a)
				changed = true
			}
		}
	}
	return b, nil
}

type importReport struct {
	Profiles        []string `json:"profiles"`
	Certificates    []string `json:"certificates"`
	CustomArtifacts []string `json:"custom_artifacts"`
	YaraRules       []string `json:"yara_rules"`
	Warnings        []string `json:"warnings"`
}

// importProfiles creates the profiles of a bundle. Existing objects are
// reused (certificates by fingerprint, artifacts and YARA rules by name);
// a profile whose name is taken is imported under a new name.
func (s *Server) importProfiles(w http.ResponseWriter, r *http.Request) error {
	var b profileBundle
	if err := httpx.Decode(r, &b); err != nil {
		return err
	}
	if b.Format != bundleFormat {
		return httpx.Errorf(http.StatusBadRequest, "fichier non reconnu (export de profils DFIR Lab attendu)")
	}
	if b.Version > bundleVersion {
		return httpx.Errorf(http.StatusBadRequest, fmt.Sprintf("version d'export %d non prise en charge", b.Version))
	}
	if len(b.Profiles) == 0 {
		return httpx.Errorf(http.StatusBadRequest, "aucun profil dans le fichier")
	}
	ctx := r.Context()
	user := auth.FromContext(ctx)
	rep := importReport{Profiles: []string{}, Certificates: []string{}, CustomArtifacts: []string{}, YaraRules: []string{}, Warnings: []string{}}

	// Validate everything before writing anything.
	for i := range b.Profiles {
		bp := &b.Profiles[i]
		p := profile{Name: bp.Name, Description: bp.Description, Tool: bp.Tool, Options: bp.Options}
		if err := validateProfile(&p); err != nil {
			return httpx.Errorf(http.StatusBadRequest, fmt.Sprintf("profil « %s » : %v", bp.Name, err))
		}
		bp.Name, bp.Options = p.Name, p.Options
	}
	type verified struct {
		bundleArtifact
		hasTools bool
	}
	var arts []verified
	for _, a := range b.CustomArtifacts {
		name, err := s.Velo.VerifyArtifact(ctx, a.Definition)
		if err != nil {
			return httpx.Errorf(http.StatusBadRequest, fmt.Sprintf("artefact « %s » invalide : %v", a.Name, err))
		}
		hasTools, err := velo.CheckArtifactTools(ctx, a.Definition)
		if err != nil {
			return httpx.Errorf(http.StatusBadRequest, fmt.Sprintf("artefact « %s » : %v", name, err))
		}
		arts = append(arts, verified{bundleArtifact{Name: name, Definition: a.Definition}, hasTools})
	}
	certs := make([]*sealing.CertInfo, len(b.Certificates))
	for i, c := range b.Certificates {
		info, err := sealing.ParseCertificate(c.Certificate)
		if err != nil {
			return httpx.Errorf(http.StatusBadRequest, fmt.Sprintf("certificat « %s » : %v", c.Name, err))
		}
		certs[i] = info
	}

	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	keyIDs := map[string]int64{}
	for i, c := range b.Certificates {
		// The fingerprint is recomputed: trust the certificate, not the label.
		info := certs[i]
		var id int64
		err := tx.QueryRow(ctx, `SELECT id FROM encryption_keys WHERE fingerprint=$1`, info.Fingerprint).Scan(&id)
		if err == pgx.ErrNoRows {
			name, err := freeName(ctx, tx, "encryption_keys", c.Name)
			if err != nil {
				return err
			}
			if err := tx.QueryRow(ctx, `INSERT INTO encryption_keys (name, certificate, fingerprint, subject, not_after, created_by)
				VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`, name, info.PEM, info.Fingerprint, info.Subject, info.NotAfter, user.ID).Scan(&id); err != nil {
				return err
			}
			rep.Certificates = append(rep.Certificates, name)
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("certificat « %s » importé sans clé privée : ajoutez-la pour déchiffrer les collectes ici", name))
		} else if err != nil {
			return err
		}
		keyIDs[strings.ToLower(c.Fingerprint)] = id
		keyIDs[info.Fingerprint] = id
	}

	artChanged := false
	for _, a := range arts {
		var existing string
		err := tx.QueryRow(ctx, `SELECT definition FROM custom_artifacts WHERE name=$1`, a.Name).Scan(&existing)
		switch {
		case err == pgx.ErrNoRows:
			if a.hasTools && !user.Can(auth.PermLibraryTools) {
				return httpx.Errorf(http.StatusForbidden, fmt.Sprintf("l'artefact « %s » déclare des outils (tools:) : import réservé aux administrateurs", a.Name))
			}
			if _, err := tx.Exec(ctx, `INSERT INTO custom_artifacts (name, definition, enabled, created_by) VALUES ($1,$2,true,$3)`,
				a.Name, a.Definition, user.ID); err != nil {
				return err
			}
			rep.CustomArtifacts = append(rep.CustomArtifacts, a.Name)
			artChanged = true
		case err != nil:
			return err
		case strings.TrimSpace(existing) != strings.TrimSpace(a.Definition):
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("artefact « %s » déjà présent avec une autre définition : la version locale est conservée", a.Name))
		}
	}

	yaraIDs := map[string]int64{}
	for _, y := range b.YaraRules {
		var id int64
		var content string
		err := tx.QueryRow(ctx, `SELECT id, content FROM yara_rules WHERE name=$1`, y.Name).Scan(&id, &content)
		switch {
		case err == pgx.ErrNoRows:
			if err := tx.QueryRow(ctx, `INSERT INTO yara_rules (name, description, content, created_by) VALUES ($1,$2,$3,$4) RETURNING id`,
				y.Name, y.Description, y.Content, user.ID).Scan(&id); err != nil {
				return err
			}
			rep.YaraRules = append(rep.YaraRules, y.Name)
		case err != nil:
			return err
		case strings.TrimSpace(content) != strings.TrimSpace(y.Content):
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("règle YARA « %s » déjà présente avec un autre contenu : la version locale est utilisée", y.Name))
		}
		yaraIDs[y.Name] = id
	}

	for _, bp := range b.Profiles {
		opts := bp.Options
		if v := opts.Velociraptor; v != nil {
			cp := *v
			cp.EncryptionKeyID = 0
			if bp.Certificate != "" {
				id, ok := keyIDs[strings.ToLower(bp.Certificate)]
				if !ok {
					err := tx.QueryRow(ctx, `SELECT id FROM encryption_keys WHERE fingerprint=$1`, strings.ToLower(bp.Certificate)).Scan(&id)
					ok = err == nil
				}
				if ok {
					cp.EncryptionKeyID = id
				} else {
					rep.Warnings = append(rep.Warnings, fmt.Sprintf("profil « %s » : certificat absent, collectes non chiffrées", bp.Name))
				}
			}
			opts.Velociraptor = &cp
		}
		if o := opts.Orc; o != nil {
			cp := *o
			cp.YaraRuleIDs = nil
			for _, n := range bp.YaraRules {
				if id, ok := yaraIDs[n]; ok {
					cp.YaraRuleIDs = append(cp.YaraRuleIDs, id)
				} else {
					rep.Warnings = append(rep.Warnings, fmt.Sprintf("profil « %s » : règle YARA « %s » absente du fichier", bp.Name, n))
				}
			}
			opts.Orc = &cp
		}
		name, err := freeName(ctx, tx, "collector_profiles", bp.Name)
		if err != nil {
			return err
		}
		if name != bp.Name {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("profil « %s » déjà présent : importé sous « %s »", bp.Name, name))
		}
		if _, err := tx.Exec(ctx, `INSERT INTO collector_profiles (name, description, tool, options, created_by) VALUES ($1,$2,$3,$4,$5)`,
			name, bp.Description, bp.Tool, opts, user.ID); err != nil {
			return err
		}
		rep.Profiles = append(rep.Profiles, name)
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	if artChanged {
		_, _ = s.Q.EnqueueUnique(ctx, jobs.KindVeloCatalog, map[string]any{})
	}
	auth.Audit(ctx, s.DB, "profile.import", "", map[string]any{"profiles": rep.Profiles, "certificates": rep.Certificates,
		"artifacts": rep.CustomArtifacts, "yara": rep.YaraRules})
	httpx.JSON(w, http.StatusOK, rep)
	return nil
}

// freeName returns name, or "name (2)", "name (3)"… if it is taken in table.
func freeName(ctx context.Context, tx pgx.Tx, table, name string) (string, error) {
	switch table {
	case "collector_profiles", "encryption_keys":
	default:
		return "", fmt.Errorf("table inattendue %q", table)
	}
	cand := name
	for i := 2; ; i++ {
		var taken bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM `+table+` WHERE name=$1)`, cand).Scan(&taken); err != nil {
			return "", err
		}
		if !taken {
			return cand, nil
		}
		cand = fmt.Sprintf("%s (%d)", name, i)
	}
}

// ------------------------------------------------ Velociraptor server export

func (s *Server) exportProfileVelociraptor(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		return err
	}
	var p profile
	if err := s.DB.QueryRow(r.Context(), `SELECT name, description, tool, options FROM collector_profiles WHERE id=$1`, id).
		Scan(&p.Name, &p.Description, &p.Tool, &p.Options); err != nil {
		if err == pgx.ErrNoRows {
			return httpx.ErrNotFound
		}
		return err
	}
	if err := s.writeVeloExport(w, r, p.Name, p.Description, p.Options.Velociraptor); err != nil {
		return err
	}
	auth.Audit(r.Context(), s.DB, "profile.export_velociraptor", p.Name, map[string]any{"id": id})
	return nil
}

func (s *Server) exportCollectorVelociraptor(w http.ResponseWriter, r *http.Request) error {
	c, id, err := s.pathItem(r, cases.Collector)
	if err != nil {
		return err
	}
	k, err := scanCollector(c, c.DB.QueryRow(r.Context(), collectorSelect+` AND k.id=$1`, id))
	if err != nil {
		return err
	}
	if err := s.writeVeloExport(w, r, k.Name, "", k.Options.Velociraptor); err != nil {
		return err
	}
	s.Cases.Audit(r.Context(), c, "collector.export_velociraptor", k.Name, map[string]any{"id": id})
	return nil
}

func (s *Server) writeVeloExport(w http.ResponseWriter, r *http.Request, name, desc string, v *velo.BuildRequest) error {
	if v == nil {
		return httpx.Errorf(http.StatusBadRequest, "export serveur réservé aux collecteurs Velociraptor (DFIR-ORC et UAC n'ont pas de serveur)")
	}
	ctx := r.Context()
	req := *v
	info := velo.ExportInfo{Name: name, Description: desc}
	if c := s.Velo.Catalog(); c != nil {
		info.Version = c.VelociraptorVersion
	}
	if req.EncryptionKeyID != 0 {
		if err := s.DB.QueryRow(ctx, `SELECT name, certificate FROM encryption_keys WHERE id=$1`, req.EncryptionKeyID).
			Scan(&info.CertificateName, &req.Certificate); err != nil {
			return httpx.Errorf(http.StatusConflict, "certificat de scellement introuvable (supprimé ?)")
		}
	}
	// Build in memory first so that an error is still reported as JSON.
	var buf bytes.Buffer
	if err := s.Velo.WriteServerExport(ctx, req, info, &buf); err != nil {
		return httpx.Errorf(http.StatusBadRequest, err.Error())
	}
	file := "velociraptor-" + reSafeName.ReplaceAllString(name, "_") + ".zip"
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename=%q`, file))
	_, err := w.Write(buf.Bytes())
	return err
}
