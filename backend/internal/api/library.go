package api

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"gopkg.in/yaml.v3"

	"github.com/hbriffaux/dfir-orc/backend/internal/auth"
	"github.com/hbriffaux/dfir-orc/backend/internal/cases"
	"github.com/hbriffaux/dfir-orc/backend/internal/httpx"
	"github.com/hbriffaux/dfir-orc/backend/internal/jobs"
	"github.com/hbriffaux/dfir-orc/backend/internal/sealing"
	"github.com/hbriffaux/dfir-orc/backend/internal/velo"
)

func dupErr(err error, msg string) error {
	if err != nil && strings.Contains(err.Error(), "duplicate") {
		return httpx.Errorf(http.StatusConflict, msg)
	}
	return err
}

// ------------------------------------------------------- collector profiles

type profile struct {
	ID          int64            `json:"id"`
	Name        string           `json:"name"`
	Description string           `json:"description"`
	Tool        string           `json:"tool"`
	Options     collectorOptions `json:"options"`
	CreatedBy   string           `json:"created_by"`
	UpdatedAt   time.Time        `json:"updated_at"`
}

func (s *Server) listProfiles(w http.ResponseWriter, r *http.Request) error {
	rows, err := s.DB.Query(r.Context(), `SELECT p.id, p.name, p.description, p.tool, p.options, COALESCE(u.username,''), p.updated_at
		FROM collector_profiles p LEFT JOIN users u ON u.id=p.created_by ORDER BY p.name`)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []profile{}
	for rows.Next() {
		var p profile
		if err := rows.Scan(&p.ID, &p.Name, &p.Description, &p.Tool, &p.Options, &p.CreatedBy, &p.UpdatedAt); err != nil {
			return err
		}
		out = append(out, p)
	}
	if !auth.FromContext(r.Context()).Can(auth.PermLibraryWrite) {
		for i := range out {
			if v := out[i].Options.Velociraptor; v != nil && v.Password != "" {
				v.Password = "********"
			}
		}
	}
	httpx.JSON(w, http.StatusOK, out)
	return rows.Err()
}

func (s *Server) decodeProfile(r *http.Request) (*profile, error) {
	var p profile
	if err := httpx.Decode(r, &p); err != nil {
		return nil, err
	}
	if err := validateProfile(&p); err != nil {
		return nil, err
	}
	return &p, nil
}

// validateProfile normalises a profile and checks it is usable.
func validateProfile(p *profile) error {
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" {
		return httpx.Errorf(http.StatusBadRequest, "nom requis")
	}
	switch p.Tool {
	case "velociraptor":
		if p.Options.Velociraptor == nil || len(p.Options.Velociraptor.Artifacts) == 0 {
			return httpx.Errorf(http.StatusBadRequest, "un profil Velociraptor doit contenir des artefacts")
		}
		p.Options.Orc = nil
	case "orc":
		if p.Options.Orc == nil {
			p.Options.Orc = &orcOptions{}
		}
		p.Options.Velociraptor = nil
		if _, err := p.Options.Orc.iisLogs(); err != nil {
			return httpx.Errorf(http.StatusBadRequest, err.Error())
		}
	default:
		return httpx.Errorf(http.StatusBadRequest, "outil inconnu")
	}
	return nil
}

func (s *Server) createProfile(w http.ResponseWriter, r *http.Request) error {
	p, err := s.decodeProfile(r)
	if err != nil {
		return err
	}
	err = s.DB.QueryRow(r.Context(), `INSERT INTO collector_profiles (name, description, tool, options, created_by)
		VALUES ($1,$2,$3,$4,$5) RETURNING id`, p.Name, p.Description, p.Tool, p.Options, auth.FromContext(r.Context()).ID).Scan(&p.ID)
	if err != nil {
		return dupErr(err, "un profil porte déjà ce nom")
	}
	auth.Audit(r.Context(), s.DB, "profile.create", p.Name, nil)
	httpx.JSON(w, http.StatusCreated, p)
	return nil
}

func (s *Server) updateProfile(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		return err
	}
	p, err := s.decodeProfile(r)
	if err != nil {
		return err
	}
	tag, err := s.DB.Exec(r.Context(), `UPDATE collector_profiles SET name=$2, description=$3, tool=$4, options=$5, updated_at=now()
		WHERE id=$1`, id, p.Name, p.Description, p.Tool, p.Options)
	if err != nil {
		return dupErr(err, "un profil porte déjà ce nom")
	}
	if tag.RowsAffected() == 0 {
		return httpx.ErrNotFound
	}
	auth.Audit(r.Context(), s.DB, "profile.update", p.Name, nil)
	p.ID = id
	httpx.JSON(w, http.StatusOK, p)
	return nil
}

func (s *Server) deleteProfile(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		return err
	}
	if _, err := s.DB.Exec(r.Context(), `DELETE FROM collector_profiles WHERE id=$1`, id); err != nil {
		return err
	}
	auth.Audit(r.Context(), s.DB, "profile.delete", "", map[string]any{"id": id})
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// ---------------------------------------------------------- sealing keys

type keyView struct {
	ID            int64      `json:"id"`
	Name          string     `json:"name"`
	Certificate   string     `json:"certificate"`
	Fingerprint   string     `json:"fingerprint"`
	Subject       string     `json:"subject"`
	NotAfter      *time.Time `json:"not_after"`
	HasPrivateKey bool       `json:"has_private_key"`
	CreatedBy     string     `json:"created_by"`
	CreatedAt     time.Time  `json:"created_at"`
	InUse         int        `json:"in_use"`
}

func (s *Server) listKeys(w http.ResponseWriter, r *http.Request) error {
	// The private key itself is never returned by the API.
	rows, err := s.DB.Query(r.Context(), `SELECT k.id, k.name, k.certificate, k.fingerprint, k.subject, k.not_after,
		k.private_key <> '', COALESCE(u.username,''), k.created_at
		FROM encryption_keys k LEFT JOIN users u ON u.id=k.created_by ORDER BY k.name`)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []keyView{}
	for rows.Next() {
		var k keyView
		if err := rows.Scan(&k.ID, &k.Name, &k.Certificate, &k.Fingerprint, &k.Subject, &k.NotAfter, &k.HasPrivateKey,
			&k.CreatedBy, &k.CreatedAt); err != nil {
			return err
		}
		out = append(out, k)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	// Every case counts, even those the user does not belong to.
	used, err := gather(cases.System(r.Context()), s.Cases, "", func(ctx context.Context, c *cases.Case) ([]int64, error) {
		rows, err := c.DB.Query(ctx, `SELECT (options->'velociraptor'->>'encryption_key_id')::bigint FROM collectors
			WHERE options->'velociraptor' ? 'encryption_key_id'`)
		if err != nil {
			return nil, err
		}
		return pgx.CollectRows(rows, pgx.RowTo[int64])
	})
	if err != nil {
		return err
	}
	for i := range out {
		for _, id := range used {
			if id == out[i].ID {
				out[i].InUse++
			}
		}
	}
	httpx.JSON(w, http.StatusOK, out)
	return nil
}

func (s *Server) createKey(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Name        string `json:"name"`
		Certificate string `json:"certificate"`
		PrivateKey  string `json:"private_key"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		return httpx.Errorf(http.StatusBadRequest, "nom requis")
	}
	cert, err := sealing.ParseCertificate(in.Certificate)
	if err != nil {
		return httpx.Errorf(http.StatusBadRequest, err.Error())
	}
	if strings.TrimSpace(in.PrivateKey) != "" {
		priv, err := sealing.ParsePrivateKey(in.PrivateKey)
		if err != nil {
			return httpx.Errorf(http.StatusBadRequest, err.Error())
		}
		if err := sealing.CheckPair(cert, priv); err != nil {
			return httpx.Errorf(http.StatusBadRequest, err.Error())
		}
	}
	var id int64
	err = s.DB.QueryRow(r.Context(), `INSERT INTO encryption_keys (name, certificate, private_key, fingerprint, subject, not_after, created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id`, in.Name, cert.PEM, strings.TrimSpace(in.PrivateKey), cert.Fingerprint,
		cert.Subject, cert.NotAfter, auth.FromContext(r.Context()).ID).Scan(&id)
	if err != nil {
		return dupErr(err, "un certificat porte déjà ce nom")
	}
	auth.Audit(r.Context(), s.DB, "key.create", in.Name, map[string]any{"fingerprint": cert.Fingerprint, "private_key": in.PrivateKey != ""})
	httpx.JSON(w, http.StatusCreated, map[string]any{"id": id, "fingerprint": cert.Fingerprint})
	return nil
}

func (s *Server) setKeyPrivate(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		PrivateKey string `json:"private_key"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	var certPEM string
	if err := s.DB.QueryRow(r.Context(), `SELECT certificate FROM encryption_keys WHERE id=$1`, id).Scan(&certPEM); err != nil {
		return err
	}
	if strings.TrimSpace(in.PrivateKey) != "" {
		cert, err := sealing.ParseCertificate(certPEM)
		if err != nil {
			return err
		}
		priv, err := sealing.ParsePrivateKey(in.PrivateKey)
		if err != nil {
			return httpx.Errorf(http.StatusBadRequest, err.Error())
		}
		if err := sealing.CheckPair(cert, priv); err != nil {
			return httpx.Errorf(http.StatusBadRequest, err.Error())
		}
	}
	if _, err := s.DB.Exec(r.Context(), `UPDATE encryption_keys SET private_key=$2 WHERE id=$1`, id, strings.TrimSpace(in.PrivateKey)); err != nil {
		return err
	}
	auth.Audit(r.Context(), s.DB, "key.private_key", "", map[string]any{"id": id, "set": in.PrivateKey != ""})
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) deleteKey(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		return err
	}
	if _, err := s.DB.Exec(r.Context(), `DELETE FROM encryption_keys WHERE id=$1`, id); err != nil {
		return err
	}
	auth.Audit(r.Context(), s.DB, "key.delete", "", map[string]any{"id": id})
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) certificatePEM(ctx context.Context, id int64) (string, error) {
	var pem string
	err := s.DB.QueryRow(ctx, `SELECT certificate FROM encryption_keys WHERE id=$1`, id).Scan(&pem)
	return pem, err
}

// ------------------------------------------------------ custom artifacts

type customArtifact struct {
	ID         int64     `json:"id"`
	Name       string    `json:"name"`
	Definition string    `json:"definition"`
	Enabled    bool      `json:"enabled"`
	CreatedBy  string    `json:"created_by"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// CustomArtifacts feeds the Velociraptor service.
func (s *Server) CustomArtifacts(ctx context.Context) ([]velo.CustomArtifact, error) {
	rows, err := s.DB.Query(ctx, `SELECT name, definition FROM custom_artifacts WHERE enabled ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []velo.CustomArtifact
	for rows.Next() {
		var a velo.CustomArtifact
		if err := rows.Scan(&a.Name, &a.Definition); err != nil {
			return nil, err
		}
		// Defence in depth: never load a row that could shadow a built-in or
		// server artifact, even if it predates the validation rules.
		var head struct {
			Name string `yaml:"name"`
			Type string `yaml:"type"`
		}
		if yaml.Unmarshal([]byte(a.Definition), &head) != nil || head.Name != a.Name ||
			velo.AllowedCustomArtifact(head.Name, head.Type) != nil {
			slog.Warn("custom artifact ignored", "name", a.Name)
			continue
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Server) listArtifacts(w http.ResponseWriter, r *http.Request) error {
	rows, err := s.DB.Query(r.Context(), `SELECT a.id, a.name, a.definition, a.enabled, COALESCE(u.username,''), a.updated_at
		FROM custom_artifacts a LEFT JOIN users u ON u.id=a.created_by ORDER BY a.name`)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []customArtifact{}
	for rows.Next() {
		var a customArtifact
		if err := rows.Scan(&a.ID, &a.Name, &a.Definition, &a.Enabled, &a.CreatedBy, &a.UpdatedAt); err != nil {
			return err
		}
		out = append(out, a)
	}
	httpx.JSON(w, http.StatusOK, out)
	return rows.Err()
}

func (s *Server) saveArtifact(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Definition string `json:"definition"`
		Enabled    *bool  `json:"enabled"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	name, err := s.Velo.VerifyArtifact(r.Context(), in.Definition)
	if err != nil {
		return httpx.Errorf(http.StatusBadRequest, "artefact invalide : "+err.Error())
	}
	// Tools declared by an artifact are downloaded by the server when a
	// collector is built: restrict them to public HTTPS hosts, and to admins.
	hasTools, err := velo.CheckArtifactTools(r.Context(), in.Definition)
	if err != nil {
		return httpx.Errorf(http.StatusBadRequest, err.Error())
	}
	if hasTools && !auth.FromContext(r.Context()).Can(auth.PermLibraryTools) {
		return httpx.Errorf(http.StatusForbidden, "un artefact qui déclare des outils (tools:) ne peut être enregistré que par un administrateur")
	}
	enabled := in.Enabled == nil || *in.Enabled
	var id int64
	if r.Method == http.MethodPut {
		if id, err = httpx.PathID(r, "id"); err != nil {
			return err
		}
		tag, err := s.DB.Exec(r.Context(), `UPDATE custom_artifacts SET name=$2, definition=$3, enabled=$4, updated_at=now() WHERE id=$1`,
			id, name, in.Definition, enabled)
		if err != nil {
			return dupErr(err, "un artefact porte déjà ce nom")
		}
		if tag.RowsAffected() == 0 {
			return httpx.ErrNotFound
		}
	} else {
		err = s.DB.QueryRow(r.Context(), `INSERT INTO custom_artifacts (name, definition, enabled, created_by) VALUES ($1,$2,$3,$4)
			ON CONFLICT (name) DO UPDATE SET definition=EXCLUDED.definition, enabled=EXCLUDED.enabled, updated_at=now()
			RETURNING id`, name, in.Definition, enabled, auth.FromContext(r.Context()).ID).Scan(&id)
		if err != nil {
			return err
		}
	}
	auth.Audit(r.Context(), s.DB, "artifact.save", name, nil)
	_, _ = s.Q.EnqueueUnique(r.Context(), jobs.KindVeloCatalog, map[string]any{})
	httpx.JSON(w, http.StatusOK, map[string]any{"id": id, "name": name})
	return nil
}

func (s *Server) deleteArtifact(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.PathID(r, "id")
	if err != nil {
		return err
	}
	if _, err := s.DB.Exec(r.Context(), `DELETE FROM custom_artifacts WHERE id=$1`, id); err != nil {
		return err
	}
	auth.Audit(r.Context(), s.DB, "artifact.delete", "", map[string]any{"id": id})
	_, _ = s.Q.EnqueueUnique(r.Context(), jobs.KindVeloCatalog, map[string]any{})
	w.WriteHeader(http.StatusNoContent)
	return nil
}
