package sources

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// KeepVersions is how many installed versions are kept per source.
const KeepVersions = 3

var ErrNotInstalled = errors.New("source not installed")

// ChangeHook is called after the active version of a source changed.
type ChangeHook func(ctx context.Context, src Source)

type Registry struct {
	db      *pgxpool.Pool
	in      *Installer
	root    string
	seedDir string

	mu    sync.Mutex
	locks map[string]*sync.Mutex
	hooks map[string][]ChangeHook // by role; "" = all roles
}

func NewRegistry(db *pgxpool.Pool, in *Installer, root, seedDir string) *Registry {
	return &Registry{db: db, in: in, root: root, seedDir: seedDir,
		locks: map[string]*sync.Mutex{}, hooks: map[string][]ChangeHook{}}
}

// OnChange registers a hook fired when a source with the given role changes
// version ("" for every role).
func (r *Registry) OnChange(role string, h ChangeHook) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.hooks[role] = append(r.hooks[role], h)
}

func (r *Registry) fire(ctx context.Context, src Source) {
	r.mu.Lock()
	hooks := append(append([]ChangeHook{}, r.hooks[src.Role]...), r.hooks[""]...)
	r.mu.Unlock()
	for _, h := range hooks {
		h(ctx, src)
	}
}

func (r *Registry) lock(id string) *sync.Mutex {
	r.mu.Lock()
	defer r.mu.Unlock()
	l, ok := r.locks[id]
	if !ok {
		l = &sync.Mutex{}
		r.locks[id] = l
	}
	return l
}

const sourceCols = `id, name, description, category, role, spec, builtin, enabled, auto_update,
	pinned_version, current_version, latest_version, last_checked_at, last_updated_at, last_error`

func scanSource(row pgx.Row) (Source, error) {
	var s Source
	var spec []byte
	err := row.Scan(&s.ID, &s.Name, &s.Description, &s.Category, &s.Role, &spec, &s.Builtin, &s.Enabled,
		&s.AutoUpdate, &s.PinnedVersion, &s.CurrentVersion, &s.LatestVersion, &s.LastCheckedAt,
		&s.LastUpdatedAt, &s.LastError)
	if err != nil {
		return s, err
	}
	err = json.Unmarshal(spec, &s.Spec)
	return s, err
}

// SeedBuiltins inserts the built-in sources, refreshing their definition but
// preserving user choices (enabled, auto-update, pin).
func (r *Registry) SeedBuiltins(ctx context.Context) error {
	for _, b := range Builtins() {
		spec, _ := json.Marshal(b.Spec)
		_, err := r.db.Exec(ctx, `INSERT INTO sources (id, name, description, category, role, spec, builtin, enabled, auto_update)
			VALUES ($1,$2,$3,$4,$5,$6,true,true,true)
			ON CONFLICT (id) DO UPDATE SET name=EXCLUDED.name, description=EXCLUDED.description,
				category=EXCLUDED.category, role=EXCLUDED.role, spec=EXCLUDED.spec, builtin=true`,
			b.ID, b.Name, b.Description, b.Category, b.Role, spec)
		if err != nil {
			return err
		}
	}
	return nil
}

func (r *Registry) List(ctx context.Context) ([]Source, error) {
	rows, err := r.db.Query(ctx, `SELECT `+sourceCols+` FROM sources ORDER BY category, builtin DESC, name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Source
	for rows.Next() {
		s, err := scanSource(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (r *Registry) Get(ctx context.Context, id string) (Source, error) {
	return scanSource(r.db.QueryRow(ctx, `SELECT `+sourceCols+` FROM sources WHERE id=$1`, id))
}

// Create adds a user-defined source.
func (r *Registry) Create(ctx context.Context, s Source) (Source, error) {
	if err := validate(&s); err != nil {
		return s, err
	}
	spec, _ := json.Marshal(s.Spec)
	_, err := r.db.Exec(ctx, `INSERT INTO sources (id, name, description, category, role, spec, builtin, enabled, auto_update, pinned_version)
		VALUES ($1,$2,$3,$4,$5,$6,false,$7,$8,$9)`,
		s.ID, s.Name, s.Description, s.Category, s.Role, spec, s.Enabled, s.AutoUpdate, s.PinnedVersion)
	if err != nil {
		return s, err
	}
	return r.Get(ctx, s.ID)
}

func validate(s *Source) error {
	s.ID = strings.TrimSpace(strings.ToLower(s.ID))
	if s.ID == "" || safeName(s.ID) != s.ID {
		return fmt.Errorf("identifiant invalide (lettres, chiffres, . _ -)")
	}
	cat, ok := Roles[s.Role]
	if !ok {
		return fmt.Errorf("rôle inconnu %q", s.Role)
	}
	s.Category = cat
	if s.Name == "" {
		s.Name = s.ID
	}
	switch s.Spec.Type {
	case TypeGitHubRelease:
		if s.Spec.Repo == "" || len(s.Spec.Assets) == 0 {
			return fmt.Errorf("repo et assets requis pour une release GitHub")
		}
	case TypeGitHubRepo:
		if s.Spec.Repo == "" {
			return fmt.Errorf("repo requis")
		}
	case TypeHTTP:
		if len(s.Spec.URLs) == 0 {
			return fmt.Errorf("au moins une URL est requise")
		}
		for _, u := range s.Spec.URLs {
			if !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://") {
				return fmt.Errorf("URL invalide %q", u)
			}
		}
	default:
		return fmt.Errorf("type de source inconnu %q", s.Spec.Type)
	}
	if s.Spec.Repo != "" && strings.Count(s.Spec.Repo, "/") != 1 {
		return fmt.Errorf("repo doit être de la forme owner/nom")
	}
	return nil
}

type Patch struct {
	Enabled       *bool   `json:"enabled"`
	AutoUpdate    *bool   `json:"auto_update"`
	PinnedVersion *string `json:"pinned_version"`
}

func (r *Registry) Patch(ctx context.Context, id string, p Patch) (Source, error) {
	before, err := r.Get(ctx, id)
	if err != nil {
		return before, err
	}
	_, err = r.db.Exec(ctx, `UPDATE sources SET
		enabled = COALESCE($2, enabled), auto_update = COALESCE($3, auto_update),
		pinned_version = COALESCE($4, pinned_version) WHERE id=$1`, id, p.Enabled, p.AutoUpdate, p.PinnedVersion)
	if err != nil {
		return before, err
	}
	after, err := r.Get(ctx, id)
	if err == nil && after.Enabled != before.Enabled {
		r.fire(ctx, after) // consumers merge enabled sources only
	}
	return after, err
}

func (r *Registry) Delete(ctx context.Context, id string) error {
	src, err := r.Get(ctx, id)
	if err != nil {
		return err
	}
	if src.Builtin {
		return fmt.Errorf("une source intégrée ne peut pas être supprimée (désactivez-la)")
	}
	if _, err := r.db.Exec(ctx, `DELETE FROM sources WHERE id=$1`, id); err != nil {
		return err
	}
	_ = os.RemoveAll(filepath.Join(r.root, safeName(id)))
	src.Enabled = false
	r.fire(ctx, src)
	return nil
}

// Check queries upstream for the latest version without installing it.
func (r *Registry) Check(ctx context.Context, id string) (Source, error) {
	src, err := r.Get(ctx, id)
	if err != nil {
		return src, err
	}
	latest, err := r.in.Resolve(ctx, src.Spec, "")
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	_, _ = r.db.Exec(ctx, `UPDATE sources SET latest_version = CASE WHEN $2 = '' THEN latest_version ELSE $2 END,
		last_checked_at = now(), last_error = $3 WHERE id=$1`, id, latest, msg)
	if err != nil {
		return src, err
	}
	return r.Get(ctx, id)
}

// Update installs the pinned or latest version if it differs from the active
// one (or if force is set). It returns true when the active version changed.
func (r *Registry) Update(ctx context.Context, id string, force bool) (bool, error) {
	l := r.lock(id)
	l.Lock()
	defer l.Unlock()

	src, err := r.Get(ctx, id)
	if err != nil {
		return false, err
	}
	fail := func(err error) (bool, error) {
		_, _ = r.db.Exec(ctx, `UPDATE sources SET last_error=$2, last_checked_at=now() WHERE id=$1`, id, err.Error())
		return false, err
	}
	target, err := r.in.Resolve(ctx, src.Spec, src.PinnedVersion)
	if err != nil {
		return fail(err)
	}
	if src.PinnedVersion == "" {
		_, _ = r.db.Exec(ctx, `UPDATE sources SET latest_version=$2 WHERE id=$1`, id, target)
	}
	dir := r.versionDir(id, target)
	if target == src.CurrentVersion && !force {
		if _, err := os.Stat(dir); err == nil {
			_, _ = r.db.Exec(ctx, `UPDATE sources SET last_checked_at=now(), last_error='' WHERE id=$1`, id)
			return false, nil
		}
	}
	if err := r.installInto(ctx, src.Spec, target, dir); err != nil {
		return fail(err)
	}
	if err := r.activate(ctx, src, target, dir); err != nil {
		return fail(err)
	}
	return true, nil
}

func (r *Registry) versionDir(id, version string) string {
	return filepath.Join(r.root, safeName(id), safeName(version))
}

func (r *Registry) installInto(ctx context.Context, spec Spec, version, dir string) error {
	tmp := dir + ".tmp-" + fmt.Sprint(time.Now().UnixNano())
	_ = os.RemoveAll(tmp)
	if err := r.in.Install(ctx, spec, version, tmp); err != nil {
		_ = os.RemoveAll(tmp)
		return err
	}
	_ = os.RemoveAll(dir)
	return os.Rename(tmp, dir)
}

func (r *Registry) activate(ctx context.Context, src Source, version, dir string) error {
	_, err := r.db.Exec(ctx, `INSERT INTO source_versions (source_id, version, dir, size) VALUES ($1,$2,$3,$4)
		ON CONFLICT (source_id, version) DO UPDATE SET dir=EXCLUDED.dir, size=EXCLUDED.size, installed_at=now()`,
		src.ID, version, dir, DirSize(dir))
	if err != nil {
		return err
	}
	_, err = r.db.Exec(ctx, `UPDATE sources SET current_version=$2, last_updated_at=now(), last_checked_at=now(),
		last_error='' WHERE id=$1`, src.ID, version)
	if err != nil {
		return err
	}
	r.prune(ctx, src.ID, version)
	src.CurrentVersion = version
	slog.Info("source activated", "source", src.ID, "version", ShortVersion(version))
	r.fire(ctx, src)
	return nil
}

func (r *Registry) prune(ctx context.Context, id, keep string) {
	rows, err := r.db.Query(ctx, `SELECT version, dir FROM source_versions WHERE source_id=$1 AND version<>$2
		ORDER BY installed_at DESC OFFSET $3`, id, keep, KeepVersions-1)
	if err != nil {
		return
	}
	type v struct{ version, dir string }
	var old []v
	for rows.Next() {
		var x v
		if rows.Scan(&x.version, &x.dir) == nil {
			old = append(old, x)
		}
	}
	rows.Close()
	for _, x := range old {
		_ = os.RemoveAll(x.dir)
		_, _ = r.db.Exec(ctx, `DELETE FROM source_versions WHERE source_id=$1 AND version=$2`, id, x.version)
	}
}

type Version struct {
	Version     string    `json:"version"`
	Size        int64     `json:"size"`
	InstalledAt time.Time `json:"installed_at"`
	Current     bool      `json:"current"`
}

func (r *Registry) Versions(ctx context.Context, id string) ([]Version, error) {
	rows, err := r.db.Query(ctx, `SELECT v.version, v.size, v.installed_at, v.version = s.current_version
		FROM source_versions v JOIN sources s ON s.id=v.source_id WHERE v.source_id=$1 ORDER BY v.installed_at DESC`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Version
	for rows.Next() {
		var v Version
		if err := rows.Scan(&v.Version, &v.Size, &v.InstalledAt, &v.Current); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// Activate switches to an already installed version (rollback). The version
// is pinned so the scheduler does not immediately upgrade it again.
func (r *Registry) Activate(ctx context.Context, id, version string) error {
	l := r.lock(id)
	l.Lock()
	defer l.Unlock()
	src, err := r.Get(ctx, id)
	if err != nil {
		return err
	}
	var dir string
	if err := r.db.QueryRow(ctx, `SELECT dir FROM source_versions WHERE source_id=$1 AND version=$2`, id, version).Scan(&dir); err != nil {
		return fmt.Errorf("version %s non installée", version)
	}
	if _, err := os.Stat(dir); err != nil {
		return fmt.Errorf("version %s absente du disque", version)
	}
	if _, err := r.db.Exec(ctx, `UPDATE sources SET pinned_version=$2 WHERE id=$1`, id, version); err != nil {
		return err
	}
	return r.activate(ctx, src, version, dir)
}

// Current returns the installed, active version of one source.
func (r *Registry) Current(ctx context.Context, id string) (Installed, error) {
	src, err := r.Get(ctx, id)
	if err != nil {
		return Installed{}, err
	}
	return r.installed(src)
}

func (r *Registry) installed(src Source) (Installed, error) {
	if src.CurrentVersion == "" {
		return Installed{}, fmt.Errorf("%w: %s", ErrNotInstalled, src.ID)
	}
	dir := r.versionDir(src.ID, src.CurrentVersion)
	if _, err := os.Stat(dir); err != nil {
		return Installed{}, fmt.Errorf("%w: %s (%s manquant)", ErrNotInstalled, src.ID, dir)
	}
	inst := Installed{ID: src.ID, Version: src.CurrentVersion, Dir: dir}
	if b, err := os.ReadFile(filepath.Join(dir, ".entry")); err == nil {
		inst.Entry = filepath.Join(dir, strings.TrimSpace(string(b)))
	}
	return inst, nil
}

// ByRole returns the active installations of every enabled source with the
// given role. Sources not yet installed are skipped.
func (r *Registry) ByRole(ctx context.Context, role string) ([]Installed, error) {
	rows, err := r.db.Query(ctx, `SELECT `+sourceCols+` FROM sources WHERE role=$1 AND enabled ORDER BY builtin DESC, id`, role)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Installed
	for rows.Next() {
		src, err := scanSource(rows)
		if err != nil {
			return nil, err
		}
		if inst, err := r.installed(src); err == nil {
			out = append(out, inst)
		}
	}
	return out, rows.Err()
}

// Primary returns the first enabled, installed source for a role (used for
// single-instance roles such as tool binaries).
func (r *Registry) Primary(ctx context.Context, role string) (Installed, error) {
	all, err := r.ByRole(ctx, role)
	if err != nil {
		return Installed{}, err
	}
	if len(all) == 0 {
		return Installed{}, fmt.Errorf("%w: aucune source active pour %s", ErrNotInstalled, role)
	}
	return all[0], nil
}

// VersionsFor reports the active versions of every enabled source with one
// of the given roles, keyed by source id. Stored with each analysis so the
// UI can tell when results were produced with outdated rules.
func (r *Registry) VersionsFor(ctx context.Context, roles ...string) (map[string]string, error) {
	out := map[string]string{}
	for _, role := range roles {
		all, err := r.ByRole(ctx, role)
		if err != nil {
			return nil, err
		}
		for _, i := range all {
			out[i.ID] = i.Version
		}
	}
	return out, nil
}

// Bootstrap installs sources from the offline seed bundle shipped in the
// image when they have never been installed. Returns the ids still missing.
func (r *Registry) Bootstrap(ctx context.Context) ([]string, error) {
	all, err := r.List(ctx)
	if err != nil {
		return nil, err
	}
	var missing []string
	for _, src := range all {
		if !src.Enabled {
			continue
		}
		if _, err := r.installed(src); err == nil {
			continue
		}
		if err := r.fromSeed(ctx, src); err != nil {
			missing = append(missing, src.ID)
		}
	}
	return missing, nil
}

func (r *Registry) fromSeed(ctx context.Context, src Source) error {
	if r.seedDir == "" {
		return ErrNotInstalled
	}
	b, err := os.ReadFile(filepath.Join(r.seedDir, safeName(src.ID), "VERSION"))
	if err != nil {
		return err
	}
	version := strings.TrimSpace(string(b))
	from := filepath.Join(r.seedDir, safeName(src.ID), safeName(version))
	dir := r.versionDir(src.ID, version)
	_ = os.RemoveAll(dir)
	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
		return err
	}
	if err := os.CopyFS(dir, os.DirFS(from)); err != nil {
		return err
	}
	slog.Info("source installed from seed", "source", src.ID, "version", ShortVersion(version))
	return r.activate(ctx, src, version, dir)
}

// Seed downloads every built-in source into dir (image build time).
func Seed(ctx context.Context, in *Installer, dir string) error {
	for _, b := range Builtins() {
		version, err := in.Resolve(ctx, b.Spec, "")
		if err != nil {
			return fmt.Errorf("%s: %w", b.ID, err)
		}
		dest := filepath.Join(dir, safeName(b.ID), safeName(version))
		_ = os.RemoveAll(dest)
		if err := in.Install(ctx, b.Spec, version, dest); err != nil {
			return fmt.Errorf("%s: %w", b.ID, err)
		}
		if err := os.WriteFile(filepath.Join(dir, safeName(b.ID), "VERSION"), []byte(version), 0o644); err != nil {
			return err
		}
		slog.Info("seeded", "source", b.ID, "version", ShortVersion(version))
	}
	return nil
}

// Installer exposes the underlying downloader (used for on-demand assets
// such as Velociraptor target binaries).
func (r *Registry) Installer() *Installer { return r.in }
