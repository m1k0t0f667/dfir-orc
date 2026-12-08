// Package uac builds UAC (Unix-like Artifacts Collector) collectors (ADR 0017).
//
// UAC is a POSIX shell script with static helper binaries: it runs on Linux,
// macOS, ESXi, AIX, Solaris and the BSDs, including old or minimal systems
// where a Velociraptor binary cannot run. A collector is a tar.gz holding the
// UAC release and a launcher script that applies the chosen options.
package uac

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/hbriffaux/dfir-orc/backend/internal/sources"
)

// Options of a UAC collector.
type Options struct {
	Profile string `json:"profile"`
	// Collect only files modified, accessed or changed in this window (YYYY-MM-DD).
	StartDate string `json:"start_date,omitempty"`
	EndDate   string `json:"end_date,omitempty"`
	// Hash every collected file (-H).
	HashCollected bool `json:"hash_collected,omitempty"`
	// Zip output encrypted with this password (-f zip -P). Needs zip on the target.
	Password string `json:"password,omitempty"`
	// Image physical memory with AVML (Linux x86_64, bundled with UAC).
	MemoryDump bool `json:"memory_dump,omitempty"`
}

// MemoryArtifact is the UAC artifact imaging memory with AVML; its output
// (memory_dump/avml.lime) is analysed by the memory engine on import.
const MemoryArtifact = "memory_dump/avml.yaml"

var (
	reProfile = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
	reDate    = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
)

// Normalize validates the options.
func (o *Options) Normalize() error {
	o.Profile = strings.TrimSpace(o.Profile)
	if o.Profile == "" {
		o.Profile = "ir_triage"
	}
	if !reProfile.MatchString(o.Profile) {
		return fmt.Errorf("profil UAC invalide")
	}
	for _, d := range []*string{&o.StartDate, &o.EndDate} {
		*d = strings.TrimSpace(*d)
		if *d == "" {
			continue
		}
		if !reDate.MatchString(*d) {
			return fmt.Errorf("date invalide (AAAA-MM-JJ) : %s", *d)
		}
		if _, err := time.Parse("2006-01-02", *d); err != nil {
			return fmt.Errorf("date invalide : %s", *d)
		}
	}
	if o.StartDate != "" && o.EndDate != "" && o.EndDate < o.StartDate {
		return fmt.Errorf("la date de fin précède la date de début")
	}
	if strings.ContainsAny(o.Password, "\x00\n\r") {
		return fmt.Errorf("mot de passe invalide")
	}
	return nil
}

// Profile is a UAC collection profile.
type Profile struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Artifacts   int    `json:"artifacts"`
}

// Info is what the collector form needs.
type Info struct {
	Version  string    `json:"version"`
	Profiles []Profile `json:"profiles"`
}

type Service struct {
	reg *sources.Registry
	mu  sync.Mutex
}

func New(reg *sources.Registry) *Service { return &Service{reg: reg} }

// root returns the installed UAC directory (the one holding the uac script).
func (s *Service) root(ctx context.Context) (string, sources.Installed, error) {
	in, err := s.reg.Primary(ctx, sources.RoleUAC)
	if err != nil {
		return "", in, fmt.Errorf("UAC n'est pas installé : %w", err)
	}
	if in.Entry != "" {
		return filepath.Dir(in.Entry), in, nil
	}
	return in.Dir, in, nil
}

// Info lists the profiles of the installed UAC release.
func (s *Service) Info(ctx context.Context) (*Info, error) {
	root, in, err := s.root(ctx)
	if err != nil {
		return nil, err
	}
	profiles, err := ReadProfiles(root)
	if err != nil {
		return nil, err
	}
	return &Info{Version: sources.ShortVersion(in.Version), Profiles: profiles}, nil
}

// ReadProfiles reads profiles/*.yaml of a UAC tree.
func ReadProfiles(root string) ([]Profile, error) {
	paths, err := filepath.Glob(filepath.Join(root, "profiles", "*.yaml"))
	if err != nil {
		return nil, err
	}
	var out []Profile
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		var y struct {
			Name        string   `yaml:"name"`
			Description string   `yaml:"description"`
			Artifacts   []string `yaml:"artifacts"`
		}
		if err := yaml.Unmarshal(b, &y); err != nil {
			continue
		}
		name := strings.TrimSuffix(filepath.Base(p), ".yaml")
		if !reProfile.MatchString(name) {
			continue
		}
		out = append(out, Profile{Name: name, Description: y.Description, Artifacts: len(y.Artifacts)})
	}
	order := map[string]int{"ir_triage": 0, "full": 1, "offline_ir_triage": 2, "offline": 3}
	rank := func(n string) int {
		if r, ok := order[n]; ok {
			return r
		}
		return 10
	}
	sort.Slice(out, func(i, j int) bool {
		if rank(out[i].Name) != rank(out[j].Name) {
			return rank(out[i].Name) < rank(out[j].Name)
		}
		return out[i].Name < out[j].Name
	})
	if len(out) == 0 {
		return nil, fmt.Errorf("aucun profil UAC dans %s", root)
	}
	return out, nil
}

// shellQuote quotes a value for a POSIX shell.
func shellQuote(v string) string { return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'" }

// Launcher returns the collect.sh script of a collector.
func Launcher(o Options, version string) string {
	args := []string{"-p", shellQuote(o.Profile)}
	if o.StartDate != "" {
		args = append(args, "--start-date", o.StartDate)
	}
	if o.EndDate != "" {
		args = append(args, "--end-date", o.EndDate)
	}
	if o.MemoryDump {
		args = append(args, "-a", MemoryArtifact)
	}
	if o.HashCollected {
		args = append(args, "-H")
	}
	if o.Password != "" {
		args = append(args, "-f", "zip", "-P", shellQuote(o.Password))
	}
	return `#!/bin/sh
# Collecteur DFIR Lab : UAC ` + version + `, profil ` + o.Profile + `.
#
# Usage (en root) : sh collect.sh [répertoire de sortie]
# Par défaut, la collecte est écrite dans le répertoire courant. Prévoir de
# la place hors des disques à préserver (clé USB, partage monté).
# Importer ensuite dans DFIR Lab l'archive uac-<machine>-<os>-<date> produite.

here=$(cd "$(dirname "$0")" && pwd) || exit 1
out=${1:-$(pwd)}
mkdir -p "$out" || exit 1
out=$(cd "$out" && pwd) || exit 1

if [ "$(id -u)" != "0" ]; then
  echo "UAC doit être lancé en root (sudo sh collect.sh)." >&2
  exit 1
fi
chmod +x "$here/uac/uac" 2>/dev/null
cd "$here/uac" || exit 1
exec ./uac ` + strings.Join(args, " ") + ` "$out"
`
}

const readme = `Collecteur UAC généré par DFIR Lab
==================================

1. Copier ce dossier sur la machine (Linux, macOS, ESXi, AIX, Solaris, BSD).
2. En root : sh collect.sh /chemin/de/sortie
3. Rapporter l'archive uac-<machine>-<os>-<date>.tar.gz (ou .zip si un mot
   de passe a été défini) et son journal .log, puis l'importer dans DFIR Lab.

UAC : https://github.com/tclahr/uac (licence Apache 2.0).
`

// BuildResult is the generated collector.
type BuildResult struct {
	Path     string
	FileName string
	Versions map[string]string
	Log      string
}

// Build writes <baseName>.tar.gz in outDir.
func (s *Service) Build(ctx context.Context, o Options, outDir, baseName string) (*BuildResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := o.Normalize(); err != nil {
		return nil, err
	}
	root, in, err := s.root(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(filepath.Join(root, "profiles", o.Profile+".yaml")); err != nil {
		return nil, fmt.Errorf("profil UAC « %s » absent de la version installée", o.Profile)
	}
	if o.MemoryDump {
		if _, err := os.Stat(filepath.Join(root, "artifacts", MemoryArtifact)); err != nil {
			return nil, fmt.Errorf("artefact UAC %s absent de la version installée", MemoryArtifact)
		}
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, err
	}
	version := sources.ShortVersion(in.Version)
	name := baseName + ".tar.gz"
	path := filepath.Join(outDir, name)
	n, err := writeBundle(ctx, path, root, baseName, Launcher(o, version))
	if err != nil {
		_ = os.Remove(path)
		return nil, err
	}
	log := fmt.Sprintf("UAC %s, profil %s, %d fichiers\n", version, o.Profile, n)
	return &BuildResult{Path: path, FileName: name, Versions: map[string]string{in.ID: in.Version}, Log: log}, nil
}

// skipDir: development files of the release, useless on the target.
var skipDir = map[string]bool{".github": true, "tests": true, "docs": true}

// writeBundle writes <top>/collect.sh, <top>/LISEZMOI.txt and <top>/uac/…
func writeBundle(ctx context.Context, path, root, top, launcher string) (int, error) {
	f, err := os.Create(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	now := time.Now()
	add := func(name string, mode int64, body string) error {
		if err := tw.WriteHeader(&tar.Header{Name: top + "/" + name, Mode: mode, Size: int64(len(body)), ModTime: now, Typeflag: tar.TypeReg}); err != nil {
			return err
		}
		_, err := io.WriteString(tw, body)
		return err
	}
	if err := tw.WriteHeader(&tar.Header{Name: top + "/", Mode: 0o755, ModTime: now, Typeflag: tar.TypeDir}); err != nil {
		return 0, err
	}
	if err := add("collect.sh", 0o755, launcher); err != nil {
		return 0, err
	}
	if err := add("LISEZMOI.txt", 0o644, readme); err != nil {
		return 0, err
	}
	n := 0
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if rel == "." {
			return nil
		}
		if d.IsDir() && skipDir[rel] {
			return fs.SkipDir
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		name := top + "/uac/" + rel
		switch {
		case d.IsDir():
			return tw.WriteHeader(&tar.Header{Name: name + "/", Mode: 0o755, ModTime: info.ModTime(), Typeflag: tar.TypeDir})
		case !d.Type().IsRegular():
			return nil
		}
		mode := int64(0o644)
		// The installer does not always keep execute bits: the main script,
		// shell helpers and bundled binaries must stay executable.
		if info.Mode()&0o111 != 0 || rel == "uac" || strings.HasPrefix(rel, "bin/") || strings.HasSuffix(rel, ".sh") || strings.HasSuffix(rel, ".pl") {
			mode = 0o755
		}
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: info.Size(), ModTime: info.ModTime(), Typeflag: tar.TypeReg}); err != nil {
			return err
		}
		src, err := os.Open(p)
		if err != nil {
			return err
		}
		_, err = io.Copy(tw, src)
		src.Close()
		n++
		return err
	})
	if err != nil {
		return n, err
	}
	if err := tw.Close(); err != nil {
		return n, err
	}
	if err := gz.Close(); err != nil {
		return n, err
	}
	return n, f.Close()
}
