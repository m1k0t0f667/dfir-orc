// Package velo drives the Velociraptor binary: artifact catalogue and
// offline collector generation.
package velo

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/hbriffaux/dfir-orc/backend/internal/archive"
	"github.com/hbriffaux/dfir-orc/backend/internal/execx"
	"github.com/hbriffaux/dfir-orc/backend/internal/sources"
)

// CustomArtifact is a definition maintained in the platform database.
type CustomArtifact struct {
	Name       string
	Definition string
}

type Service struct {
	// Custom returns the enabled platform-managed artifact definitions.
	Custom func(ctx context.Context) ([]CustomArtifact, error)

	reg  *sources.Registry
	dir  string // working directory (datastore, merged definitions, targets)
	mu   sync.Mutex
	catM sync.RWMutex
	cat  *Catalog
}

func New(reg *sources.Registry, dir string) *Service {
	s := &Service{reg: reg, dir: dir}
	if b, err := os.ReadFile(filepath.Join(dir, "catalog.json")); err == nil {
		var c Catalog
		if json.Unmarshal(b, &c) == nil {
			s.cat = &c
		}
	}
	return s
}

type Param struct {
	Name        string   `json:"name"`
	Default     string   `json:"default"`
	Description string   `json:"description"`
	Type        string   `json:"type"`
	Choices     []string `json:"choices,omitempty"`
}

type Artifact struct {
	Name        string  `json:"name"`
	Description string  `json:"description"`
	OS          string  `json:"os"` // windows | linux | darwin | any
	BuiltIn     bool    `json:"built_in"`
	Params      []Param `json:"params"`
}

type Catalog struct {
	VelociraptorVersion string            `json:"velociraptor_version"`
	Definitions         map[string]string `json:"definitions"` // source id -> version
	UpdatedAt           time.Time         `json:"updated_at"`
	Artifacts           []Artifact        `json:"artifacts"`
}

func (s *Service) Catalog() *Catalog {
	s.catM.RLock()
	defer s.catM.RUnlock()
	return s.cat
}

func artifactOS(name string) string {
	switch {
	case strings.HasPrefix(name, "Windows."):
		return "windows"
	case strings.HasPrefix(name, "Linux."):
		return "linux"
	case strings.HasPrefix(name, "MacOS."):
		return "darwin"
	}
	return "any"
}

// definitions merges every enabled "velociraptor-artifacts" source into one
// directory, since --definitions accepts a single path (searched recursively).
func (s *Service) definitions(ctx context.Context) (string, map[string]string, error) {
	srcs, err := s.reg.ByRole(ctx, sources.RoleVelociraptorArtifacts)
	if err != nil {
		return "", nil, err
	}
	var custom []CustomArtifact
	if s.Custom != nil {
		if custom, err = s.Custom(ctx); err != nil {
			return "", nil, err
		}
	}
	versions := map[string]string{}
	if len(srcs) == 0 && len(custom) == 0 {
		return "", versions, nil
	}
	h := sha256.New()
	for _, src := range srcs {
		versions[src.ID] = src.Version
		fmt.Fprintf(h, "%s=%s\n", src.ID, src.Version)
	}
	if len(custom) > 0 {
		ch := sha256.New()
		for _, c := range custom {
			fmt.Fprintf(ch, "%s\n%s\n", c.Name, c.Definition)
		}
		versions["custom-artifacts"] = hex.EncodeToString(ch.Sum(nil))[:12]
		fmt.Fprintf(h, "custom=%s\n", versions["custom-artifacts"])
	}
	key := hex.EncodeToString(h.Sum(nil))[:16]
	base := filepath.Join(s.dir, "definitions")
	target := filepath.Join(base, key)
	if _, err := os.Stat(target); err == nil {
		return target, versions, nil
	}
	tmp := target + ".tmp"
	_ = os.RemoveAll(tmp)
	for _, src := range srcs {
		dst := filepath.Join(tmp, src.ID)
		err := filepath.WalkDir(src.Dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			ext := strings.ToLower(filepath.Ext(p))
			if ext != ".yaml" && ext != ".yml" {
				return nil
			}
			rel, _ := filepath.Rel(src.Dir, p)
			out := filepath.Join(dst, rel)
			if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
				return err
			}
			if os.Link(p, out) == nil {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			return os.WriteFile(out, b, 0o644)
		})
		if err != nil {
			return "", nil, err
		}
	}
	for i, c := range custom {
		dst := filepath.Join(tmp, "_platform", fmt.Sprintf("%03d_%s.yaml", i, safeFile(c.Name)))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return "", nil, err
		}
		if err := os.WriteFile(dst, []byte(c.Definition), 0o644); err != nil {
			return "", nil, err
		}
	}
	if err := os.MkdirAll(tmp, 0o755); err != nil {
		return "", nil, err
	}
	if err := os.Rename(tmp, target); err != nil {
		return "", nil, err
	}
	// Drop stale merged directories.
	if entries, err := os.ReadDir(base); err == nil {
		for _, e := range entries {
			if e.Name() != key {
				_ = os.RemoveAll(filepath.Join(base, e.Name()))
			}
		}
	}
	return target, versions, nil
}

func safeFile(n string) string {
	b := []byte(n)
	for i, c := range b {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			b[i] = '_'
		}
	}
	return string(b)
}

func (s *Service) baseArgs(defs string) []string {
	args := []string{"--nobanner"}
	if defs != "" {
		args = append(args, "--definitions", defs)
	}
	return args
}

// RefreshCatalog lists every client artifact known to the current binary
// plus the enabled artifact sources.
func (s *Service) RefreshCatalog(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	bin, err := s.reg.Primary(ctx, sources.RoleVelociraptorBin)
	if err != nil {
		return err
	}
	defs, defVersions, err := s.definitions(ctx)
	if err != nil {
		return err
	}
	var out bytes.Buffer
	args := append(s.baseArgs(defs), "query", "--format", "jsonl",
		"SELECT name, description, type, parameters, compiled_in FROM artifact_definitions() WHERE type =~ '^client'")
	if _, err := execx.Run(ctx, execx.Opts{Dir: s.dir, Stdout: &out}, bin.Entry, args...); err != nil {
		return err
	}
	cat := &Catalog{VelociraptorVersion: bin.Version, Definitions: defVersions, UpdatedAt: time.Now().UTC()}
	sc := bufio.NewScanner(&out)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		var row struct {
			Name        string `json:"name"`
			Description string `json:"description"`
			CompiledIn  bool   `json:"compiled_in"`
			Parameters  []struct {
				Name        string   `json:"name"`
				Default     string   `json:"default"`
				Description string   `json:"description"`
				Type        string   `json:"type"`
				Choices     []string `json:"choices"`
			} `json:"parameters"`
		}
		if json.Unmarshal(sc.Bytes(), &row) != nil || row.Name == "" {
			continue
		}
		a := Artifact{Name: row.Name, Description: strings.TrimSpace(row.Description), OS: artifactOS(row.Name), BuiltIn: row.CompiledIn}
		for _, p := range row.Parameters {
			a.Params = append(a.Params, Param{Name: p.Name, Default: p.Default, Description: p.Description, Type: p.Type, Choices: p.Choices})
		}
		cat.Artifacts = append(cat.Artifacts, a)
	}
	if err := sc.Err(); err != nil {
		return err
	}
	sort.Slice(cat.Artifacts, func(i, j int) bool { return cat.Artifacts[i].Name < cat.Artifacts[j].Name })
	b, _ := json.Marshal(cat)
	if err := os.MkdirAll(s.dir, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(s.dir, "catalog.json"), b, 0o644); err != nil {
		return err
	}
	s.catM.Lock()
	s.cat = cat
	s.catM.Unlock()
	slog.Info("velociraptor catalog refreshed", "artifacts", len(cat.Artifacts), "version", bin.Version)
	return nil
}

// Targets supported by the collector builder.
var Targets = []struct{ OS, Arch, Label string }{
	{"windows", "amd64", "Windows x64"},
	{"windows", "arm64", "Windows ARM64"},
	{"linux", "amd64", "Linux x64"},
	{"linux", "arm64", "Linux ARM64"},
	{"darwin", "amd64", "macOS Intel"},
	{"darwin", "arm64", "macOS Apple Silicon"},
}

type ArtifactSel struct {
	Name   string            `json:"name"`
	Params map[string]string `json:"params,omitempty"`
}

type BuildRequest struct {
	OS              string        `json:"os"`
	Arch            string        `json:"arch"`
	Artifacts       []ArtifactSel `json:"artifacts"`
	Format          string        `json:"format"`            // jsonl | csv
	Level           int           `json:"compression_level"` // 0-9
	Concurrency     int           `json:"concurrency"`
	CPULimit        int           `json:"cpu_limit"`
	ProgressTimeout int           `json:"progress_timeout"`
	Timeout         int           `json:"timeout"`
	Password        string        `json:"password,omitempty"`
	// Seal the collection with an X.509 certificate (takes precedence
	// over Password). The certificate PEM is filled in by the API.
	EncryptionKeyID  int64  `json:"encryption_key_id,omitempty"`
	Certificate      string `json:"-"`
	FilenameTemplate string `json:"filename_template"`
	OutputDirectory  string `json:"output_directory"`
}

func (r *BuildRequest) Normalize() error {
	ok := false
	for _, t := range Targets {
		if t.OS == r.OS && t.Arch == r.Arch {
			ok = true
		}
	}
	if !ok {
		return fmt.Errorf("cible non supportée : %s/%s", r.OS, r.Arch)
	}
	if len(r.Artifacts) == 0 {
		return fmt.Errorf("sélectionnez au moins un artefact")
	}
	if r.Format != "csv" {
		r.Format = "jsonl"
	}
	if r.Level <= 0 || r.Level > 9 {
		r.Level = 5
	}
	if r.Concurrency <= 0 {
		r.Concurrency = 2
	}
	if r.CPULimit < 0 || r.CPULimit > 100 {
		r.CPULimit = 0
	}
	if r.ProgressTimeout <= 0 {
		r.ProgressTimeout = 1800
	}
	if r.FilenameTemplate == "" {
		r.FilenameTemplate = "Collection-%Hostname%-%TIMESTAMP%"
	}
	if r.HasMemoryAcquisition() {
		// Imaging memory takes longer than the default 10 minutes per
		// artifact, and WinPmem logs no progress while it reads RAM.
		if r.Timeout == 0 || r.Timeout < MemoryTimeout {
			r.Timeout = MemoryTimeout
		}
		if r.ProgressTimeout < MemoryTimeout/2 {
			r.ProgressTimeout = MemoryTimeout / 2
		}
	}
	return nil
}

// MemoryAcquisitionArtifact images physical memory with WinPmem. The raw
// image (PhysicalMemory.dd) is analysed by the memory engine on import.
const MemoryAcquisitionArtifact = "Windows.Memory.Acquisition"

// MemoryTimeout is the minimum collection timeout (seconds) when memory is imaged.
const MemoryTimeout = 4 * 3600

// HasMemoryAcquisition reports whether the collector images memory.
func (r *BuildRequest) HasMemoryAcquisition() bool {
	for _, a := range r.Artifacts {
		if a.Name == MemoryAcquisitionArtifact {
			return true
		}
	}
	return false
}

// specOS maps a target to the CreateCollector OS choice and, when the
// builder has no native support for the architecture, the binary to repack.
func specOS(os_, arch string) (string, string) {
	switch os_ + "/" + arch {
	case "windows/amd64":
		return "Windows", ""
	case "windows/arm64":
		return "WindowsArm64", ""
	case "linux/amd64":
		return "Linux", ""
	case "linux/arm64":
		return "Linux", "linux-arm64"
	// The MacOS/MacOSArm builder targets reference a tool that is not
	// published (velociraptor-collector, HTTP 404), so macOS collectors are
	// produced by repacking the generated configuration instead.
	case "darwin/amd64":
		return "Linux", "darwin-amd64"
	case "darwin/arm64":
		return "Linux", "darwin-arm64"
	}
	return "", ""
}

// Spec returns the offline collector specification read by
// `velociraptor collector`. collectorTemplate names the generated binary.
func (r *BuildRequest) Spec(collectorTemplate string) map[string]any {
	osName, _ := specOS(r.OS, r.Arch)
	encScheme, encArgs := r.Encryption()
	return map[string]any{
		"OS": osName, "Artifacts": r.ArtifactParams(), "Target": "ZIP",
		"EncryptionScheme": encScheme, "EncryptionArgs": encArgs,
		// The spec schema requires real booleans (the CLI sample shows Y/N).
		"OptVerbose": true, "OptBanner": true, "OptPrompt": false, "OptAdmin": true, "OptTempdir": "",
		"OptLevel": r.Level, "OptConcurrency": r.Concurrency,
		"OptFilenameTemplate": r.FilenameTemplate, "OptCollectorTemplate": collectorTemplate,
		"OptFormat": r.Format, "OptOutputDirectory": r.OutputDirectory,
		"OptCpuLimit": r.CPULimit, "OptProgressTimeout": r.ProgressTimeout, "OptTimeout": r.Timeout,
		"OptVersion": "", "OptDeleteAtExit": false,
	}
}

// ArtifactParams maps each selected artifact to its parameters.
func (r *BuildRequest) ArtifactParams() map[string]map[string]string {
	out := map[string]map[string]string{}
	for _, a := range r.Artifacts {
		p := a.Params
		if p == nil {
			p = map[string]string{}
		}
		out[a.Name] = p
	}
	return out
}

// Encryption returns the collection encryption scheme and its arguments.
func (r *BuildRequest) Encryption() (string, map[string]string) {
	switch {
	case r.Certificate != "":
		return "X509", map[string]string{"public_key": r.Certificate}
	case r.Password != "":
		return "Password", map[string]string{"password": r.Password}
	}
	return "None", map[string]string{}
}

type BuildResult struct {
	Path     string
	FileName string
	Versions map[string]string
	Log      string
}

// Build generates an offline collector. Builds are serialised because they
// share the Velociraptor datastore (which caches downloaded target binaries).
func (s *Service) Build(ctx context.Context, req BuildRequest, outDir, baseName string) (*BuildResult, error) {
	if err := req.Normalize(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	bin, err := s.reg.Primary(ctx, sources.RoleVelociraptorBin)
	if err != nil {
		return nil, err
	}
	defs, defVersions, err := s.definitions(ctx)
	if err != nil {
		return nil, err
	}
	_, repack := specOS(req.OS, req.Arch)
	ext := ""
	if req.OS == "windows" {
		ext = ".exe"
	}
	tmpl := "dfirlab_" + fmt.Sprint(time.Now().UnixNano())
	specBytes, err := yaml.Marshal(req.Spec(tmpl))
	if err != nil {
		return nil, err
	}
	datastore := filepath.Join(s.dir, "datastore")
	if err := os.MkdirAll(datastore, 0o700); err != nil {
		return nil, err
	}
	specPath := filepath.Join(datastore, tmpl+".spec.yaml")
	if err := os.WriteFile(specPath, specBytes, 0o600); err != nil {
		return nil, err
	}
	defer os.Remove(specPath)

	args := append(s.baseArgs(defs), "collector", "--datastore", datastore, specPath)
	log, err := execx.Run(ctx, execx.Opts{Dir: datastore}, bin.Entry, args...)
	if err != nil {
		return nil, veloError(log, err)
	}
	built := filepath.Join(datastore, tmpl)
	if _, err := os.Stat(built); err != nil {
		if _, err2 := os.Stat(built + ext); err2 == nil {
			built += ext
		} else {
			return nil, fmt.Errorf("collecteur introuvable après génération (%s)\n%s", built, log)
		}
	}
	defer os.Remove(built)

	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, err
	}
	fileName := baseName + ext
	out := filepath.Join(outDir, fileName)

	if repack != "" {
		// The builder has no native target for this architecture: extract the
		// generated configuration and embed it into the matching binary.
		target, err := s.targetBinary(ctx, bin.Version, repack)
		if err != nil {
			return nil, err
		}
		cfg := filepath.Join(datastore, tmpl+".config.yaml")
		var cfgOut bytes.Buffer
		if _, err := execx.Run(ctx, execx.Opts{Dir: datastore, Stdout: &cfgOut}, bin.Entry,
			"--nobanner", "--embedded_config", built, "config", "show"); err != nil {
			return nil, err
		}
		if err := os.WriteFile(cfg, cfgOut.Bytes(), 0o600); err != nil {
			return nil, err
		}
		defer os.Remove(cfg)
		l2, err := execx.Run(ctx, execx.Opts{Dir: datastore}, bin.Entry, "--nobanner", "config", "repack", "--exe", target, cfg, out)
		log += "\n--- repack " + repack + " ---\n" + l2
		if err != nil {
			return nil, err
		}
		// Tools declared by artifacts (e.g. AVML) are shipped as a zip
		// appended to the collector: carry it over to the repacked binary.
		n, err := copyAppendedZip(built, out)
		if err != nil {
			return nil, fmt.Errorf("report des outils embarqués : %w", err)
		}
		if n > 0 {
			log += fmt.Sprintf("outils embarqués reportés : %d octets\n", n)
		}
	} else if err := moveFile(built, out); err != nil {
		return nil, err
	}
	_ = os.Chmod(out, 0o755)
	versions := map[string]string{"velociraptor": bin.Version}
	for k, v := range defVersions {
		versions[k] = v
	}
	return &BuildResult{Path: out, FileName: fileName, Versions: versions, Log: log}, nil
}

// veloError keeps only the error lines of a Velociraptor run, which is
// otherwise dominated by "Loaded artifact" noise.
func veloError(log string, err error) error {
	var lines []string
	for _, l := range strings.Split(log, "\n") {
		if strings.Contains(l, "[ERROR]") || strings.Contains(l, "error:") {
			lines = append(lines, strings.TrimSpace(l))
		}
	}
	if len(lines) == 0 {
		return err
	}
	return fmt.Errorf("échec de Velociraptor :\n%s", strings.Join(lines, "\n"))
}

// targetBinary returns (downloading once) the official Velociraptor binary
// for a target the collector builder cannot produce natively.
func (s *Service) targetBinary(ctx context.Context, tag, suffix string) (string, error) {
	dir := filepath.Join(s.dir, "targets", tag)
	path := filepath.Join(dir, "velociraptor-"+tag+"-"+suffix)
	if _, err := os.Stat(path); err == nil {
		return path, nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	gz := path + ".gz"
	u := fmt.Sprintf("https://github.com/Velocidex/velociraptor/releases/download/%s/velociraptor-%s-%s.gz", tag, tag, suffix)
	if err := s.reg.Installer().Download(ctx, u, gz); err != nil {
		return "", err
	}
	defer os.Remove(gz)
	if err := archive.Gunzip(gz, path); err != nil {
		return "", err
	}
	return path, nil
}

// appendedZipStart locates a zip archive appended at the end of a file
// (Velociraptor appends the tools of offline collectors this way). It
// returns -1 when the file does not end with a zip.
func appendedZipStart(f *os.File) (int64, error) {
	st, err := f.Stat()
	if err != nil {
		return -1, err
	}
	size := st.Size()
	tail := int64(65536 + 22)
	if tail > size {
		tail = size
	}
	buf := make([]byte, tail)
	if _, err := f.ReadAt(buf, size-tail); err != nil && err != io.EOF {
		return -1, err
	}
	i := bytes.LastIndex(buf, []byte("PK\x05\x06"))
	if i < 0 || len(buf)-i < 22 {
		return -1, nil
	}
	eocd := buf[i:]
	cdSize := int64(binary.LittleEndian.Uint32(eocd[12:16]))
	cdOff := int64(binary.LittleEndian.Uint32(eocd[16:20]))
	eocdPos := size - tail + int64(i)
	start := eocdPos - cdSize - cdOff
	if start <= 0 || start >= eocdPos {
		return -1, nil
	}
	sig := make([]byte, 4)
	if _, err := f.ReadAt(sig, start); err != nil || string(sig) != "PK\x03\x04" {
		return -1, nil
	}
	return start, nil
}

func copyAppendedZip(from, to string) (int64, error) {
	src, err := os.Open(from)
	if err != nil {
		return 0, err
	}
	defer src.Close()
	start, err := appendedZipStart(src)
	if err != nil || start < 0 {
		return 0, err
	}
	dst, err := os.OpenFile(to, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return 0, err
	}
	st, _ := src.Stat()
	n, err := io.Copy(dst, io.NewSectionReader(src, start, st.Size()-start))
	if cerr := dst.Close(); err == nil {
		err = cerr
	}
	return n, err
}

func moveFile(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// VerifyArtifact checks a definition with `velociraptor artifacts verify`
// and returns its name.
func (s *Service) VerifyArtifact(ctx context.Context, definition string) (string, error) {
	var head struct {
		Name string `yaml:"name"`
		Type string `yaml:"type"`
	}
	if err := yaml.Unmarshal([]byte(definition), &head); err != nil {
		return "", fmt.Errorf("YAML invalide : %w", err)
	}
	if err := AllowedCustomArtifact(head.Name, head.Type); err != nil {
		return "", err
	}
	bin, err := s.reg.Primary(ctx, sources.RoleVelociraptorBin)
	if err != nil {
		return "", err
	}
	tmp, err := os.MkdirTemp("", "artifact-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	p := filepath.Join(tmp, "artifact.yaml")
	if err := os.WriteFile(p, []byte(definition), 0o600); err != nil {
		return "", err
	}
	out, err := execx.Run(ctx, execx.Opts{Dir: tmp}, bin.Entry, "--nobanner", "artifacts", "verify", p)
	if err != nil {
		// "required_permissions" findings are lint hints: the collector
		// builder accepts such artifacts, so they must not block an import.
		var lines []string
		lintOnly := true
		for _, l := range strings.Split(out, "\n") {
			if strings.HasPrefix(l, "ERROR:") {
				l = strings.TrimSpace(strings.TrimPrefix(l, "ERROR:"))
				lines = append(lines, l)
				if !strings.Contains(l, "required_permissions") {
					lintOnly = false
				}
			}
		}
		if len(lines) == 0 {
			return "", err
		}
		if !lintOnly {
			return "", fmt.Errorf("%s", strings.ReplaceAll(strings.Join(lines, "\n"), p, "artefact"))
		}
	}
	return head.Name, nil
}

// CheckArtifactTools validates the tool URLs of an artifact definition: they
// must be HTTPS and resolve only to public addresses (no loopback, private,
// link-local or metadata endpoints), since the server downloads them.
func CheckArtifactTools(ctx context.Context, definition string) (bool, error) {
	var def struct {
		Tools []struct {
			Name          string `yaml:"name"`
			URL           string `yaml:"url"`
			GithubProject string `yaml:"github_project"`
		} `yaml:"tools"`
	}
	if err := yaml.Unmarshal([]byte(definition), &def); err != nil {
		return false, fmt.Errorf("YAML invalide : %w", err)
	}
	for _, t := range def.Tools {
		if t.URL == "" {
			continue // github_project tools resolve through api.github.com
		}
		u, err := url.Parse(t.URL)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" {
			return true, fmt.Errorf("outil %s : URL HTTPS publique requise (%s)", t.Name, t.URL)
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, u.Hostname())
		if err != nil {
			return true, fmt.Errorf("outil %s : hôte %s introuvable", t.Name, u.Hostname())
		}
		for _, ip := range ips {
			a := ip.IP
			if a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
				a.IsUnspecified() || a.IsMulticast() || isCGNAT(a) {
				return true, fmt.Errorf("outil %s : l'hôte %s pointe vers une adresse non publique (%s)", t.Name, u.Hostname(), a)
			}
		}
	}
	return len(def.Tools) > 0, nil
}

// isCGNAT covers 100.64.0.0/10 (shared address space, also used by Tailscale).
func isCGNAT(ip net.IP) bool {
	v4 := ip.To4()
	return v4 != nil && v4[0] == 100 && v4[1]&0xC0 == 64
}

// AllowedCustomArtifact restricts platform-managed artifacts to client
// artifacts in the Custom. namespace. Server artifacts run inside the
// platform when collectors are built, and a custom definition must never
// shadow a built-in one (e.g. Server.Utils.CreateCollector).
func AllowedCustomArtifact(name, typ string) error {
	if !strings.HasPrefix(name, "Custom.") || len(name) <= len("Custom.") {
		return fmt.Errorf("le nom de l'artefact doit commencer par « Custom. » (reçu : %q)", name)
	}
	switch strings.ToUpper(strings.TrimSpace(typ)) {
	case "", "CLIENT":
		return nil
	}
	return fmt.Errorf("seuls les artefacts de type CLIENT sont autorisés (reçu : %s)", typ)
}
