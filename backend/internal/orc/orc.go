package orc

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	"github.com/hbriffaux/dfir-orc/backend/internal/execx"
	"github.com/hbriffaux/dfir-orc/backend/internal/sources"
)

type Service struct {
	reg *sources.Registry
	dir string
	mu  sync.Mutex
	// WinToolsDir holds the Windows tools DFIR Lab adds to the collectors
	// (dfirlab-webconf.exe).
	WinToolsDir string
}

func New(reg *sources.Registry, dir string) *Service { return &Service{reg: reg, dir: dir} }

// ProfileInfo is what the UI needs to build the selection form.
type ProfileInfo struct {
	Profile        *Profile          `json:"profile"`
	Versions       map[string]string `json:"versions"`
	AvailableTools []string          `json:"available_tools"`
	MissingTools   []string          `json:"missing_tools"`
	DefaultYara    string            `json:"default_yara"`
}

type configSet struct {
	dir      string
	config   []byte
	embed    *EmbedSpec
	versions map[string]string
}

func (s *Service) loadConfig(ctx context.Context) (*configSet, error) {
	src, err := s.reg.Primary(ctx, sources.RoleOrcConfig)
	if err != nil {
		return nil, err
	}
	// The configuration may live at the root or in a "config" sub-directory.
	dir := src.Dir
	if _, err := os.Stat(filepath.Join(dir, "config", "ORC_config.xml")); err == nil {
		dir = filepath.Join(dir, "config")
	}
	cfg, err := os.ReadFile(filepath.Join(dir, "ORC_config.xml"))
	if err != nil {
		return nil, fmt.Errorf("ORC_config.xml introuvable dans la source %s", src.ID)
	}
	emb, err := os.ReadFile(filepath.Join(dir, "Embed.xml"))
	if err != nil {
		return nil, fmt.Errorf("Embed.xml introuvable dans la source %s", src.ID)
	}
	spec, err := ParseEmbed(emb)
	if err != nil {
		return nil, err
	}
	return &configSet{dir: dir, config: cfg, embed: spec, versions: map[string]string{src.ID: src.Version}}, nil
}

// toolIndex maps lower-cased file names to paths across all tool sources.
func (s *Service) toolIndex(ctx context.Context) (map[string]string, map[string]string, error) {
	srcs, err := s.reg.ByRole(ctx, sources.RoleOrcTools)
	if err != nil {
		return nil, nil, err
	}
	idx := map[string]string{}
	versions := map[string]string{}
	for _, src := range srcs {
		versions[src.ID] = src.Version
		_ = filepath.WalkDir(src.Dir, func(p string, d fs.DirEntry, err error) error {
			if err == nil && d.Type().IsRegular() && !strings.HasPrefix(d.Name(), ".") {
				if _, dup := idx[strings.ToLower(d.Name())]; !dup {
					idx[strings.ToLower(d.Name())] = p
				}
			}
			return nil
		})
	}
	return idx, versions, nil
}

func (s *Service) Info(ctx context.Context) (*ProfileInfo, error) {
	cs, err := s.loadConfig(ctx)
	if err != nil {
		return nil, err
	}
	prof, err := ParseProfile(cs.config)
	if err != nil {
		return nil, err
	}
	tools, tv, err := s.toolIndex(ctx)
	if err != nil {
		return nil, err
	}
	info := &ProfileInfo{Profile: prof, Versions: cs.versions}
	for k, v := range tv {
		info.Versions[k] = v
	}
	if capsule, err := s.reg.Primary(ctx, sources.RoleOrcCapsule); err == nil {
		info.Versions[capsule.ID] = capsule.Version
	}
	for _, a := range cs.embed.Archives {
		for _, f := range a.Files {
			if _, ok := tools[strings.ToLower(f.Name)]; ok {
				info.AvailableTools = append(info.AvailableTools, f.Name)
			} else {
				info.MissingTools = append(info.MissingTools, f.Name)
			}
		}
	}
	for _, f := range cs.embed.Files {
		if strings.EqualFold(f.Name, "yara_rules") {
			if b, err := os.ReadFile(filepath.Join(cs.dir, winBase(f.Path))); err == nil {
				info.DefaultYara = string(b)
			}
		}
	}
	return info, nil
}

type BuildRequest struct {
	Selection
	// Optional YARA ruleset replacing the configuration's yara_rules file.
	YaraRules string `json:"-"`
	// IISExtended adds the IIS / Exchange / SharePoint targets to
	// GetThis_Additional (see IISExtendedSamples).
	IISExtended bool `json:"-"`
	// IISLogs tunes the stock IIS_log sample (size caps, date interval).
	IISLogs IISLogOptions `json:"-"`
	// WebConf adds the archive that reads the IIS configuration on the
	// server and collects the directories it declares (ADR 0026).
	WebConf bool `json:"-"`
}

type BuildResult struct {
	Path     string
	FileName string
	Versions map[string]string
	Log      string
}

// Build produces a configured DFIR-ORC binary (capsule x86/x64).
func (s *Service) Build(ctx context.Context, req BuildRequest, outDir, baseName string) (*BuildResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	capsule, err := s.reg.Primary(ctx, sources.RoleOrcCapsule)
	if err != nil {
		return nil, err
	}
	capPath := capsule.Entry
	if capPath == "" {
		capPath = filepath.Join(capsule.Dir, "DFIR-ORC.exe")
	}
	cs, err := s.loadConfig(ctx)
	if err != nil {
		return nil, err
	}
	tools, toolVersions, err := s.toolIndex(ctx)
	if err != nil {
		return nil, err
	}
	var log strings.Builder
	pruned, notes, err := Prune(cs.config, req.Selection, func(name string) bool {
		_, ok := tools[strings.ToLower(name)]
		return ok
	})
	if err != nil {
		return nil, err
	}
	if _, err := ParseProfile(pruned); err != nil {
		return nil, fmt.Errorf("configuration élaguée invalide : %w", err)
	}
	for _, n := range notes {
		log.WriteString(n + "\n")
	}

	if err := req.IISLogs.Validate(); err != nil {
		return nil, err
	}
	final := pruned
	webConfTool := ""
	if req.WebConf {
		if p, err := webConfToolPath(s.WinToolsDir); err != nil {
			fmt.Fprintf(&log, "lecture de la configuration IIS ignorée : %v\n", err)
		} else if final, err = AddWebConfArchive(final, req.IISLogs); err != nil {
			return nil, err
		} else {
			webConfTool = p
			log.WriteString("archive " + WebConfArchiveKeyword + " ajoutée : lecture de la configuration IIS et collecte des dossiers qu'elle déclare\n")
		}
	}
	var res []Resource
	iisAdded, iisLogsFound := false, false
	for _, f := range cs.embed.Files {
		var data []byte
		switch {
		case f.Name == "WOLFLAUNCHER_CONFIG":
			data = final
		case strings.EqualFold(f.Name, "yara_rules") && strings.TrimSpace(req.YaraRules) != "":
			data = []byte(req.YaraRules)
		default:
			data, err = os.ReadFile(filepath.Join(cs.dir, winBase(f.Path)))
			if err != nil {
				return nil, fmt.Errorf("fichier de configuration %s : %w", f.Path, err)
			}
			if req.IISExtended && strings.EqualFold(winBase(f.Path), "GetThis_Additional.xml") {
				if data, err = AddIISSamples(data); err != nil {
					return nil, fmt.Errorf("%s : %w", f.Path, err)
				}
				iisAdded = true
				log.WriteString("cibles IIS / Exchange / SharePoint étendues ajoutées à GetThis_Additional\n")
			}
			if req.IISLogs.active() && strings.HasSuffix(strings.ToLower(f.Path), ".xml") {
				var notes []string
				var found bool
				data, notes, found = ApplyIISLogOptions(data, req.IISLogs)
				iisLogsFound = iisLogsFound || found
				for _, n := range notes {
					log.WriteString(n + " dans " + winBase(f.Path) + "\n")
				}
			}
		}
		res = append(res, binaryRes(f.Name, data))
		fmt.Fprintf(&log, "ressource BINARY/%s (%d octets)\n", strings.ToUpper(f.Name), len(data))
	}
	if req.IISExtended && !iisAdded {
		log.WriteString("cibles IIS étendues demandées mais GetThis_Additional.xml absent de la configuration : ignorées\n")
	}
	if req.IISLogs.active() && !iisLogsFound {
		log.WriteString("options des journaux IIS demandées mais échantillon IIS_log absent de la configuration : ignorées\n")
	}
	for _, p := range cs.embed.Pairs {
		res = append(res, valueRes(p.Name, p.Value))
		fmt.Fprintf(&log, "ressource VALUES/%s = %s\n", strings.ToUpper(p.Name), p.Value)
	}

	work, err := os.MkdirTemp(s.dir, "build-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)
	for _, a := range cs.embed.Archives {
		files := map[string]string{}
		var names []string
		for _, f := range a.Files {
			src, ok := tools[strings.ToLower(f.Name)]
			if !ok {
				fmt.Fprintf(&log, "outil %s absent des sources : ignoré\n", f.Name)
				continue
			}
			files[f.Name] = src
			names = append(names, f.Name)
		}
		if len(names) == 0 {
			continue
		}
		b, err := make7z(ctx, work, a.Name, sevenZipLevel(a.Compression), names, files)
		if err != nil {
			return nil, err
		}
		res = append(res, binaryRes(a.Name, b))
		fmt.Fprintf(&log, "archive BINARY/%s : %s\n", strings.ToUpper(a.Name), strings.Join(names, ", "))
	}
	if webConfTool != "" {
		b, err := make7z(ctx, work, webConfArchive, "9", []string{WebConfTool}, map[string]string{WebConfTool: webConfTool})
		if err != nil {
			return nil, err
		}
		res = append(res, binaryRes(webConfArchive, b))
		fmt.Fprintf(&log, "archive BINARY/%s : %s\n", strings.ToUpper(webConfArchive), WebConfTool)
	}

	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, err
	}
	fileName := baseName + ".exe"
	out := filepath.Join(outDir, fileName)
	if err := Embed(capPath, out, res); err != nil {
		return nil, err
	}
	// Verify the configuration is readable back from the produced binary.
	got, err := ReadResources(out)
	if err != nil {
		return nil, fmt.Errorf("vérification du binaire : %w", err)
	}
	if string(got["BINARY/WOLFLAUNCHER_CONFIG"]) != string(final) {
		return nil, fmt.Errorf("vérification du binaire : configuration absente ou altérée")
	}
	versions := map[string]string{capsule.ID: capsule.Version}
	for k, v := range cs.versions {
		versions[k] = v
	}
	for k, v := range toolVersions {
		versions[k] = v
	}
	return &BuildResult{Path: out, FileName: fileName, Versions: versions, Log: log.String()}, nil
}

// make7z packs files (name -> source path) into a 7z archive and returns
// its content.
func make7z(ctx context.Context, work, name, level string, names []string, files map[string]string) ([]byte, error) {
	staging := filepath.Join(work, name)
	if err := os.MkdirAll(staging, 0o755); err != nil {
		return nil, err
	}
	for _, n := range names {
		b, err := os.ReadFile(files[n])
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(staging, n), b, 0o644); err != nil {
			return nil, err
		}
	}
	arch := filepath.Join(work, name+".7z")
	bin, err := sevenZip()
	if err != nil {
		return nil, err
	}
	args := append([]string{"a", "-t7z", "-mx=" + level, "-bd", arch}, names...)
	if _, err := execx.Run(ctx, execx.Opts{Dir: staging}, bin, args...); err != nil {
		return nil, err
	}
	return os.ReadFile(arch)
}

func sevenZipLevel(c string) string {
	switch strings.ToLower(c) {
	case "ultra":
		return "9"
	case "fast", "fastest":
		return "1"
	case "none", "store":
		return "0"
	}
	return "5"
}

// sevenZip locates a 7-Zip command line binary.
func sevenZip() (string, error) {
	for _, n := range []string{"7zz", "7z", "7za"} {
		if p, err := exec.LookPath(n); err == nil {
			return p, nil
		}
	}
	return "", fmt.Errorf("7-Zip introuvable (7zz/7z)")
}

// SevenZip is exported for the analysis pipeline.
func SevenZip() (string, error) { return sevenZip() }
