package webconf

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Report is what dfirlab-webconf read on the server and plans to collect.
// It is written as JSON in the collector's output (webconf.json) and read
// back by the analysis.
type Report struct {
	Tool        string    `json:"tool"`
	Host        string    `json:"host,omitempty"`
	GeneratedAt time.Time `json:"generated_at"`
	// Offline is set when the report was rebuilt at analysis time from a
	// collected applicationHost.config: environment variables then take
	// their Windows default values and file systems are unknown.
	Offline bool `json:"offline,omitempty"`

	ConfigFiles []ConfigFile `json:"config_files"`
	// SharedConfig is the directory of a shared configuration
	// (redirection.config), empty when the local one is used.
	SharedConfig string `json:"shared_config,omitempty"`
	LogInUTF8    bool   `json:"log_in_utf8"`
	// CentralMode is Site (one log per site), CentralW3C or CentralBinary.
	CentralMode string     `json:"central_mode"`
	Central     *LogConfig `json:"central,omitempty"`
	Sites       []Site     `json:"sites"`
	Pools       []Pool     `json:"pools,omitempty"`
	HTTPErr     HTTPErr    `json:"httperr"`
	Targets     []Target   `json:"targets"`
	// GetThis is the configuration written for the collector.
	GetThis string `json:"getthis,omitempty"`
	Notes   []Note `json:"notes,omitempty"`
}

type ConfigFile struct {
	Path  string `json:"path"`
	Read  bool   `json:"read"`
	Error string `json:"error,omitempty"`
}

type Site struct {
	ID             int             `json:"id"`
	Name           string          `json:"name"`
	Bindings       []string        `json:"bindings,omitempty"`
	Log            LogConfig       `json:"log"`
	FTPLog         *LogConfig      `json:"ftp_log,omitempty"`
	FailedRequests *FailedRequests `json:"failed_requests,omitempty"`
	// DontLog: httpLogging dontLog="true" for the whole site (location
	// element of applicationHost.config or root web.config).
	DontLog bool  `json:"dont_log,omitempty"`
	Apps    []App `json:"apps,omitempty"`
}

type App struct {
	Path  string `json:"path"`
	Pool  string `json:"pool,omitempty"`
	VDirs []VDir `json:"vdirs,omitempty"`
}

type VDir struct {
	Path         string `json:"path"`
	PhysicalPath string `json:"physical_path"`
	Resolved     string `json:"resolved"`
}

type LogConfig struct {
	Enabled           bool     `json:"enabled"`
	Format            string   `json:"format"` // W3C | IIS | NCSA | Custom | CentralW3C | CentralBinary
	Directory         string   `json:"directory"`
	Resolved          string   `json:"resolved"` // directory holding the files (W3SVC<id> included)
	Target            string   `json:"target,omitempty"`
	Period            string   `json:"period,omitempty"`
	LocalTimeRollover bool     `json:"local_time_rollover,omitempty"`
	Fields            string   `json:"fields,omitempty"`
	CustomFields      []string `json:"custom_fields,omitempty"`
}

type FailedRequests struct {
	Enabled   bool   `json:"enabled"`
	Directory string `json:"directory"`
	Resolved  string `json:"resolved"`
}

type Pool struct {
	Name     string `json:"name"`
	Identity string `json:"identity,omitempty"`
	User     string `json:"user,omitempty"`
}

type HTTPErr struct {
	Directory string `json:"directory"`
	Resolved  string `json:"resolved"`
	// Source: registry (ErrorLoggingDir) or default.
	Source  string `json:"source"`
	Enabled bool   `json:"enabled"`
}

// Target kinds.
const (
	KindConfig  = "config" // a configuration file
	KindLogs    = "logs"   // W3C / IIS / NCSA / binary logs of a site or central
	KindFTPLogs = "ftp-logs"
	KindHTTPErr = "httperr"
	KindFREB    = "freb"    // failed request traces
	KindContent = "content" // pages and binaries of a site (web shells)
)

// Target is a file or directory the configuration points to.
type Target struct {
	Kind   string `json:"kind"`
	Site   string `json:"site,omitempty"`
	Path   string `json:"path"`
	File   bool   `json:"file,omitempty"`
	Format string `json:"format,omitempty"`
	// Collectable is false for what DFIR-ORC cannot read through NTFS: a
	// network share, a non-NTFS volume, a path without a drive letter.
	Collectable bool   `json:"collectable"`
	Reason      string `json:"reason,omitempty"`
}

// Note is a configuration fact that limits what the analysis can see.
type Note struct {
	Code    string `json:"code"`
	Level   string `json:"level"` // informational | low | medium | high
	Site    string `json:"site,omitempty"`
	Message string `json:"message"`
}

// Env is the environment the configuration is resolved in.
type Env struct {
	// Getenv returns an environment variable; nil uses Windows defaults.
	Getenv func(string) string
	// FSType returns the file system of a volume ("C:"): NTFS, ReFS...
	// Empty when unknown.
	FSType func(volume string) string
	// ReadFile reads a file on the server (root web.config of the sites);
	// nil when not available.
	ReadFile func(path string) ([]byte, error)
}

var winDefaults = map[string]string{
	"systemdrive":       `C:`,
	"systemroot":        `C:\Windows`,
	"windir":            `C:\Windows`,
	"programfiles":      `C:\Program Files`,
	"programfiles(x86)": `C:\Program Files (x86)`,
	"programdata":       `C:\ProgramData`,
}

func (e Env) getenv(k string) string {
	if e.Getenv != nil {
		if v := e.Getenv(k); v != "" {
			return v
		}
	}
	return winDefaults[strings.ToLower(k)]
}

var reEnvVar = regexp.MustCompile(`%([^%\\/]+)%`)

// Resolve expands %VARIABLES% and normalises a Windows path.
func (e Env) Resolve(p string) string {
	p = strings.TrimSpace(p)
	p = reEnvVar.ReplaceAllStringFunc(p, func(m string) string {
		if v := e.getenv(m[1 : len(m)-1]); v != "" {
			return v
		}
		return m
	})
	p = strings.ReplaceAll(p, "/", `\`)
	unc := strings.HasPrefix(p, `\\`)
	for strings.Contains(p, `\\`) {
		p = strings.ReplaceAll(p, `\\`, `\`)
	}
	if unc {
		p = `\` + p
	}
	if len(p) > 3 || (len(p) == 3 && p[1] != ':') {
		p = strings.TrimRight(p, `\`)
	}
	if len(p) >= 2 && p[1] == ':' {
		p = strings.ToUpper(p[:1]) + p[1:]
	}
	return p
}

// SplitVolume splits "D:\Logs\W3SVC1" into "D:" and "\Logs\W3SVC1".
func SplitVolume(p string) (vol, rest string, ok bool) {
	if len(p) >= 2 && p[1] == ':' && (p[0]|0x20) >= 'a' && (p[0]|0x20) <= 'z' {
		rest = p[2:]
		if rest == "" {
			rest = `\`
		}
		return strings.ToUpper(p[:2]), rest, strings.HasPrefix(rest, `\`)
	}
	return "", p, false
}

func (e Env) collectable(p string) (bool, string) {
	if strings.HasPrefix(p, `\\`) {
		return false, "partage réseau : DFIR-ORC ne lit que les volumes NTFS locaux"
	}
	vol, _, ok := SplitVolume(p)
	if !ok {
		return false, "chemin sans lettre de lecteur"
	}
	if e.FSType != nil {
		if fs := e.FSType(vol); fs != "" && !strings.EqualFold(fs, "NTFS") {
			return false, "volume " + vol + " en " + fs + " : DFIR-ORC ne lit que NTFS"
		}
	}
	return true, ""
}

// Fields IIS writes by default (logExtFileFlags default value).
const defaultLogFields = "Date, Time, ClientIP, UserName, ServerIP, Method, UriStem, UriQuery, HttpStatus, Win32Status, TimeTaken, ServerPort, UserAgent, Referer, HttpSubStatus"

// Fields the web log detections rely on.
var usefulFields = []struct{ flag, label string }{
	{"ClientIP", "c-ip"}, {"Method", "cs-method"}, {"UriStem", "cs-uri-stem"}, {"UriQuery", "cs-uri-query"},
	{"HttpStatus", "sc-status"}, {"UserAgent", "cs(User-Agent)"}, {"Referer", "cs(Referer)"},
}

const defaultLogDir = `%SystemDrive%\inetpub\logs\LogFiles`

// Analyze reads an applicationHost.config. appHostPath is where it was
// read from (recorded in the report); redirection is the content of
// redirection.config when the server uses a shared configuration (only
// recorded: the caller reads the shared applicationHost.config itself).
func Analyze(env Env, appHost []byte, appHostPath string) (*Report, error) {
	r := &Report{Tool: "dfirlab-webconf", GeneratedAt: time.Now().UTC(), LogInUTF8: true, CentralMode: "Site"}
	root, err := parseXML(appHost)
	if err != nil {
		return nil, err
	}
	cfg := root.child("configuration")
	if cfg == nil {
		return nil, fmt.Errorf("élément <configuration> absent")
	}
	ah := cfg.child("system.applicationHost")
	sitesNode := ah.child("sites")
	defaults := sitesNode.child("siteDefaults")

	// Central logging.
	logNode := ah.child("log")
	if v, ok := logNode.attr("logInUTF8"); ok {
		if b, ok := parseBool(v); ok {
			r.LogInUTF8 = b
		}
	}
	if v, ok := logNode.attr("centralLogFileMode"); ok && v != "" {
		r.CentralMode = v
	}
	switch strings.ToLower(r.CentralMode) {
	case "centralw3c":
		lc := logConfig(env, LogConfig{Enabled: true, Format: "CentralW3C", Directory: defaultLogDir, Fields: defaultLogFields}, logNode.child("centralW3CLogFile"))
		lc.Resolved = joinWin(env.Resolve(lc.Directory), "W3SVC")
		r.Central = &lc
	case "centralbinary":
		lc := logConfig(env, LogConfig{Enabled: true, Format: "CentralBinary", Directory: defaultLogDir}, logNode.child("centralBinaryLogFile"))
		lc.Fields = ""
		lc.Resolved = joinWin(env.Resolve(lc.Directory), "W3SVC")
		r.Central = &lc
	}

	// Site defaults.
	defLog := logConfig(env, LogConfig{Enabled: true, Format: "W3C", Directory: defaultLogDir, Target: "File", Period: "Daily", Fields: defaultLogFields}, defaults.child("logFile"))
	defFTP := logConfig(env, LogConfig{Enabled: true, Format: "W3C", Directory: defaultLogDir, Period: "Daily"}, defaults.path("ftpServer/logFile"))
	defFREB := FailedRequests{Directory: `%SystemDrive%\inetpub\logs\FailedReqLogFiles`}
	applyFREB(&defFREB, defaults.child("traceFailedRequestsLogging"))
	defPool, _ := sitesNode.child("applicationDefaults").attr("applicationPool")

	// httpLogging dontLog: server-wide and per location.
	serverDontLog := dontLog(cfg.path("system.webServer/httpLogging"))
	locDontLog := map[string]bool{}
	for _, loc := range cfg.children("location") {
		p, _ := loc.attr("path")
		if hl := loc.path("system.webServer/httpLogging"); hl != nil {
			if v, ok := hl.attr("dontLog"); ok {
				b, _ := parseBool(v)
				locDontLog[strings.ToLower(strings.Trim(p, "/"))] = b
			}
		}
	}

	for _, sn := range sitesNode.children("site") {
		name, _ := sn.attr("name")
		idStr, _ := sn.attr("id")
		id, _ := strconv.Atoi(idStr)
		s := Site{ID: id, Name: name}
		hasFTP := false
		for _, b := range sn.path("bindings").children("binding") {
			proto, _ := b.attr("protocol")
			info, _ := b.attr("bindingInformation")
			s.Bindings = append(s.Bindings, proto+" "+info)
			if strings.EqualFold(proto, "ftp") {
				hasFTP = true
			}
		}
		s.Log = logConfig(env, defLog, sn.child("logFile"))
		s.Log.Resolved = joinWin(env.Resolve(s.Log.Directory), fmt.Sprintf("W3SVC%d", id))
		if hasFTP {
			fl := logConfig(env, defFTP, sn.path("ftpServer/logFile"))
			fl.Resolved = joinWin(env.Resolve(fl.Directory), fmt.Sprintf("FTPSVC%d", id))
			s.FTPLog = &fl
		}
		fr := defFREB
		applyFREB(&fr, sn.child("traceFailedRequestsLogging"))
		if fr.Enabled {
			fr.Resolved = joinWin(env.Resolve(fr.Directory), fmt.Sprintf("W3SVC%d", id))
			s.FailedRequests = &fr
		}
		s.DontLog = serverDontLog
		if v, ok := locDontLog[strings.ToLower(name)]; ok {
			s.DontLog = v
		}
		for _, an := range sn.children("application") {
			ap, _ := an.attr("path")
			pool, ok := an.attr("applicationPool")
			if !ok {
				pool = defPool
			}
			app := App{Path: ap, Pool: pool}
			for _, vn := range an.children("virtualDirectory") {
				vp, _ := vn.attr("path")
				pp, _ := vn.attr("physicalPath")
				app.VDirs = append(app.VDirs, VDir{Path: vp, PhysicalPath: pp, Resolved: env.Resolve(pp)})
			}
			s.Apps = append(s.Apps, app)
		}
		// The root web.config of the site may turn logging off too.
		// Only on local NTFS volumes: reading a web.config on a share would
		// make the server authenticate to it with its machine account.
		if env.ReadFile != nil {
			if root := s.rootPath(); root != "" && local(env, root) {
				if b, err := env.ReadFile(joinWin(root, "web.config")); err == nil {
					if wc, err := parseXML(b); err == nil {
						if hl := wc.path("configuration/system.webServer/httpLogging"); hl != nil {
							if v, ok := hl.attr("dontLog"); ok {
								s.DontLog, _ = parseBool(v)
							}
						}
					}
				}
			}
		}
		r.Sites = append(r.Sites, s)
	}

	for _, pn := range ah.path("applicationPools").children("add") {
		name, _ := pn.attr("name")
		p := Pool{Name: name}
		if pm := pn.child("processModel"); pm != nil {
			p.Identity, _ = pm.attr("identityType")
			p.User, _ = pm.attr("userName")
		}
		if p.Identity == "" {
			p.Identity = "ApplicationPoolIdentity"
		}
		r.Pools = append(r.Pools, p)
	}

	r.ConfigFiles = append(r.ConfigFiles, ConfigFile{Path: appHostPath, Read: true})
	r.HTTPErr = HTTPErr{Directory: `%SystemRoot%\System32\LogFiles`, Source: "default", Enabled: true}
	r.HTTPErr.Resolved = joinWin(env.Resolve(r.HTTPErr.Directory), "HTTPERR")
	return r, nil
}

func local(env Env, p string) bool {
	ok, _ := env.collectable(p)
	return ok
}

// SetHTTPErr records the HTTP.sys error log settings read from the
// registry (HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters).
func (r *Report) SetHTTPErr(env Env, dir string, enabled bool) {
	if strings.TrimSpace(dir) != "" {
		r.HTTPErr.Directory = dir
		r.HTTPErr.Source = "registry"
		r.HTTPErr.Resolved = joinWin(env.Resolve(dir), "HTTPERR")
	}
	r.HTTPErr.Enabled = enabled
}

// rootPath is the physical path of the site's root application.
func (s Site) rootPath() string {
	for _, a := range s.Apps {
		if a.Path != "/" {
			continue
		}
		for _, v := range a.VDirs {
			if v.Path == "/" {
				return v.Resolved
			}
		}
	}
	return ""
}

func logConfig(env Env, base LogConfig, n *node) LogConfig {
	lc := base
	lc.CustomFields = append([]string(nil), base.CustomFields...)
	if n == nil {
		return lc
	}
	if v, ok := n.attr("enabled"); ok {
		if b, ok := parseBool(v); ok {
			lc.Enabled = b
		}
	}
	if v, ok := n.attr("logFormat"); ok && v != "" {
		lc.Format = v
	}
	if v, ok := n.attr("directory"); ok && v != "" {
		lc.Directory = v
	}
	if v, ok := n.attr("logTargetW3C"); ok && v != "" {
		lc.Target = v
	}
	if v, ok := n.attr("period"); ok && v != "" {
		lc.Period = v
	}
	if v, ok := n.attr("localTimeRollover"); ok {
		lc.LocalTimeRollover, _ = parseBool(v)
	}
	if v, ok := n.attr("logExtFileFlags"); ok {
		lc.Fields = v
	}
	if cf := n.child("customFields"); cf != nil {
		for _, a := range cf.children("add") {
			fn, _ := a.attr("logFieldName")
			src, _ := a.attr("sourceName")
			lc.CustomFields = append(lc.CustomFields, strings.TrimSpace(fn+" ← "+src))
		}
	}
	return lc
}

func applyFREB(f *FailedRequests, n *node) {
	if n == nil {
		return
	}
	if v, ok := n.attr("enabled"); ok {
		f.Enabled, _ = parseBool(v)
	}
	if v, ok := n.attr("directory"); ok && v != "" {
		f.Directory = v
	}
}

func dontLog(n *node) bool {
	v, _ := n.attr("dontLog")
	b, _ := parseBool(v)
	return b
}

func joinWin(dir, name string) string {
	if dir == "" {
		return name
	}
	return strings.TrimRight(dir, `\`) + `\` + name
}

func hasFlag(fields, flag string) bool {
	for _, f := range strings.Split(fields, ",") {
		if strings.EqualFold(strings.TrimSpace(f), flag) {
			return true
		}
	}
	return false
}

// Plan fills Targets and Notes from what Analyze read.
func (r *Report) Plan(env Env) {
	r.Targets = nil
	r.Notes = nil
	add := func(t Target) {
		t.Collectable, t.Reason = env.collectable(t.Path)
		r.Targets = append(r.Targets, t)
		if !t.Collectable {
			r.note("not-collectable", "medium", t.Site, fmt.Sprintf("%s non collectable (%s) : %s", kindLabel(t.Kind), t.Reason, t.Path))
		}
	}
	for _, c := range r.ConfigFiles {
		if c.Read && c.Path != "" {
			add(Target{Kind: KindConfig, Path: c.Path, File: true})
		}
	}
	if r.SharedConfig != "" {
		r.note("shared-config", "informational", "", "configuration partagée lue depuis "+r.SharedConfig)
	}
	if !r.LogInUTF8 {
		r.note("no-utf8", "informational", "", "journaux écrits en ANSI (logInUTF8=false) : fichiers ex*.log au lieu de u_ex*.log")
	}
	central := strings.ToLower(r.CentralMode)
	if r.Central != nil {
		switch {
		case !r.Central.Enabled:
			r.note("logging-disabled", "high", "", "journalisation centrale ("+r.CentralMode+") désactivée : aucune requête n'est journalisée")
		default:
			add(Target{Kind: KindLogs, Path: r.Central.Resolved, Format: r.Central.Format})
			if central == "centralbinary" {
				r.note("binary-log", "medium", "", "journal central binaire (.ibl) : collecté mais non analysé, à convertir avec LogParser")
			}
		}
	}
	for _, s := range r.Sites {
		if central == "site" {
			lc := s.Log
			switch {
			case !lc.Enabled:
				r.note("logging-disabled", "high", s.Name, "journalisation désactivée pour le site (logFile enabled=false)")
			case strings.EqualFold(lc.Format, "Custom"):
				r.note("custom-format", "medium", s.Name, "journalisation confiée à un module personnalisé (logFormat=Custom) : emplacement inconnu, non collectée")
			case !strings.Contains(strings.ToLower(lc.Target), "file") && lc.Target != "":
				r.note("etw-only", "high", s.Name, "journal W3C envoyé uniquement vers ETW (logTargetW3C="+lc.Target+") : aucun fichier sur le disque")
			default:
				add(Target{Kind: KindLogs, Site: s.Name, Path: lc.Resolved, Format: lc.Format})
				if !strings.EqualFold(lc.Format, "W3C") {
					r.note("non-w3c", "informational", s.Name, "journaux au format "+lc.Format)
				} else {
					var missing []string
					for _, f := range usefulFields {
						if !hasFlag(lc.Fields, f.flag) {
							missing = append(missing, f.label)
						}
					}
					if len(missing) > 0 {
						r.note("missing-fields", "low", s.Name, "champs absents des journaux ("+strings.Join(missing, ", ")+") : les détections qui s'en servent ne peuvent pas s'appliquer")
					}
				}
				if lc.LocalTimeRollover {
					r.note("local-time-rollover", "informational", s.Name, "rotation des journaux en heure locale (localTimeRollover) : les noms de fichiers suivent l'heure locale, les heures restent en UTC")
				}
			}
		}
		if s.DontLog {
			r.note("dont-log", "high", s.Name, "httpLogging dontLog=true : les requêtes du site ne sont pas journalisées")
		}
		if s.FTPLog != nil {
			if s.FTPLog.Enabled {
				add(Target{Kind: KindFTPLogs, Site: s.Name, Path: s.FTPLog.Resolved, Format: s.FTPLog.Format})
			} else {
				r.note("logging-disabled", "high", s.Name, "journalisation FTP désactivée pour le site")
			}
		}
		if s.FailedRequests != nil {
			add(Target{Kind: KindFREB, Site: s.Name, Path: s.FailedRequests.Resolved})
		}
	}
	if r.HTTPErr.Enabled {
		add(Target{Kind: KindHTTPErr, Path: r.HTTPErr.Resolved})
	} else {
		r.note("httperr-disabled", "low", "", "journal d'erreurs HTTP.sys (HTTPERR) désactivé")
	}
	for _, c := range r.contentRoots() {
		add(Target{Kind: KindContent, Site: c.site, Path: c.path})
	}
}

type contentRoot struct{ site, path string }

// contentRoots lists the physical paths of every virtual directory, without
// those nested in another one (they would be collected twice).
func (r *Report) contentRoots() []contentRoot {
	var all []contentRoot
	seen := map[string]bool{}
	for _, s := range r.Sites {
		for _, a := range s.Apps {
			for _, v := range a.VDirs {
				k := strings.ToLower(v.Resolved)
				if v.Resolved == "" || seen[k] {
					continue
				}
				seen[k] = true
				all = append(all, contentRoot{s.Name, v.Resolved})
			}
		}
	}
	sort.Slice(all, func(i, j int) bool { return len(all[i].path) < len(all[j].path) })
	var out []contentRoot
	for _, c := range all {
		nested := false
		for _, o := range out {
			if strings.HasPrefix(strings.ToLower(c.path), strings.ToLower(o.path)+`\`) {
				nested = true
				break
			}
		}
		if !nested {
			out = append(out, c)
		}
	}
	return out
}

func (r *Report) note(code, level, site, msg string) {
	r.Notes = append(r.Notes, Note{Code: code, Level: level, Site: site, Message: msg})
}

func kindLabel(k string) string {
	switch k {
	case KindConfig:
		return "fichier de configuration"
	case KindLogs:
		return "dossier de journaux"
	case KindFTPLogs:
		return "dossier de journaux FTP"
	case KindHTTPErr:
		return "dossier HTTPERR"
	case KindFREB:
		return "dossier des traces de requêtes en échec"
	case KindContent:
		return "dossier du site"
	}
	return k
}

// SharedConfigPath returns the directory of a shared configuration
// declared in redirection.config, empty when it is not enabled.
func SharedConfigPath(redirection []byte) string {
	root, err := parseXML(redirection)
	if err != nil {
		return ""
	}
	n := root.path("configuration/configurationRedirection")
	if v, _ := n.attr("enabled"); v != "" {
		if b, _ := parseBool(v); !b {
			return ""
		}
	} else {
		return ""
	}
	p, _ := n.attr("path")
	return strings.TrimSpace(p)
}
