package weblogs

import (
	"encoding/xml"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/hbriffaux/dfir-orc/backend/internal/logfiles"
)

// ConfigFile is an IIS / ASP.NET configuration file found in a collection.
type ConfigFile struct {
	Path string // absolute
	Rel  string // relative to the collection root
	Name string // original name (applicationHost.config, web.config...)
}

// ConfigFinding is a configuration entry worth an analyst's attention.
type ConfigFinding struct {
	ID       string            // stable rule identifier
	Title    string            // rule title
	Level    string            // informational | low | medium | high
	File     string            // path relative to the collection root
	Line     int               // line of the element
	Element  string            // element path, e.g. system.webServer/globalModules/add
	Attrs    map[string]string // attributes of the element
	Reason   string            // why it was reported
	Advice   string            // what to check next
	Original string            // original file name
}

// maxConfigBytes skips files too large to be configuration files.
const maxConfigBytes = 32 << 20

// DiscoverConfigs lists applicationHost.config, administration.config,
// redirection.config, machine.config and web.config files (also under the
// names DFIR-ORC gives collected files). Identical copies (volume shadow
// copies) are returned once.
func DiscoverConfigs(root string) ([]ConfigFile, error) {
	var out []ConfigFile
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil
		}
		name := logfiles.OriginalName(p)
		switch strings.ToLower(name) {
		case "applicationhost.config", "administration.config", "redirection.config", "machine.config", "web.config":
		default:
			return nil
		}
		if info, err := d.Info(); err != nil || info.Size() > maxConfigBytes || info.Size() == 0 {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		out = append(out, ConfigFile{Path: p, Rel: filepath.ToSlash(rel), Name: name})
		return nil
	})
	if err != nil {
		return nil, err
	}
	kept, _, err := logfiles.Dedupe(out, func(f ConfigFile) string { return f.Path }, func(f ConfigFile) string { return f.Rel })
	return kept, err
}

// Directories where IIS, ASP.NET, Exchange and SharePoint install their
// native modules, ISAPI filters and script processors (drive removed,
// lower case, backslashes).
var knownModuleDirs = []string{
	`\windows\system32\inetsrv\`,
	`\windows\syswow64\inetsrv\`,
	`\windows\system32\rpcproxy\`,
	`\windows\microsoft.net\`,
	`\program files\iis\`,
	`\program files (x86)\iis\`,
	`\program files\iis express\`,
	`\program files (x86)\iis express\`,
	`\program files\microsoft\exchange server\`,
	`\program files\common files\microsoft shared\web server extensions\`,
}

// Locations where a server module has no business living.
var suspiciousDirs = []string{
	`\temp\`, `\tmp\`, `\users\`, `\appdata\`, `\programdata\`, `\perflogs\`,
	`\windows\tasks\`, `\windows\debug\`, `\$recycle.bin\`, `\inetpub\`, `\recycler\`,
}

// Public key tokens of Microsoft assemblies.
var msTokens = []string{"31bf3856ad364e35", "b03f5f7f11d50a3a", "b77a5c561934e089", "cc7b13ffcd2ddd51", "71e9bce111e9429c", "7cec85d7bea7798e"}

// Extensions IIS serves as static content: mapping them to a handler that
// executes code hides a web shell behind an innocuous URL.
var staticExts = []string{"jpg", "jpeg", "png", "gif", "bmp", "ico", "svg", "txt", "css", "js", "htm", "html", "xml", "json", "woff", "woff2", "pdf", "zip"}

var codeHandlers = []string{"pagehandlerfactory", "simplehandlerfactory", "isapimodule", "fastcgimodule", "cgimodule", "webservicehandlerfactory", "httpremotinghandlerfactory"}

// normWinPath expands the usual environment variables and returns the path
// lower-cased, with backslashes and without drive letter.
func normWinPath(p string) string {
	p = strings.ToLower(strings.Trim(strings.TrimSpace(p), `"`))
	p = strings.ReplaceAll(p, "/", `\`)
	for env, val := range map[string]string{
		"%windir%": `c:\windows`, "%systemroot%": `c:\windows`, "%systemdrive%": `c:`,
		"%programfiles(x86)%": `c:\program files (x86)`, "%programfiles%": `c:\program files`,
		"%commonprogramfiles%": `c:\program files\common files`, "%programdata%": `c:\programdata`,
		"%exchangeinstallpath%": `c:\program files\microsoft\exchange server\v15\`,
	} {
		p = strings.ReplaceAll(p, env, val)
	}
	if len(p) >= 2 && p[1] == ':' {
		p = p[2:]
	}
	p = strings.ReplaceAll(p, `\\`, `\`)
	return p
}

// classifyBinary rates the location of a native module, ISAPI filter or
// script processor: "" when expected, "medium" when unusual, "high" when
// it lives in a user-writable or temporary directory.
func classifyBinary(path string) (level, reason string) {
	p := normWinPath(path)
	if p == "" {
		return "", ""
	}
	for _, d := range suspiciousDirs {
		if strings.Contains(p, d) {
			return "high", "binaire dans un répertoire inscriptible ou temporaire (" + strings.Trim(d, `\`) + ")"
		}
	}
	for _, d := range knownModuleDirs {
		if strings.HasPrefix(p, d) {
			return "", ""
		}
	}
	return "medium", "binaire hors des répertoires d'IIS, d'ASP.NET, d'Exchange et de SharePoint"
}

// classifyManagedType rates a managed module type ("Namespace.Class,
// Assembly, Version=..., PublicKeyToken=...").
func classifyManagedType(t string) (level, reason string) {
	lt := strings.ToLower(t)
	cls, rest, _ := strings.Cut(lt, ",")
	cls = strings.TrimSpace(cls)
	token := ""
	if i := strings.Index(rest, "publickeytoken="); i >= 0 {
		token = strings.TrimSpace(strings.SplitN(rest[i+len("publickeytoken="):], ",", 2)[0])
	}
	msNamespace := strings.HasPrefix(cls, "system.") || strings.HasPrefix(cls, "microsoft.")
	for _, tok := range msTokens {
		if token == tok {
			return "", ""
		}
	}
	switch {
	case msNamespace && token != "" && token != "null":
		return "medium", "espace de noms Microsoft mais assembly signée par une autre clé (" + token + ")"
	case msNamespace:
		return "", ""
	case token == "" || token == "null":
		return "low", "module managé tiers, assembly non signée"
	}
	return "low", "module managé tiers"
}

// CheckConfig reports the security-relevant entries of one configuration
// file: native modules and ISAPI filters outside the expected directories,
// third-party managed modules, handlers that execute code behind static
// extensions, explicit machineKey and disabled ViewState protection.
func CheckConfig(cf ConfigFile) ([]ConfigFinding, error) {
	f, err := os.Open(cf.Path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	dec := xml.NewDecoder(f)
	dec.Strict = false
	dec.CharsetReader = func(_ string, in io.Reader) (io.Reader, error) { return in, nil }
	var (
		stack []string
		out   []ConfigFinding
	)
	add := func(id, title, level, reason, advice string, attrs map[string]string, line int) {
		out = append(out, ConfigFinding{ID: id, Title: title, Level: level, File: cf.Rel, Line: line,
			Element: strings.Join(stack, "/"), Attrs: attrs, Reason: reason, Advice: advice, Original: cf.Name})
	}
	for {
		tok, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return out, nil
			}
			// A truncated or malformed file: keep what was read.
			return out, nil
		}
		switch el := tok.(type) {
		case xml.StartElement:
			stack = append(stack, el.Name.Local)
			line, _ := dec.InputPos()
			checkElement(stack, attrMap(el.Attr), line, add)
		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		}
	}
}

func attrMap(attrs []xml.Attr) map[string]string {
	m := make(map[string]string, len(attrs))
	for _, a := range attrs {
		m[a.Name.Local] = a.Value
	}
	return m
}

func hasSuffixPath(stack []string, parts ...string) bool {
	if len(stack) < len(parts) {
		return false
	}
	for i, p := range parts {
		if !strings.EqualFold(stack[len(stack)-len(parts)+i], p) {
			return false
		}
	}
	return true
}

func get(a map[string]string, k string) string {
	for key, v := range a {
		if strings.EqualFold(key, k) {
			return v
		}
	}
	return ""
}

type addFunc func(id, title, level, reason, advice string, attrs map[string]string, line int)

func checkElement(stack []string, a map[string]string, line int, add addFunc) {
	switch {
	case hasSuffixPath(stack, "globalModules", "add"):
		if lvl, why := classifyBinary(get(a, "image")); lvl != "" {
			add("dfirlab-iis-native-module", "IIS : module natif hors des emplacements attendus", lvl, why,
				"Vérifier la signature et l'origine de la DLL (porte dérobée IIS de type module natif : IIS-Raid, RGDoor, Frebniis…), la date d'ajout dans inetpub\\history et l'événement 29 du journal IIS-Configuration.",
				a, line)
		}
	case hasSuffixPath(stack, "isapiFilters", "filter"):
		if lvl, why := classifyBinary(get(a, "path")); lvl != "" {
			add("dfirlab-iis-isapi-filter", "IIS : filtre ISAPI hors des emplacements attendus", lvl, why,
				"Un filtre ISAPI voit toutes les requêtes du site : vérifier la DLL, sa signature et sa date d'apparition.", a, line)
		}
	case hasSuffixPath(stack, "modules", "add") || hasSuffixPath(stack, "httpModules", "add"):
		if t := get(a, "type"); t != "" {
			if lvl, why := classifyManagedType(t); lvl != "" {
				add("dfirlab-iis-managed-module", "IIS : module managé non Microsoft", lvl, why,
					"Un module managé intercepte toutes les requêtes (cas d'Owowa sur OWA) : retrouver l'assembly (bin\\ ou GAC), vérifier sa signature et son éditeur.", a, line)
			}
		}
	case hasSuffixPath(stack, "handlers", "add"):
		if sp := get(a, "scriptProcessor"); sp != "" {
			if lvl, why := classifyBinary(strings.SplitN(sp, "|", 2)[0]); lvl != "" {
				add("dfirlab-iis-script-processor", "IIS : processeur de script hors des emplacements attendus", lvl, why,
					"Vérifier l'exécutable ou la DLL associé au handler (PHP, CGI légitimes ou outil déposé).", a, line)
			}
		}
		if ext, ok := staticHandlerExt(get(a, "path")); ok {
			code := strings.ToLower(get(a, "type") + " " + get(a, "modules"))
			for _, h := range codeHandlers {
				if strings.Contains(code, h) {
					add("dfirlab-iis-static-ext-handler", "IIS : extension statique exécutée comme du code", "high",
						"les fichiers ."+ext+" passent par un handler qui exécute du code ("+h+")",
						"Technique de dissimulation de web shell : chercher les fichiers ."+ext+" récents du site et les requêtes associées dans les journaux IIS.", a, line)
					break
				}
			}
		}
	case hasSuffixPath(stack, "machineKey"):
		vk, dk := get(a, "validationKey"), get(a, "decryptionKey")
		explicit := func(k string) bool {
			k = strings.ToLower(strings.TrimSpace(k))
			return k != "" && !strings.HasPrefix(k, "autogenerate")
		}
		if explicit(vk) || explicit(dk) {
			masked := map[string]string{}
			for k, v := range a {
				masked[k] = v
			}
			for _, k := range []string{"validationKey", "decryptionKey"} {
				for key, v := range masked {
					if strings.EqualFold(key, k) && len(v) > 8 {
						masked[key] = v[:4] + "…" + v[len(v)-4:] + " (" + strconv.Itoa(len(v)) + " caractères)"
					}
				}
			}
			add("dfirlab-iis-machinekey", "ASP.NET : machineKey explicite", "medium",
				"la clé de validation ViewState est fixée dans la configuration",
				"Une clé connue de l'attaquant (fuite, clé publiée en ligne, vol comme lors de ToolShell CVE-2025-53770) permet une désérialisation ViewState et l'exécution de code : comparer aux clés publiques connues et faire tourner les clés.",
				masked, line)
		}
	case hasSuffixPath(stack, "pages"):
		if strings.EqualFold(get(a, "enableViewStateMac"), "false") {
			add("dfirlab-aspnet-viewstate-mac-off", "ASP.NET : contrôle d'intégrité ViewState désactivé", "high",
				"enableViewStateMac=\"false\"", "Le ViewState non signé permet l'exécution de code par désérialisation : chercher des requêtes POST avec __VIEWSTATE anormales.", a, line)
		}
	case hasSuffixPath(stack, "appSettings", "add"):
		if strings.EqualFold(get(a, "key"), "aspnet:AllowInsecureDeserialization") && strings.EqualFold(get(a, "value"), "true") {
			add("dfirlab-aspnet-insecure-deserialization", "ASP.NET : désérialisation non sécurisée autorisée", "high",
				"aspnet:AllowInsecureDeserialization=true contourne la signature obligatoire du ViewState",
				"Paramètre rarement légitime : vérifier qui l'a ajouté et quand.", a, line)
		}
	}
}

func staticHandlerExt(path string) (string, bool) {
	p := strings.ToLower(strings.TrimSpace(path))
	for _, e := range staticExts {
		if p == "*."+e || strings.HasSuffix(p, "."+e) {
			return e, true
		}
	}
	return "", false
}
