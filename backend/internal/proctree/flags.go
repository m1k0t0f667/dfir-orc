package proctree

import (
	"regexp"
	"strings"
)

// Reasons to look at a process. They point the analyst to a starting
// point in the tree; detections proper stay with the Sigma engines.
const (
	// A web or database server started a shell or a reconnaissance tool:
	// the classic trace of a web shell or of SQL Server xp_cmdshell.
	FlagServerChild = "server-child"
	// An Office application or a mail client started a script engine.
	FlagOfficeChild = "office-child"
	// PowerShell with an encoded command or a download cradle.
	FlagEncodedPS = "encoded-powershell"
	// An executable run from a directory any user can write to.
	FlagUserWritable = "user-writable"
	// A system binary under another name or outside its directory.
	FlagMasquerade = "masquerade"
)

// FlagLabels are shown in the interface.
var FlagLabels = map[string]string{
	FlagServerChild:  "Lancé par un serveur web ou SQL",
	FlagOfficeChild:  "Lancé par Office ou la messagerie",
	FlagEncodedPS:    "PowerShell encodé ou téléchargement",
	FlagUserWritable: "Exécuté depuis un dossier inscriptible",
	FlagMasquerade:   "Binaire système hors de son dossier",
}

var serverParents = set("w3wp.exe", "httpd.exe", "nginx.exe", "php-cgi.exe", "php.exe", "tomcat.exe", "tomcat7.exe",
	"tomcat8.exe", "tomcat9.exe", "tomcat10.exe", "sqlservr.exe", "umworkerprocess.exe", "umservice.exe",
	// Linux
	"httpd", "apache2", "nginx", "php-fpm", "php-fpm7", "php-fpm8", "lighttpd", "mysqld", "postgres")

var shellsAndRecon = set("cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe", "net.exe", "net1.exe", "ipconfig.exe",
	"systeminfo.exe", "tasklist.exe", "quser.exe", "query.exe", "nltest.exe", "certutil.exe", "bitsadmin.exe",
	"rundll32.exe", "regsvr32.exe", "mshta.exe", "wscript.exe", "cscript.exe", "curl.exe", "csc.exe", "wmic.exe",
	"reg.exe", "sc.exe", "schtasks.exe", "netstat.exe", "nslookup.exe", "ping.exe", "arp.exe", "hostname.exe",
	"procdump.exe", "procdump64.exe", "7z.exe", "rar.exe", "msbuild.exe", "installutil.exe",
	// Linux
	"sh", "bash", "dash", "zsh", "python", "python3", "perl", "nc", "ncat", "socat", "curl", "wget", "id", "uname", "whoami")

var officeParents = set("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "msaccess.exe",
	"mspub.exe", "visio.exe", "thunderbird.exe")

var scriptEngines = set("cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
	"rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "msbuild.exe", "hh.exe")

var (
	reEncoded = regexp.MustCompile(`(?i)(\s-e(nc(odedcommand)?|c)?\s+[A-Za-z0-9+/=]{20,}|frombase64string|downloadstring|downloadfile|invoke-webrequest|\biwr\b|\biex\b|invoke-expression|net\.webclient|start-bitstransfer)`)
	// Directories any user can write to (drive letter removed, lower case).
	userWritable = []string{`\users\public\`, `\programdata\`, `\windows\temp\`, `\appdata\local\temp\`,
		`\appdata\roaming\`, `\perflogs\`, `\$recycle.bin\`, `\windows\tasks\`, `\inetpub\wwwroot\`,
		"/tmp/", "/var/tmp/", "/dev/shm/"}
	// System binaries and the directories they live in.
	systemBinaries = set("svchost.exe", "lsass.exe", "services.exe", "csrss.exe", "smss.exe", "wininit.exe",
		"winlogon.exe", "lsm.exe", "spoolsv.exe", "taskhost.exe", "taskhostw.exe", "explorer.exe", "conhost.exe",
		"dllhost.exe", "rundll32.exe", "cmd.exe", "powershell.exe")
	systemDirs = []string{`\windows\system32\`, `\windows\syswow64\`, `\windows\winsxs\`,
		`\windows\system32\windowspowershell\`, `\windows\syswow64\windowspowershell\`}
)

func set(v ...string) map[string]bool {
	m := make(map[string]bool, len(v))
	for _, x := range v {
		m[x] = true
	}
	return m
}

func flags(n, parent *Node) []string {
	var out []string
	name := n.Name()
	if parent != nil {
		pn := parent.Name()
		switch {
		case serverParents[pn] && shellsAndRecon[name]:
			out = append(out, FlagServerChild)
		case officeParents[pn] && scriptEngines[name]:
			out = append(out, FlagOfficeChild)
		}
	}
	if (name == "powershell.exe" || name == "pwsh.exe" || name == "pwsh") && reEncoded.MatchString(n.CommandLine) {
		out = append(out, FlagEncodedPS)
	}
	img := strings.ToLower(n.Image)
	if i := strings.IndexByte(img, ':'); i == 1 {
		img = img[2:]
	}
	if strings.Contains(img, `\`) || strings.HasPrefix(img, "/") {
		for _, d := range userWritable {
			if strings.Contains(img, d) {
				out = append(out, FlagUserWritable)
				break
			}
		}
		if systemBinaries[name] && name != "explorer.exe" {
			inSystem := false
			for _, d := range systemDirs {
				if strings.HasPrefix(img, d) {
					inSystem = true
					break
				}
			}
			if !inSystem {
				out = append(out, FlagMasquerade)
			}
		}
	}
	return out
}
