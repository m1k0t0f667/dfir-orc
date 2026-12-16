package analysis

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/hbriffaux/dfir-orc/backend/internal/webconf"
)

const webConfAppHost = `<configuration>
  <system.applicationHost>
    <log logInUTF8="false" />
    <sites>
      <site name="Intranet" id="2">
        <application path="/"><virtualDirectory path="/" physicalPath="D:\Sites\Intranet" /></application>
        <logFile directory="D:\WebLogs" logFormat="IIS" />
      </site>
      <site name="Extranet" id="3">
        <application path="/"><virtualDirectory path="/" physicalPath="\\fs01\extranet" /></application>
        <logFile directory="C:\IISLogs" />
      </site>
      <site name="Silencieux" id="4">
        <application path="/"><virtualDirectory path="/" physicalPath="C:\Sites\Silence" /></application>
        <logFile logTargetW3C="ETW" />
      </site>
    </sites>
  </system.applicationHost>
</configuration>`

// IIS native format: comma separated, local time.
const iisNativeLog = `192.0.2.10, -, 12/01/26, 9:00:01, W3SVC2, WEB1, 10.0.0.5, 12, 300, 1200, 200, 0, GET, /default.aspx, -,
198.51.100.7, -, 12/01/26, 9:02:00, W3SVC2, WEB1, 10.0.0.5, 5, 900, 120, 200, 0, POST, /aspnet_client/system_web/errorEE.aspx, a=1, b=2,
`

// ANSI W3C log (logInUTF8=false): named ex*.log, not u_ex*.log.
const ansiW3CLog = `#Software: Microsoft Internet Information Services 10.0
#Fields: date time cs-method cs-uri-stem cs-uri-query c-ip cs(User-Agent) sc-status
2026-12-01 08:00:01 GET /index.htm - 192.0.2.10 Mozilla/5.0 200
`

const ncsaLog = `192.0.2.10 - - [01/Dec/2026:09:00:01 +0100] "GET /index.htm HTTP/1.1" 200 1043
`

func TestWebConfCoverage(t *testing.T) {
	env := webconf.Env{Getenv: func(string) string { return "" }}
	rep, err := webconf.Analyze(env, []byte(webConfAppHost), `C:\Windows\System32\inetsrv\config\applicationHost.config`)
	if err != nil {
		t.Fatal(err)
	}
	rep.Tool = "dfirlab-webconf test"
	rep.Plan(env)
	b, _ := json.Marshal(rep)

	root := t.TempDir()
	const data = "1A2B3C4D5E6F7A8B_1000000000ABC_2000000000DEF_3_%s_{00000000-0000-0000-0000-000000000000}.data"
	name := func(n string) string { return strings.Replace(data, "%s", n, 1) }
	writeLog(t, root, "ORC_WebConf/webconf.json", string(b))
	writeLog(t, root, "ORC_WebConf/GetThis_WebConf/dfirlab_webconf_logs/"+name("u_in261201.log"), iisNativeLog)
	writeLog(t, root, "ORC_WebConf/GetThis_WebConf/dfirlab_webconf_logs/"+name("ex261201.log"), ansiW3CLog)
	writeLog(t, root, "ORC_WebConf/GetThis_WebConf/dfirlab_webconf_logs/"+name("u_nc261201.log"), ncsaLog)
	writeLog(t, root, "ORC_WebConf/GetThis_WebConf/GetThis.csv",
		"ComputerName,VolumeID,ParentFRN,FRN,FullName,SampleName,SizeInBytes\r\n"+
			`WEB1,1,2,3,\WebLogs\W3SVC2\u_in261201.log,dfirlab_webconf_logs\`+name("u_in261201.log")+",10\r\n"+
			`WEB1,1,2,4,\WebLogs\W3SVC2\ex261201.log,dfirlab_webconf_logs\`+name("ex261201.log")+",10\r\n"+
			`WEB1,1,2,5,\WebLogs\W3SVC2\u_nc261201.log,dfirlab_webconf_logs\`+name("u_nc261201.log")+",10\r\n")

	ev, fd := &memEvents{}, &memFindings{}
	var log strings.Builder
	stats, skip, err := runWebLogs(context.Background(), nil, nil, root, "WEB1", ev, fd, &log)
	if err != nil || skip != "" {
		t.Fatalf("err=%v skip=%q\n%s", err, skip, log.String())
	}
	if stats["files"] != 3 || stats["access_lines"] != 4 || stats["unparsed_lines"] != 0 || stats["iis_config_read"] != "collecteur" {
		t.Fatalf("stats: %v\n%s", stats, log.String())
	}
	got := map[string][]Finding{}
	for _, f := range fd.items {
		got[f.RuleID] = append(got[f.RuleID], f)
	}
	// POST to an aspnet_client page, read from the IIS native format.
	if len(got["526a2670-74b0-4371-bb81-4200166add76"]) != 1 {
		t.Errorf("détection sur le format IIS natif absente : %v", keys(got))
	} else if f := got["526a2670-74b0-4371-bb81-4200166add76"][0]; !strings.Contains(string(f.Data), "fuseau inconnu") {
		t.Errorf("heure locale non signalée : %s", f.Data)
	}
	if fs := got["dfirlab-webconf-etw-only"]; len(fs) != 1 || fs[0].Severity != "high" {
		t.Errorf("ETW seul : %v", fs)
	}
	// C:\IISLogs\W3SVC3 declared, nothing collected; HTTPERR and the
	// Intranet content too. D:\WebLogs\W3SVC2 was collected.
	var missing []string
	for _, f := range got["dfirlab-webconf-not-collected"] {
		missing = append(missing, f.Target)
	}
	all := strings.Join(missing, "\n")
	for _, want := range []string{`C:\IISLogs\W3SVC3`, `HTTPERR`, `D:\Sites\Intranet`} {
		if !strings.Contains(all, want) {
			t.Errorf("%s devrait être signalé non collecté :\n%s", want, all)
		}
	}
	if strings.Contains(all, `D:\WebLogs`) {
		t.Errorf("dossier collecté signalé manquant :\n%s", all)
	}
	if fs := got["dfirlab-webconf-not-collectable"]; len(fs) != 1 || !strings.Contains(fs[0].Target, `\\fs01\extranet`) {
		t.Errorf("partage réseau : %v", fs)
	}
}

// Without the collector's report, the live applicationHost.config collected
// by the stock configuration is read instead (history copies ignored).
func TestWebConfOffline(t *testing.T) {
	root := t.TempDir()
	const data = "1A2B3C4D5E6F7A8B_1000000000ABC_2000000000DE%s_3_applicationHost.config_{00000000-0000-0000-0000-000000000000}.data"
	live, hist := strings.Replace(data, "%s", "F", 1), strings.Replace(data, "%s", "E", 1)
	writeLog(t, root, "GetThis_Additional/dfirlab_iis_config/"+live, webConfAppHost)
	writeLog(t, root, "GetThis_Additional/dfirlab_iis_config/"+hist, strings.Replace(webConfAppHost, `logTargetW3C="ETW"`, "", 1))
	writeLog(t, root, "GetThis_Additional/GetThis.csv", "FullName,SampleName\r\n"+
		`\Windows\System32\inetsrv\config\applicationHost.config,dfirlab_iis_config\`+live+"\r\n"+
		`\inetpub\history\CFGHISTORY_0000000001\applicationHost.config,dfirlab_iis_config\`+hist+"\r\n")

	ev, fd := &memEvents{}, &memFindings{}
	var log strings.Builder
	stats, _, err := runWebLogs(context.Background(), nil, nil, root, "WEB1", ev, fd, &log)
	if err != nil {
		t.Fatalf("%v\n%s", err, log.String())
	}
	if stats["iis_config_read"] != "hors ligne" || stats["iis_sites"] != 3 {
		t.Fatalf("stats: %v\n%s", stats, log.String())
	}
	n := 0
	for _, f := range fd.items {
		if f.RuleID == "dfirlab-webconf-etw-only" {
			n++
		}
		if f.RuleID == "dfirlab-webconf-not-collected" && strings.Contains(f.Target, "HTTPERR") && f.Severity != "informational" {
			t.Errorf("hors ligne, HTTPERR non collecté par la configuration de base : %s", f.Severity)
		}
	}
	if n != 1 {
		t.Errorf("la conf vivante (ETW seul) doit être lue, pas l'historique : %d\n%s", n, log.String())
	}
}

func keys(m map[string][]Finding) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
