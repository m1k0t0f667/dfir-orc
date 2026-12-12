package analysis

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const orcIISLog = `#Software: Microsoft Internet Information Services 10.0
#Version: 1.0
#Date: 2026-12-01 08:00:00
#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken
2026-12-01 08:00:01 10.0.0.5 GET /_layouts/15/start.aspx - 443 - 192.0.2.10 Mozilla/5.0+(Windows+NT+10.0) - 200 0 0 12
2026-12-01 08:01:00 10.0.0.5 POST /_layouts/15/ToolPane.aspx DisplayMode=Edit&a=/ToolPane.aspx 443 - 198.51.100.7 Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64;+rv:120.0)+Gecko/20100101+Firefox/120.0 - 401 0 0 31
2026-12-01 08:01:05 10.0.0.5 GET /_layouts/15/spinstall0.aspx - 443 - 198.51.100.7 curl/8.4.0 - 200 0 0 8
2026-12-01 08:02:00 10.0.0.5 POST /aspnet_client/system_web/errorEE.aspx - 443 - 198.51.100.7 Mozilla/5.0+(compatible;+Baiduspider/2.0;++http://www.baidu.com/search/spider.html) - 200 0 0 5
`

const orcHTTPErr = `#Software: Microsoft HTTP API 2.0
#Version: 1.0
#Date: 2026-12-01 07:00:00
#Fields: date time c-ip c-port s-ip s-port cs-version cs-method cs-uri streamid sc-status s-siteid s-reason s-queuename
2026-12-01 07:10:00 203.0.113.9 51000 10.0.0.5 443 HTTP/1.1 GET /owa/auth/x.js?cmd=whoami - 400 - BadRequest -
`

const appHost = `<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.webServer>
    <globalModules>
      <add name="StaticFileModule" image="%windir%\System32\inetsrv\static.dll" />
      <add name="ServerHelper" image="C:\ProgramData\Microsoft\Crypto\iishelper.dll" />
      <add name="Vendor" image="D:\Apps\Vendor\vendormod.dll" />
    </globalModules>
    <isapiFilters>
      <filter name="ASP.Net_4.0_64bit" path="C:\Windows\Microsoft.NET\Framework64\v4.0.30319\aspnet_filter.dll" />
    </isapiFilters>
    <handlers>
      <add name="ImgShell" path="*.jpg" verb="*" type="System.Web.UI.PageHandlerFactory" />
      <add name="PageHandlerFactory" path="*.aspx" verb="*" type="System.Web.UI.PageHandlerFactory" />
    </handlers>
  </system.webServer>
</configuration>
`

// fakeKey is a made-up 48-character validation key.
var fakeKey = strings.Repeat("A1B2", 12)

var webConfig = `<configuration>
  <appSettings>
    <add key="aspnet:AllowInsecureDeserialization" value="true" />
  </appSettings>
  <system.web>
    <machineKey validationKey="` + fakeKey + `" decryptionKey="AutoGenerate,IsolateApps" validation="SHA1" />
    <pages enableViewStateMac="false" />
  </system.web>
  <system.webServer>
    <modules>
      <add name="ScriptModule" type="System.Web.Handlers.ScriptModule, System.Web.Extensions, Version=4.0.0.0, Culture=neutral, PublicKeyToken=31bf3856ad364e35" />
      <add name="Owa" type="Microsoft.Exchange.Clients.Owa.Fake, OwaAuth, Version=1.0.0.0, Culture=neutral, PublicKeyToken=0123456789abcdef" />
      <add name="Tiers" type="Acme.Web.Module, Acme" />
    </modules>
  </system.webServer>
</configuration>
`

// An ORC collection of a SharePoint/Exchange server: IIS and HTTP.sys logs
// and configuration files carry DFIR-ORC GetThis names.
func TestWebLogsIIS(t *testing.T) {
	root := t.TempDir()
	writeLog(t, root, "GetThis_Default/IIS_log/1A2B3C4D5E6F7A8B_1000000000ABC_2000000000DEF_3_u_ex261201.log_{00000000-0000-0000-0000-000000000000}.data", orcIISLog)
	// Same log from a shadow copy: identical, counted once.
	writeLog(t, root, "GetThis_Default/IIS_log/1A2B3C4D5E6F7A8B_1000000000ABC_2000000000DEF_3_u_ex261201.log_{11111111-2222-3333-4444-555555555555}.data", orcIISLog)
	writeLog(t, root, "GetThis_Additional/dfirlab_iis_httperr/1A2B3C4D5E6F7A8B_1000000000AB1_2000000000DE1_3_httperr1.log_{00000000-0000-0000-0000-000000000000}.data", orcHTTPErr)
	writeLog(t, root, "GetThis_Additional/exchange_iis/1A2B3C4D5E6F7A8B_1000000000AB2_2000000000DE2_3_applicationHost.config_{00000000-0000-0000-0000-000000000000}.data", appHost)
	writeLog(t, root, "GetThis_Additional/exchange_iis/1A2B3C4D5E6F7A8B_1000000000AB3_2000000000DE3_3_web.config_{00000000-0000-0000-0000-000000000000}.data", webConfig)
	// A log named like IIS but without W3C header is ignored.
	writeLog(t, root, "GetThis_Additional/log/1A2B3C4D5E6F7A8B_1000000000AB4_2000000000DE4_3_u_ex261130.log_{00000000-0000-0000-0000-000000000000}.data", "garbage\n")

	ev, fd := &memEvents{}, &memFindings{}
	var log strings.Builder
	stats, skip, err := runWebLogs(context.Background(), nil, nil, root, "SP01", ev, fd, &log)
	if err != nil || skip != "" {
		t.Fatalf("err=%v skip=%q\n%s", err, skip, log.String())
	}
	if stats["files"] != 2 || stats["duplicates"] != 1 || stats["access_lines"] != 5 || stats["unparsed_lines"] != 0 {
		t.Fatalf("stats: %v\n%s", stats, log.String())
	}
	got := map[string]int{}
	for _, f := range fd.items {
		got[f.RuleID]++
	}
	for id, n := range map[string]int{
		"b0afde9c-ab99-4828-8cf7-f538bff62f42":    1, // spinstall0.aspx
		"47042ee4-4a31-4efa-bf54-e657b5d05311":    1, // ToolPane.aspx exploit
		"526a2670-74b0-4371-bb81-4200166add76":    1, // POST aspnet_client
		"dfirlab-iis-native-module":               2, // ProgramData (high) + D:\Apps (medium)
		"dfirlab-iis-static-ext-handler":          1,
		"dfirlab-iis-machinekey":                  1,
		"dfirlab-aspnet-viewstate-mac-off":        1,
		"dfirlab-aspnet-insecure-deserialization": 1,
		"dfirlab-iis-managed-module":              2, // fake Microsoft namespace + unsigned third party
	} {
		if got[id] != n {
			t.Errorf("rule %s: %d findings, want %d (all: %v)", id, got[id], n, got)
		}
	}
	for _, f := range fd.items {
		switch f.RuleID {
		case "dfirlab-iis-native-module":
			if strings.Contains(f.Target, "inscriptible") != (f.Severity == "high") {
				t.Errorf("native module severity %s for %s", f.Severity, f.Target)
			}
		case "dfirlab-iis-machinekey":
			if strings.Contains(string(f.Data), fakeKey) {
				t.Error("machineKey must be masked in findings")
			}
		case "b0afde9c-ab99-4828-8cf7-f538bff62f42":
			var d map[string]any
			_ = json.Unmarshal(f.Data, &d)
			if f.TS == nil || f.TS.Format("15:04:05") != "08:01:05" {
				t.Errorf("W3C time is UTC: %v", f.TS)
			}
		}
	}
	if stats["config_files"] != 2 {
		t.Errorf("config files: %v", stats["config_files"])
	}
}

// IIS writes spaces as "+": rules written either way must match.
func TestIISUserAgentSpellings(t *testing.T) {
	dir := t.TempDir()
	rule := func(name, ua string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(`title: UA `+name+`
logsource:
  category: webserver
detection:
  selection:
    cs-user-agent|contains: '`+ua+`'
  condition: selection
level: low
`), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	rule("plus.yml", "compatible;+Baiduspider")
	rule("space.yml", "compatible; Baiduspider")
	root := t.TempDir()
	writeLog(t, root, "inetpub/logs/LogFiles/W3SVC1/u_ex261201.log", orcIISLog)
	fd := &memFindings{}
	if _, _, err := runWebLogs(context.Background(), nil, dirSources(dir), root, "h", &memEvents{}, fd, &strings.Builder{}); err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, f := range fd.items {
		got[f.RuleTitle]++
	}
	if got["UA plus.yml"] != 1 || got["UA space.yml"] != 1 {
		t.Fatalf("findings: %v", got)
	}
}

func TestValidateSigma(t *testing.T) {
	web := "title: Web\nlogsource:\n  category: webserver\ndetection:\n  sel:\n    cs-method: POST\n  condition: sel\n"
	info, err := ValidateSigma(web)
	if err != nil || len(info) != 1 || info[0].Engine != EngineWebLogs {
		t.Fatalf("web: %v %+v", err, info)
	}
	// Windows rule using a modifier this evaluator lacks: left to Chainsaw.
	win := "title: Win\nlogsource:\n  product: windows\n  category: process_creation\ndetection:\n  sel:\n    CommandLine|windash: ' -enc '\n  condition: sel\n"
	info, err = ValidateSigma(win)
	if err != nil || info[0].Engine != EngineChainsaw {
		t.Fatalf("windows: %v %+v", err, info)
	}
	lin := "title: Lin\nlogsource:\n  product: linux\n  service: sshd\ndetection:\n  keywords:\n    - 'Failed password'\n  condition: keywords\n"
	if info, err = ValidateSigma(lin); err != nil || info[0].Engine != EngineLinuxLogs {
		t.Fatalf("linux: %v %+v", err, info)
	}
	other := "title: Mac\nlogsource:\n  product: macos\n  category: process_creation\ndetection:\n  sel:\n    Image: /bin/sh\n  condition: sel\n"
	if info, err = ValidateSigma(other); err != nil || info[0].Engine != "" || info[0].Note == "" {
		t.Fatalf("macos: %v %+v", err, info)
	}
	for name, bad := range map[string]string{
		"yaml":      "title: [",
		"empty":     "  \n",
		"no detect": "title: X\nlogsource:\n  category: webserver\n",
		"bad web":   "title: X\nlogsource:\n  category: webserver\ndetection:\n  sel:\n    cs-method|nope: POST\n  condition: sel\n",
	} {
		if _, err := ValidateSigma(bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
