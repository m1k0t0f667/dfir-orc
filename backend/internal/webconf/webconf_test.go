package webconf

import (
	"encoding/xml"
	"regexp"
	"strings"
	"testing"
	"time"
)

const appHost = `<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.applicationHost>
    <applicationPools>
      <add name="DefaultAppPool" />
      <add name="Intranet"><processModel identityType="SpecificUser" userName="CORP\svc_web" /></add>
    </applicationPools>
    <log logInUTF8="false" />
    <sites>
      <site name="Default Web Site" id="1">
        <application path="/">
          <virtualDirectory path="/" physicalPath="%SystemDrive%\inetpub\wwwroot" />
        </application>
        <bindings><binding protocol="http" bindingInformation="*:80:" /></bindings>
      </site>
      <site name="Intranet" id="2">
        <application path="/" applicationPool="Intranet">
          <virtualDirectory path="/" physicalPath="D:\Sites\Intranet" />
          <virtualDirectory path="/docs" physicalPath="D:\Sites\Intranet\docs" />
        </application>
        <application path="/api" applicationPool="Intranet">
          <virtualDirectory path="/" physicalPath="\\fs01\web\api" />
        </application>
        <bindings><binding protocol="https" bindingInformation="*:443:intranet.corp" /></bindings>
        <logFile directory="D:\WebLogs" logFormat="IIS" />
        <traceFailedRequestsLogging enabled="true" directory="D:\FREB" />
      </site>
      <site name="Ftp" id="3">
        <application path="/"><virtualDirectory path="/" physicalPath="E:\ftproot" /></application>
        <bindings><binding protocol="ftp" bindingInformation="*:21:" /></bindings>
        <ftpServer><logFile directory="E:\FtpLogs" /></ftpServer>
      </site>
      <site name="Silencieux" id="4">
        <application path="/"><virtualDirectory path="/" physicalPath="C:\Sites\Silence" /></application>
        <logFile logTargetW3C="ETW" />
      </site>
      <site name="Coupé" id="5">
        <application path="/"><virtualDirectory path="/" physicalPath="C:\Sites\Coupe" /></application>
        <logFile enabled="false" />
      </site>
      <siteDefaults>
        <logFile logExtFileFlags="Date, Time, ClientIP, Method, UriStem, HttpStatus" directory="C:\IISLogs" />
      </siteDefaults>
      <applicationDefaults applicationPool="DefaultAppPool" />
    </sites>
  </system.applicationHost>
  <location path="Default Web Site">
    <system.webServer><httpLogging dontLog="true" /></system.webServer>
  </location>
</configuration>`

func env() Env {
	return Env{
		Getenv: func(k string) string {
			if strings.EqualFold(k, "SystemDrive") {
				return "C:"
			}
			return ""
		},
		FSType: func(v string) string {
			if v == "E:" {
				return "ReFS"
			}
			return "NTFS"
		},
	}
}

func analyzed(t *testing.T) *Report {
	t.Helper()
	r, err := Analyze(env(), []byte(appHost), `C:\Windows\System32\inetsrv\config\applicationHost.config`)
	if err != nil {
		t.Fatal(err)
	}
	r.Plan(env())
	return r
}

func TestAnalyzeSites(t *testing.T) {
	r := analyzed(t)
	if r.LogInUTF8 || len(r.Sites) != 5 || len(r.Pools) != 2 {
		t.Fatalf("utf8=%v sites=%d pools=%d", r.LogInUTF8, len(r.Sites), len(r.Pools))
	}
	def, intra, ftp := r.Sites[0], r.Sites[1], r.Sites[2]
	if def.Log.Resolved != `C:\IISLogs\W3SVC1` || !def.DontLog {
		t.Errorf("site par défaut : %+v dontLog=%v", def.Log, def.DontLog)
	}
	if intra.Log.Resolved != `D:\WebLogs\W3SVC2` || intra.Log.Format != "IIS" {
		t.Errorf("intranet : %+v", intra.Log)
	}
	// Site values override the defaults attribute by attribute.
	if intra.Log.Fields != def.Log.Fields {
		t.Errorf("champs non hérités : %q", intra.Log.Fields)
	}
	if intra.FailedRequests == nil || intra.FailedRequests.Resolved != `D:\FREB\W3SVC2` {
		t.Errorf("FREB : %+v", intra.FailedRequests)
	}
	if ftp.FTPLog == nil || ftp.FTPLog.Resolved != `E:\FtpLogs\FTPSVC3` {
		t.Errorf("FTP : %+v", ftp.FTPLog)
	}
	if r.Pools[1].User != `CORP\svc_web` || intra.Apps[0].Pool != "Intranet" || def.Apps[0].Pool != "DefaultAppPool" {
		t.Errorf("pools : %+v %+v", r.Pools, intra.Apps)
	}
}

func TestPlanTargetsAndNotes(t *testing.T) {
	r := analyzed(t)
	got := map[string]Target{}
	for _, tg := range r.Targets {
		got[tg.Kind+" "+tg.Path] = tg
	}
	for _, want := range []string{
		`config C:\Windows\System32\inetsrv\config\applicationHost.config`,
		`logs C:\IISLogs\W3SVC1`, `logs D:\WebLogs\W3SVC2`, `freb D:\FREB\W3SVC2`,
		`httperr C:\Windows\System32\LogFiles\HTTPERR`,
		`content C:\inetpub\wwwroot`, `content D:\Sites\Intranet`,
	} {
		if tg, ok := got[want]; !ok || !tg.Collectable {
			t.Errorf("cible %q absente ou non collectable : %+v", want, tg)
		}
	}
	if _, ok := got[`content D:\Sites\Intranet\docs`]; ok {
		t.Error("dossier imbriqué collecté deux fois")
	}
	for _, p := range []string{`content \\fs01\web\api`, `ftp-logs E:\FtpLogs\FTPSVC3`, `content E:\ftproot`} {
		if tg, ok := got[p]; !ok || tg.Collectable {
			t.Errorf("%s devrait être signalé non collectable : %+v", p, tg)
		}
	}
	for _, p := range []string{`logs C:\IISLogs\W3SVC4`, `logs C:\IISLogs\W3SVC5`} {
		if _, ok := got[p]; ok {
			t.Errorf("%s ne devrait pas être collecté", p)
		}
	}
	codes := map[string]int{}
	for _, n := range r.Notes {
		codes[n.Code+"/"+n.Site]++
	}
	for _, want := range []string{"dont-log/Default Web Site", "etw-only/Silencieux", "logging-disabled/Coupé",
		"non-w3c/Intranet", "missing-fields/Default Web Site", "no-utf8/", "not-collectable/Ftp", "not-collectable/Intranet"} {
		if codes[want] == 0 {
			t.Errorf("note %s absente : %v", want, codes)
		}
	}
}

func TestGetThisConfig(t *testing.T) {
	r := analyzed(t)
	cfg := r.GetThisConfig(CollectOptions{})
	var doc struct {
		Locations []string `xml:"location"`
		Samples   struct {
			Sample []struct {
				Name  string `xml:"name,attr"`
				Total string `xml:"MaxTotalBytes,attr"`
				Finds []struct {
					Path      string `xml:"path,attr"`
					PathMatch string `xml:"path_match,attr"`
					NameRegex string `xml:"name_regex,attr"`
				} `xml:"ntfs_find"`
			} `xml:"sample"`
		} `xml:"samples"`
	}
	if err := xml.Unmarshal(cfg, &doc); err != nil {
		t.Fatalf("%v\n%s", err, cfg)
	}
	if strings.Join(doc.Locations, ",") != "C:,D:" {
		t.Errorf("volumes : %v", doc.Locations)
	}
	found := map[string]bool{}
	for _, s := range doc.Samples.Sample {
		for _, f := range s.Finds {
			found[s.Name+" "+f.Path+f.PathMatch+" "+f.NameRegex] = true
		}
	}
	for _, want := range []string{
		SampleConfig + ` \Windows\System32\inetsrv\config\applicationHost.config `,
		SampleLogs + ` \WebLogs\W3SVC2\* (?!u_ex).*`,
		SampleLogs + ` \IISLogs\W3SVC1\*.ibl `,
		SampleFREB + ` \FREB\W3SVC2\* `,
		SampleContent + ` \Sites\Intranet\*.aspx `,
		SampleContent + ` \inetpub\wwwroot\bin\*.dll `,
	} {
		if !found[want] {
			t.Errorf("recherche absente : %q", want)
		}
	}
	for k := range found {
		if strings.Contains(k, `fs01`) || strings.Contains(k, `ftproot`) {
			t.Errorf("cible non collectable dans la configuration : %s", k)
		}
	}
}

func TestOtherLogsRegexDates(t *testing.T) {
	o := CollectOptions{From: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), To: time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)}
	re := regexp.MustCompile(`(?i)^` + strings.TrimPrefix(otherLogsRegex(o), `(?!u_ex)`) + `$`)
	for name, want := range map[string]bool{
		"ex261202.log": true, "u_in261201.log": true, "nc261203.log": true, "u_in261204.log": false, "in261130.log": false,
	} {
		if re.MatchString(name) != want {
			t.Errorf("%s : attendu %v", name, want)
		}
	}
	if !strings.HasPrefix(otherLogsRegex(o), `(?!u_ex)`) {
		t.Error("les journaux u_ex (déjà collectés par IIS_log) doivent être exclus")
	}
}

func TestSharedConfig(t *testing.T) {
	on := `<configuration><configurationRedirection enabled="true" path="\\cfg01\iis" /></configuration>`
	off := `<configuration><configurationRedirection enabled="false" path="\\cfg01\iis" /></configuration>`
	if SharedConfigPath([]byte(on)) != `\\cfg01\iis` || SharedConfigPath([]byte(off)) != "" {
		t.Error("redirection.config mal lue")
	}
	if got := env().Resolve(`\\cfg01\iis\`); got != `\\cfg01\iis` {
		t.Errorf("UNC : %q", got)
	}
}

// The root web.config is read on local volumes only: reading one on a
// share would make the server authenticate to it.
func TestSiteWebConfigLocalOnly(t *testing.T) {
	var read []string
	e := env()
	e.ReadFile = func(p string) ([]byte, error) {
		read = append(read, p)
		return []byte(`<configuration><system.webServer><httpLogging dontLog="true" /></system.webServer></configuration>`), nil
	}
	const cfg = `<configuration><system.applicationHost><sites>
	  <site name="Local" id="1"><application path="/"><virtualDirectory path="/" physicalPath="D:\Sites\Local" /></application></site>
	  <site name="Partage" id="2"><application path="/"><virtualDirectory path="/" physicalPath="\\fs01\web" /></application></site>
	</sites></system.applicationHost></configuration>`
	r, err := Analyze(e, []byte(cfg), "applicationHost.config")
	if err != nil {
		t.Fatal(err)
	}
	if len(read) != 1 || read[0] != `D:\Sites\Local\web.config` {
		t.Errorf("fichiers lus : %v", read)
	}
	if !r.Sites[0].DontLog || r.Sites[1].DontLog {
		t.Errorf("dontLog : %v %v", r.Sites[0].DontLog, r.Sites[1].DontLog)
	}
}
