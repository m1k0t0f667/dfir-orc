package orc

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// WebConfTool is the Windows executable (cmd/dfirlab-webconf, built for
// windows/386) the collector runs to read the IIS configuration of the
// server it collects. It ships in the DFIR Lab image, in WinToolsDir.
const WebConfTool = "dfirlab-webconf.exe"

// webConfArchive is the embedded 7z resource holding WebConfTool.
const webConfArchive = "DFIRLab"

// webConfGetThis is where WebConfTool writes the GetThis configuration the
// next command runs (ORC expands %windir% in the configuration path). Only
// administrators can create entries in %windir% (unlike Windows\Temp or
// ProgramData), so the path cannot be prepared by an unprivileged user,
// even if the tool fails and GetThis runs anyway. %windir% is also the same
// for the 32-bit tool and the 64-bit ORC (%ProgramFiles% is not). The tool
// recreates the directory with an ACL limited to SYSTEM and Administrators;
// the last command of the archive removes it.
const (
	webConfDir     = `%windir%\DFIRLab_WebConf`
	webConfGetThis = webConfDir + `\GetThis.xml`
)

// WebConfArchiveKeyword identifies the added archive in the configuration.
const WebConfArchiveKeyword = "DFIRLab_WebConf"

// webConfArchiveXML is the archive appended to ORC_config.xml. Commands run
// one after another (concurrency 1, queue="flush"): the tool writes the
// GetThis configuration, GetThis collects what it targets, the
// configuration file is deleted. The archive is optional: a failure (no
// IIS, blocked tool) does not fail the collection.
func webConfArchiveXML(o IISLogOptions) string {
	args := "/getthis=" + webConfGetThis
	if o.Unlimited {
		args += " /unlimited"
	}
	if !o.From.IsZero() {
		args += " /from=" + o.From.Format(time.DateOnly)
	}
	if !o.To.IsZero() {
		args += " /to=" + o.To.Format(time.DateOnly)
	}
	return `
    <!-- DFIR Lab : collecte guidée par la configuration IIS du serveur (ADR 0026) -->
    <archive name="ORC_{SystemType}_{FullComputerName}_WebConf.7z" keyword="` + WebConfArchiveKeyword + `" concurrency="1" repeat="Once" compression="normal" archive_timeout="240" optional="yes">

        <command keyword="capsule">
            <execute name="type" run="%windir%\System32\cmd.exe" />
            <argument>/c "rem"</argument>
            <output name="Capsule#{SystemType}#{FullComputerName}#{TimeStamp}#{RunId}.txt" source="StdOutErr" />
        </command>

        <command keyword="WebConf" timeout="10">
            <execute name="` + WebConfTool + `" run="7z:#` + webConfArchive + `|` + WebConfTool + `" />
            <argument>` + args + `</argument>
            <output name="webconf.json" source="File" argument="/report={FileName}" />
            <output name="webconf.log" source="StdOutErr" />
        </command>

        <command keyword="GetThis_WebConf" queue="flush">
            <execute name="Orc.exe" run="self:#GetThis" />
            <argument>/config=` + webConfGetThis + ` /log:console,level=critical,backtrace=critical</argument>
            <output name="GetThis_WebConf.7z" source="File" argument="/out={FileName}" />
            <output name="GetThis_WebConf.log" source="StdOutErr" />
            <output name="GetThis_WebConf.dev.log" source="File" argument="/log:file,output={FileName},level=info,backtrace=error" />
        </command>

        <command keyword="WebConf_cleanup" queue="flush">
            <execute name="cmd.exe" run="%windir%\System32\cmd.exe" />
            <argument>/c rmdir /s /q "` + webConfDir + `"</argument>
            <output name="WebConf_cleanup.log" source="StdOutErr" />
        </command>
    </archive>
`
}

// AddWebConfArchive appends the IIS configuration archive at the end of the
// <wolf> element, after the stock archives.
func AddWebConfArchive(cfg []byte, o IISLogOptions) ([]byte, error) {
	i := bytes.LastIndex(cfg, []byte("</wolf>"))
	if i < 0 {
		return nil, errors.New("élément </wolf> introuvable")
	}
	add := webConfArchiveXML(o)
	out := make([]byte, 0, len(cfg)+len(add))
	out = append(out, cfg[:i]...)
	out = append(out, add...)
	out = append(out, cfg[i:]...)
	return out, nil
}

// webConfToolPath returns the tool's path in dir, or an error saying why
// the collector is built without it.
func webConfToolPath(dir string) (string, error) {
	if dir == "" {
		return "", errors.New("répertoire des outils Windows non configuré (WINTOOLS_DIR)")
	}
	p := filepath.Join(dir, WebConfTool)
	st, err := os.Stat(p)
	if err != nil || !st.Mode().IsRegular() {
		return "", fmt.Errorf("%s absent de %s", WebConfTool, dir)
	}
	return p, nil
}
