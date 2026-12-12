package orc

import (
	"bytes"
	"errors"
)

// IISExtendedSamples are GetThis samples added to GetThis_Additional when a
// collector asks for the extended IIS / Exchange / SharePoint targets: what
// investigating a web server compromise needs and the stock configuration
// leaves out (web pages and scripts where web shells hide, compiled ASP.NET
// assemblies, IIS configuration history, HTTP.sys error logs, failed
// request traces, .NET machine-wide configuration).
const IISExtendedSamples = `
    <!-- DFIR Lab : cibles IIS / Exchange / SharePoint étendues -->
    <sample name="dfirlab_iis_config" MaxPerSampleBytes="20MB" MaxTotalBytes="100MB">
      <ntfs_find path_match="*\inetsrv\config\*.config" />
      <ntfs_find path_match="*\inetpub\history\*\applicationHost.config" />
      <ntfs_find path_match="*\Microsoft.NET\Framework*\Config\machine.config" />
      <ntfs_find path_match="*\Microsoft.NET\Framework*\Config\web.config" />
    </sample>

    <sample name="dfirlab_iis_httperr" MaxPerSampleBytes="50MB" MaxTotalBytes="500MB">
      <ntfs_find path_match="*\LogFiles\HTTPERR\*.log" />
    </sample>

    <sample name="dfirlab_iis_failed_requests" MaxPerSampleBytes="5MB" MaxTotalBytes="200MB">
      <ntfs_find path_match="*\inetpub\logs\FailedReqLogFiles\*.xml" />
    </sample>

    <sample name="dfirlab_web_scripts" MaxPerSampleBytes="5MB" MaxTotalBytes="500MB">
      <ntfs_find path_match="*\inetpub\*.aspx" />
      <ntfs_find path_match="*\inetpub\*.ashx" />
      <ntfs_find path_match="*\inetpub\*.asmx" />
      <ntfs_find path_match="*\inetpub\*.asax" />
      <ntfs_find path_match="*\inetpub\*.cshtml" />
      <ntfs_find path_match="*\inetpub\*.asp" />
      <ntfs_find path_match="*\inetpub\*.php" />
      <ntfs_find path_match="*\inetpub\*.jsp" />
      <ntfs_find path_match="*\Exchange Server\V15\FrontEnd\HttpProxy\*.aspx" />
      <ntfs_find path_match="*\Exchange Server\V15\FrontEnd\HttpProxy\*.ashx" />
      <ntfs_find path_match="*\Exchange Server\V15\ClientAccess\*.aspx" />
      <ntfs_find path_match="*\Web Server Extensions\1?\TEMPLATE\LAYOUTS\*.aspx" />
      <ntfs_find name="debug_dev.js" />
    </sample>

    <sample name="dfirlab_aspnet_temp" MaxPerSampleBytes="5MB" MaxTotalBytes="300MB">
      <ntfs_find path_match="*\Temporary ASP.NET Files\*.dll" />
      <ntfs_find path_match="*\Temporary ASP.NET Files\*.compiled" />
    </sample>
`

// AddIISSamples inserts IISExtendedSamples at the end of the <samples>
// element of a GetThis configuration.
func AddIISSamples(cfg []byte) ([]byte, error) {
	i := bytes.LastIndex(cfg, []byte("</samples>"))
	if i < 0 {
		return nil, errors.New("élément </samples> introuvable")
	}
	out := make([]byte, 0, len(cfg)+len(IISExtendedSamples))
	out = append(out, cfg[:i]...)
	out = append(out, IISExtendedSamples...)
	out = append(out, cfg[i:]...)
	return out, nil
}
