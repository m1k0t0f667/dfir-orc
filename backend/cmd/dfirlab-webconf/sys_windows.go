//go:build windows

package main

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// inetsrvConfigDir is %windir%\System32\inetsrv\config, read through
// Sysnative from a 32-bit process (WOW64 redirects System32).
func inetsrvConfigDir() string {
	win := os.Getenv("SystemRoot")
	if win == "" {
		win = `C:\Windows`
	}
	sysnative := filepath.Join(win, "Sysnative")
	if st, err := os.Stat(sysnative); err == nil && st.IsDir() {
		return filepath.Join(sysnative, "inetsrv", "config")
	}
	return filepath.Join(win, "System32", "inetsrv", "config")
}

// httpErrSettings reads HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters
// (ErrorLoggingDir, EnableErrorLogging). ok is false when the key is absent.
func httpErrSettings() (dir string, enabled bool, ok bool) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\HTTP\Parameters`,
		registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return "", true, false
	}
	defer k.Close()
	enabled = true
	if v, _, err := k.GetIntegerValue("EnableErrorLogging"); err == nil && v == 0 {
		enabled = false
	}
	if v, _, err := k.GetStringValue("ErrorLoggingDir"); err == nil {
		dir = v
	}
	return dir, enabled, true
}

// fsType returns the file system of a volume ("D:"): NTFS, ReFS, FAT32...
func fsType(vol string) string {
	root, err := windows.UTF16PtrFromString(strings.TrimRight(vol, `\`) + `\`)
	if err != nil {
		return ""
	}
	name := make([]uint16, windows.MAX_PATH+1)
	if err := windows.GetVolumeInformation(root, nil, 0, nil, nil, nil, &name[0], uint32(len(name))); err != nil {
		return ""
	}
	return windows.UTF16ToString(name)
}
