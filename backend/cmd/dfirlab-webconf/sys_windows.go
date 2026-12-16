//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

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

// privateDirSDDL: owner Administrators, full control for SYSTEM and
// Administrators only, not inherited from Windows\Temp.
const privateDirSDDL = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// writePrivateFile writes p in a directory only SYSTEM and Administrators
// can modify. Its parent is %windir%, where only administrators create
// entries; a leftover of an earlier run (directory, file or link) is still
// moved aside rather than trusted, then the directory is created with a
// restrictive ACL and the file with exclusive creation.
func writePrivateFile(p string, b []byte) error {
	dir := filepath.Dir(p)
	if err := moveAside(dir); err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(privateDirSDDL)
	if err != nil {
		return err
	}
	name, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	if err := windows.CreateDirectory(name, sa); err != nil {
		return fmt.Errorf("création de %s : %w", dir, err)
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// moveAside renames an existing entry (directory, file or reparse point)
// out of the way. Renaming a link moves the link, not its target.
func moveAside(p string) error {
	if _, err := os.Lstat(p); os.IsNotExist(err) {
		return nil
	}
	aside := fmt.Sprintf("%s.old-%d", p, time.Now().UnixNano())
	if err := os.Rename(p, aside); err != nil {
		return fmt.Errorf("%s existe déjà et ne peut pas être écarté : %w", p, err)
	}
	return nil
}
