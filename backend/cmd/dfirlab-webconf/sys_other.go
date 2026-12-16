//go:build !windows

package main

// The tool only makes sense on Windows; these stubs let the package build
// (and its logic be tested) elsewhere.

func inetsrvConfigDir() string { return `C:\Windows\System32\inetsrv\config` }

func httpErrSettings() (string, bool, bool) { return "", true, false }

func fsType(string) string { return "" }

func writePrivateFile(p string, b []byte) error { return writeFile(p, b) }
