package analysis

import (
	"context"
	"testing"

	"github.com/hbriffaux/dfir-orc/backend/internal/cases"
	"github.com/hbriffaux/dfir-orc/backend/internal/casestest"
)

func TestHostnameAndRegistryIOCs(t *testing.T) {
	norm := []struct{ typ, in, want string }{
		{IOCHostname, `WKS-042`, "wks-042"},
		{IOCHostname, `\\SRV-FILES01`, "srv-files01"},
		{IOCHostname, `DC01.corp.local.`, "dc01.corp.local"},
		{IOCRegistry, `HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run\evil`, `HKLM\Software\Microsoft\Windows\CurrentVersion\Run\evil`},
		{IOCRegistry, `\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Services\evilsvc\`, `HKLM\SYSTEM\CurrentControlSet\Services\evilsvc`},
		{IOCRegistry, `hkcu:/Software/Evil`, `HKCU\Software\Evil`},
		{IOCRegistry, `Software\Classes\ms-settings\shell\open\command`, `Software\Classes\ms-settings\shell\open\command`},
	}
	for _, c := range norm {
		got, err := NormalizeIOC(c.typ, c.in)
		if err != nil || got != c.want {
			t.Errorf("NormalizeIOC(%s, %q) = %q, %v; want %q", c.typ, c.in, got, err, c.want)
		}
	}
	for _, c := range []struct{ typ, in string }{{IOCHostname, "bad host"}, {IOCHostname, "a/b/c"}, {IOCRegistry, "HKLM"}, {IOCRegistry, `HKEY_USERS\`}} {
		if _, err := NormalizeIOC(c.typ, c.in); err == nil {
			t.Errorf("NormalizeIOC(%s, %q) accepted", c.typ, c.in)
		}
	}
	if g := GuessIOCType(`HKLM\Software\Evil`); g != IOCRegistry {
		t.Errorf("guess registry: %s", g)
	}
	if g := GuessIOCType(`C:\Windows\evil.exe`); g != IOCPath {
		t.Errorf("guess path: %s", g)
	}
	for in, want := range map[string]string{"user_account": IOCUser, "USER": IOCUser, "registery": IOCRegistry, "regkey": IOCRegistry,
		"host": IOCHostname, "hostname": IOCHostname, "nope": ""} {
		if got := CanonicalIOCType(in); got != want {
			t.Errorf("CanonicalIOCType(%q) = %q, want %q", in, got, want)
		}
	}
	if op, pat := IOCMatch(IOCRegistry, `HKLM\Software\Evil_1`); op != "ILIKE" || pat != `%Software\\Evil\_1%` {
		t.Errorf("registry: %s %s", op, pat)
	}
}

// The patterns use lookbehinds, which only PostgreSQL evaluates.
func TestIntegrationIOCTypeMatching(t *testing.T) {
	pool := casestest.Empty(t)
	tests := []struct {
		typ, ioc, text string
		hit            bool
	}{
		{IOCHostname, "wks-042", `Logon from WKS-042 (10.0.0.4)`, true},
		{IOCHostname, "wks-042", `\\wks-042\c$\Windows\Temp\a.exe`, true},
		{IOCHostname, "wks-042", `connect wks-042.corp.local:445`, true},
		{IOCHostname, "wks-042", `account WKS-042$ logged on`, true},
		{IOCHostname, "wks-042", `WKS-0420 logon`, false},
		{IOCHostname, "wks-042", `old-wks-042 logon`, false},
		{IOCHostname, "wks-042", `backup.wks-042.corp`, false},
		{IOCRegistry, `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`, `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run evil=c:\x.exe`, true},
		{IOCRegistry, `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`, `ROOT\Microsoft\Windows\CurrentVersion\Run`, false},
		{IOCRegistry, `HKCU\Software\Classes\ms-settings`, `NTUSER.DAT: \Software\Classes\ms-settings\shell\open\command`, true},
	}
	for _, c := range tests {
		op, pat := IOCMatch(c.typ, c.ioc)
		var hit bool
		if err := pool.QueryRow(context.Background(), `SELECT $1::text `+op+` $2`, c.text, pat).Scan(&hit); err != nil {
			t.Fatal(err)
		}
		if hit != c.hit {
			t.Errorf("%s %q in %q: got %v, want %v", c.typ, c.ioc, c.text, hit, c.hit)
		}
	}
	// The new types pass the table constraints.
	m := casestest.New(t)
	c := casestest.Case(t, m, "types")
	for _, typ := range []string{IOCHostname, IOCRegistry} {
		mustExec(t, m.DB, `INSERT INTO iocs (type, value) VALUES ($1, 'test-value')`, typ)
		casestest.Item(t, m, c, cases.IOC, `INSERT INTO iocs (id, type, value) VALUES ($1, $2, 'test-value')`, typ)
	}
}
