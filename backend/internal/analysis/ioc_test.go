package analysis

import "testing"

func TestGuessIOCType(t *testing.T) {
	cases := map[string]string{
		"164.2.243.21":                     IOCIP,
		"2001:db8::1":                      IOCIP,
		"d41d8cd98f00b204e9800998ecf8427e": IOCHash,
		"https://evil.example.com/a.php":   IOCURL,
		"/var/www/html/93/model/shell.php": IOCPath,
		`C:\Windows\Temp\x.exe`:            IOCPath,
		"shell.php":                        IOCFilename,
		"evil-domain.example.org":          IOCDomain,
		"Mozilla/5.0 zgrab":                IOCPath,
		"svc_backup":                       IOCString,
	}
	for in, want := range cases {
		if got := GuessIOCType(in); got != want {
			t.Errorf("GuessIOCType(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestRefangAndNormalize(t *testing.T) {
	if got := Refang("hxxps://evil[.]example[.]com/x"); got != "https://evil.example.com/x" {
		t.Errorf("Refang = %q", got)
	}
	if v, err := NormalizeIOC(IOCDomain, "Evil[.]Example.COM."); err != nil || v != "evil.example.com" {
		t.Errorf("domain = %q %v", v, err)
	}
	if v, err := NormalizeIOC(IOCHash, "D41D8CD98F00B204E9800998ECF8427E"); err != nil || v != "d41d8cd98f00b204e9800998ecf8427e" {
		t.Errorf("hash = %q %v", v, err)
	}
	for typ, bad := range map[string]string{IOCIP: "999.1.1.1", IOCHash: "abcd", IOCDomain: "not a domain", IOCString: "ab"} {
		if _, err := NormalizeIOC(typ, bad); err == nil {
			t.Errorf("NormalizeIOC(%s, %q) accepted", typ, bad)
		}
	}
}

func TestIOCMatchPatterns(t *testing.T) {
	op, pat := IOCMatch(IOCIP, "10.1.2.3")
	if op != "~" || pat != `(?<![0-9.])10\.1\.2\.3(?![0-9]|\.[0-9])` {
		t.Errorf("ip: %s %s", op, pat)
	}
	if op, pat := IOCMatch(IOCString, "100%_x"); op != "ILIKE" || pat != `%100\%\_x%` {
		t.Errorf("string: %s %s", op, pat)
	}
	if _, pat := IOCMatch(IOCDomain, "a.b"); pat != `(?<![a-z0-9-])a\.b(?![a-z0-9-]|\.[a-z0-9])` {
		t.Errorf("domain: %s", pat)
	}
}
