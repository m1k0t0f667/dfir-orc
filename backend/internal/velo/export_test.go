package velo

import (
	"strings"
	"testing"
)

func TestServerVQL(t *testing.T) {
	req := BuildRequest{OS: "windows", Arch: "amd64", Certificate: "-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----",
		Artifacts: []ArtifactSel{{Name: "Generic.Client.Info"}, {Name: "Windows.Collectors.File", Params: map[string]string{"Root": `C:`, "collectionSpec": "Glob\nWindows\\Prefetch\\*.pf\n"}}}}
	if err := req.Normalize(); err != nil {
		t.Fatal(err)
	}
	vql, err := ServerVQL(req, "ined", "INED\nWindows")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`OS="Windows"`, `encryption_scheme="X509"`, `'''["Generic.Client.Info","Windows.Collectors.File"]'''`,
		`Windows\\Prefetch`, `opt_collector_filename="ined"`, "-- INED Windows\n"} {
		if !strings.Contains(vql, want) {
			t.Errorf("VQL sans %q:\n%s", want, vql)
		}
	}
	req.Artifacts[0].Params = map[string]string{"x": "'''"}
	if _, err := ServerVQL(req, "ined", "x"); err == nil {
		t.Error("''' doit être refusé")
	}
}

func TestSpecEncryption(t *testing.T) {
	r := BuildRequest{OS: "linux", Arch: "arm64", Password: "p"}
	if sp := r.Spec("c"); sp["EncryptionScheme"] != "Password" || sp["OS"] != "Linux" {
		t.Errorf("spec inattendue: %v", sp)
	}
	r.Certificate = "pem"
	if s, _ := r.Encryption(); s != "X509" {
		t.Errorf("le certificat doit primer: %s", s)
	}
}

func TestMemoryAcquisitionTimeouts(t *testing.T) {
	req := BuildRequest{OS: "windows", Arch: "amd64", Artifacts: []ArtifactSel{{Name: "Generic.Client.Info"}, {Name: MemoryAcquisitionArtifact}}}
	if err := req.Normalize(); err != nil {
		t.Fatal(err)
	}
	if req.Timeout != MemoryTimeout || req.ProgressTimeout != MemoryTimeout/2 {
		t.Fatalf("timeout = %d, progress = %d", req.Timeout, req.ProgressTimeout)
	}
	// A longer timeout chosen by the user is kept.
	req = BuildRequest{OS: "windows", Arch: "amd64", Timeout: 8 * 3600, Artifacts: []ArtifactSel{{Name: MemoryAcquisitionArtifact}}}
	_ = req.Normalize()
	if req.Timeout != 8*3600 {
		t.Fatalf("timeout = %d", req.Timeout)
	}
	// No memory artifact: defaults unchanged.
	req = BuildRequest{OS: "windows", Arch: "amd64", Artifacts: []ArtifactSel{{Name: "Generic.Client.Info"}}}
	_ = req.Normalize()
	if req.Timeout != 0 || req.ProgressTimeout != 1800 {
		t.Fatalf("timeout = %d, progress = %d", req.Timeout, req.ProgressTimeout)
	}
}
