package sealing

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

func newPair(t *testing.T) (string, string) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	cert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	key := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}))
	return cert, key
}

func TestSessionPassword(t *testing.T) {
	cert, key := newPair(t)
	otherCert, otherKey := newPair(t)
	ci, err := ParseCertificate(cert)
	if err != nil {
		t.Fatal(err)
	}
	pk, _ := ParsePrivateKey(key)
	if err := CheckPair(ci, pk); err != nil {
		t.Fatal(err)
	}
	ok, _ := ParsePrivateKey(otherKey)
	if CheckPair(ci, ok) == nil {
		t.Fatal("mismatched pair accepted")
	}
	ct, err := rsa.EncryptOAEP(sha512.New(), rand.Reader, ci.PublicKey, []byte("deadbeefcafe"), nil)
	if err != nil {
		t.Fatal(err)
	}
	meta, _ := json.Marshal(map[string]any{"EncryptedPass": base64.StdEncoding.EncodeToString(ct), "Scheme": "X509", "PublicKey": cert})
	pass, name, err := SessionPassword(meta, []Key{
		{Name: "other", Certificate: otherCert, PrivateKey: otherKey},
		{Name: "good", Certificate: cert, PrivateKey: key},
	})
	if err != nil || pass != "deadbeefcafe" || name != "good" {
		t.Fatalf("%q %q %v", pass, name, err)
	}
	// Real collectors write a one-element array.
	arr := append(append([]byte("["), meta...), ']')
	if pass, _, err := SessionPassword(arr, []Key{{Name: "good", Certificate: cert, PrivateKey: key}}); err != nil || pass != "deadbeefcafe" {
		t.Fatalf("array form: %q %v", pass, err)
	}
	if _, _, err := SessionPassword(meta, []Key{{Name: "nokey", Certificate: cert}}); err == nil {
		t.Fatal("expected error without private key")
	}
}
