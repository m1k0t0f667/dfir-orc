// Package sealing handles the X.509 certificates used to seal (encrypt)
// Velociraptor collections, and recovers the session password of a sealed
// collection from its metadata.json with the matching private key.
package sealing

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"strings"
	"time"
)

type CertInfo struct {
	PEM         string
	Fingerprint string // sha256 of the DER certificate
	Subject     string
	NotAfter    time.Time
	PublicKey   *rsa.PublicKey
}

// ParseCertificate validates a PEM certificate with an RSA public key.
func ParseCertificate(s string) (*CertInfo, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(s)))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("certificat PEM attendu (-----BEGIN CERTIFICATE-----)")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("certificat invalide : %w", err)
	}
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("seuls les certificats RSA sont supportés par Velociraptor")
	}
	sum := sha256.Sum256(cert.Raw)
	return &CertInfo{
		PEM:         string(pem.EncodeToMemory(block)),
		Fingerprint: hex.EncodeToString(sum[:]),
		Subject:     cert.Subject.String(),
		NotAfter:    cert.NotAfter,
		PublicKey:   pub,
	}, nil
}

// ParsePrivateKey accepts PKCS#1 or PKCS#8 RSA keys.
func ParsePrivateKey(s string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(s)))
	if block == nil || !strings.Contains(block.Type, "PRIVATE KEY") {
		return nil, errors.New("clé privée PEM attendue")
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("clé privée invalide : %w", err)
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("clé privée RSA attendue")
	}
	return rk, nil
}

// CheckPair verifies that the private key belongs to the certificate.
func CheckPair(cert *CertInfo, key *rsa.PrivateKey) error {
	if cert.PublicKey.N.Cmp(key.N) != 0 || cert.PublicKey.E != key.E {
		return errors.New("la clé privée ne correspond pas au certificat")
	}
	return nil
}

// Key is a certificate with its (optional) private key.
type Key struct {
	ID          int64
	Name        string
	Certificate string
	PrivateKey  string
}

// Metadata is the metadata.json written next to data.zip by sealed
// Velociraptor collectors.
type Metadata struct {
	EncryptedPass json.RawMessage `json:"EncryptedPass"`
	Scheme        string          `json:"Scheme"`
	PublicKey     string          `json:"PublicKey"`
}

func (m *Metadata) cipher() ([]byte, error) {
	var s string
	if err := json.Unmarshal(m.EncryptedPass, &s); err == nil {
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding} {
			if b, err := enc.DecodeString(s); err == nil {
				return b, nil
			}
		}
		if b, err := hex.DecodeString(s); err == nil {
			return b, nil
		}
		return []byte(s), nil
	}
	var b []byte
	if err := json.Unmarshal(m.EncryptedPass, &b); err == nil {
		return b, nil
	}
	return nil, errors.New("EncryptedPass illisible")
}

// SessionPassword finds the key matching the collection's certificate and
// decrypts the session password. It returns the name of the key used.
func SessionPassword(metaJSON []byte, keys []Key) (string, string, error) {
	// Velociraptor writes metadata.json as a one-element array.
	var m Metadata
	var arr []Metadata
	if err := json.Unmarshal(metaJSON, &arr); err == nil && len(arr) > 0 {
		m = arr[0]
	} else if err := json.Unmarshal(metaJSON, &m); err != nil {
		return "", "", fmt.Errorf("metadata.json invalide : %w", err)
	}
	if len(m.EncryptedPass) == 0 || string(m.EncryptedPass) == "null" {
		return "", "", errors.New("collecte non scellée par certificat")
	}
	ct, err := m.cipher()
	if err != nil {
		return "", "", err
	}
	var target *CertInfo
	if m.PublicKey != "" {
		target, _ = ParseCertificate(m.PublicKey)
	}
	tried := 0
	for _, k := range keys {
		if k.PrivateKey == "" {
			continue
		}
		cert, err := ParseCertificate(k.Certificate)
		if err != nil {
			continue
		}
		if target != nil && cert.Fingerprint != target.Fingerprint {
			continue
		}
		priv, err := ParsePrivateKey(k.PrivateKey)
		if err != nil {
			continue
		}
		tried++
		if pass, err := decrypt(priv, ct); err == nil {
			return pass, k.Name, nil
		}
	}
	if tried == 0 {
		if target != nil {
			return "", "", fmt.Errorf("aucune clé privée enregistrée pour le certificat %s (%s…)", target.Subject, target.Fingerprint[:16])
		}
		return "", "", errors.New("aucune clé privée enregistrée")
	}
	return "", "", errors.New("impossible de déchiffrer le mot de passe de session avec les clés enregistrées")
}

func decrypt(priv *rsa.PrivateKey, ct []byte) (string, error) {
	for _, h := range []func() hash.Hash{sha512.New, sha256.New, sha1.New} {
		if out, err := rsa.DecryptOAEP(h(), rand.Reader, priv, ct, nil); err == nil {
			return string(out), nil
		}
	}
	if out, err := rsa.DecryptPKCS1v15(rand.Reader, priv, ct); err == nil {
		return string(out), nil
	}
	return "", errors.New("déchiffrement RSA impossible")
}
