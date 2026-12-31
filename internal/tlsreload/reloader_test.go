package tlsreload

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func generateSelfSignedCert(t *testing.T, cn string, notAfter time.Time) (certPEM, keyPEM []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

func TestReloaderLoadsRotatesAndPreservesOnFailure(t *testing.T) {
	dir := t.TempDir()
	certFile := filepath.Join(dir, "tls.crt")
	keyFile := filepath.Join(dir, "tls.key")

	expiry1 := time.Now().Add(24 * time.Hour).Truncate(time.Second)
	c1, k1 := generateSelfSignedCert(t, "v1.webhook", expiry1)
	if err := os.WriteFile(certFile, c1, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, k1, 0o600); err != nil {
		t.Fatal(err)
	}

	var loadedExpiry time.Time
	r, err := New(certFile, keyFile, time.Hour, func(na time.Time) { loadedExpiry = na }, nil, nil)
	if err != nil {
		t.Fatalf("New error: %v", err)
	}
	if !r.IsLoaded() {
		t.Fatal("expected IsLoaded() == true")
	}
	cert, err := r.GetCertificate(nil)
	if err != nil || cert.Leaf == nil || cert.Leaf.Subject.CommonName != "v1.webhook" {
		t.Fatalf("got cert=%v err=%v", cert, err)
	}
	if !loadedExpiry.Equal(expiry1.UTC()) {
		t.Fatalf("loadedExpiry=%v, want %v", loadedExpiry, expiry1.UTC())
	}

	// Corrupt key temporarily — reload must fail while preserving v1 certificate.
	if err := os.WriteFile(keyFile, []byte("not-a-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.Reload(); err == nil {
		t.Fatal("expected reload error on corrupted key")
	}
	cert, _ = r.GetCertificate(nil)
	if cert.Leaf.Subject.CommonName != "v1.webhook" {
		t.Fatalf("expected v1 cert preserved, got %q", cert.Leaf.Subject.CommonName)
	}

	// Rotate to v2.
	expiry2 := time.Now().Add(48 * time.Hour).Truncate(time.Second)
	c2, k2 := generateSelfSignedCert(t, "v2.webhook", expiry2)
	if err := os.WriteFile(certFile, c2, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, k2, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.Reload(); err != nil {
		t.Fatalf("v2 reload error: %v", err)
	}
	cert, _ = r.GetCertificate(nil)
	if cert.Leaf.Subject.CommonName != "v2.webhook" {
		t.Fatalf("expected v2 cert, got %q", cert.Leaf.Subject.CommonName)
	}
}
