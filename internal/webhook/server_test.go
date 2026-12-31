package webhook

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fitbeard/radosgw-pod-identity-webhook/internal/config"
	"github.com/fitbeard/radosgw-pod-identity-webhook/internal/metrics"
	"github.com/fitbeard/radosgw-pod-identity-webhook/internal/mutator"
	"github.com/fitbeard/radosgw-pod-identity-webhook/internal/resolver"
	"github.com/fitbeard/radosgw-pod-identity-webhook/internal/tlsreload"
)

func writeTestCertFiles(t *testing.T) (certFile, keyFile string, certPEM []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "webhook.local"},
		DNSNames:     []string{"webhook.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	dir := t.TempDir()
	certFile = filepath.Join(dir, "tls.crt")
	keyFile = filepath.Join(dir, "tls.key")
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile, certPEM
}

func TestServerObservabilityAndTLS13Enforcement(t *testing.T) {
	certFile, keyFile, certPEM := writeTestCertFiles(t)

	cfg := config.Default()
	cfg.TLSCertFile = certFile
	cfg.TLSKeyFile = keyFile
	cfg.TLSMinVersion = "1.3"

	met := metrics.New()
	reloader, err := tlsreload.New(certFile, keyFile, time.Hour, met.SetTLSCertExpiry, nil, nil)
	if err != nil {
		t.Fatalf("tlsreload.New: %v", err)
	}

	var ready atomic.Bool
	h := NewHandler(resolver.New(cfg, &fakeSAStore{}, nil), mutator.New(cfg), met, nil)
	srv, err := NewServer(cfg, h, reloader, met, []func() bool{reloader.IsLoaded, ready.Load}, nil)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// /healthz -> 200
	rec := httptest.NewRecorder()
	srv.metricsSrv.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/healthz = %d, want 200", rec.Code)
	}

	// /readyz -> 503 before ready
	rec = httptest.NewRecorder()
	srv.metricsSrv.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz before ready = %d, want 503", rec.Code)
	}

	// /readyz -> 200 after ready
	ready.Store(true)
	rec = httptest.NewRecorder()
	srv.metricsSrv.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/readyz after ready = %d, want 200", rec.Code)
	}

	// /metrics -> contains custom webhook metrics
	rec = httptest.NewRecorder()
	srv.metricsSrv.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "radosgw_webhook_build_info") {
		t.Fatalf("/metrics status=%d missing radosgw_webhook_build_info", rec.Code)
	}

	// Verify TLS 1.2 is rejected and TLS 1.3 succeeds over an in-memory net.Pipe.
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)

	handshake := func(clientCfg *tls.Config) (uint16, error) {
		cConn, sConn := net.Pipe()
		defer func() { _ = cConn.Close() }()
		defer func() { _ = sConn.Close() }()

		serverErr := make(chan error, 1)
		go func() {
			ts := tls.Server(sConn, srv.webhookSrv.TLSConfig.Clone())
			serverErr <- ts.Handshake()
			_ = ts.Close()
		}()

		tc := tls.Client(cConn, clientCfg)
		err := tc.Handshake()
		ver := tc.ConnectionState().Version
		_ = tc.Close()
		if sErr := <-serverErr; err == nil && sErr != nil {
			err = sErr
		}
		return ver, err
	}

	if _, err := handshake(&tls.Config{ //nolint:gosec // intentionally testing TLS 1.2 rejection against TLS 1.3 server
		ServerName: "webhook.local",
		RootCAs:    pool,
		MaxVersion: tls.VersionTLS12,
	}); err == nil {
		t.Fatal("expected TLS 1.2 handshake to fail when tls-min-version=1.3")
	}

	ver, err := handshake(&tls.Config{
		ServerName: "webhook.local",
		RootCAs:    pool,
		MinVersion: tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("TLS 1.3 handshake failed: %v", err)
	}
	if ver != tls.VersionTLS13 {
		t.Fatalf("negotiated TLS version = %#x, want TLS 1.3 (%#x)", ver, tls.VersionTLS13)
	}
}
