package tlsreload

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// Reloader maintains an atomically updated TLS certificate loaded from disk,
// safe for Kubernetes Secret atomic symlink rotations (e.g., cert-manager).
type Reloader struct {
	certFile string
	keyFile  string
	interval time.Duration
	logger   *slog.Logger

	onLoaded func(notAfter time.Time)
	onError  func()

	cert     atomic.Pointer[tls.Certificate]
	mu       sync.Mutex
	lastHash [sha256.Size]byte
	hasHash  bool
}

// New creates a Reloader and performs an initial certificate load.
func New(
	certFile, keyFile string,
	interval time.Duration,
	onLoaded func(notAfter time.Time),
	onError func(),
	logger *slog.Logger,
) (*Reloader, error) {
	r := &Reloader{
		certFile: certFile,
		keyFile:  keyFile,
		interval: interval,
		onLoaded: onLoaded,
		onError:  onError,
		logger:   logger,
	}
	if err := r.Reload(); err != nil {
		return nil, err
	}
	return r, nil
}

// GetCertificate satisfies tls.Config.GetCertificate without taking locks.
func (r *Reloader) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	c := r.cert.Load()
	if c == nil {
		return nil, errors.New("no TLS certificate loaded")
	}
	return c, nil
}

// IsLoaded reports whether a valid TLS certificate is currently active.
func (r *Reloader) IsLoaded() bool {
	return r.cert.Load() != nil
}

// Reload reads certFile and keyFile, swapping the active certificate only if
// content changed and the new pair is valid.
func (r *Reloader) Reload() error {
	r.mu.Lock()
	defer r.mu.Unlock()

	certPEM, err := os.ReadFile(r.certFile)
	if err != nil {
		return fmt.Errorf("read TLS cert %s: %w", r.certFile, err)
	}
	keyPEM, err := os.ReadFile(r.keyFile)
	if err != nil {
		return fmt.Errorf("read TLS key %s: %w", r.keyFile, err)
	}

	h := sha256.New()
	h.Write(certPEM)
	h.Write([]byte{0})
	h.Write(keyPEM)
	var sum [sha256.Size]byte
	copy(sum[:], h.Sum(nil))

	if r.hasHash && sum == r.lastHash {
		return nil
	}

	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return fmt.Errorf("parse TLS key pair: %w", err)
	}

	var notAfter time.Time
	if len(pair.Certificate) > 0 {
		if leaf, parseErr := x509.ParseCertificate(pair.Certificate[0]); parseErr == nil {
			pair.Leaf = leaf
			notAfter = leaf.NotAfter
		}
	}

	r.cert.Store(&pair)
	r.lastHash = sum
	r.hasHash = true

	if r.onLoaded != nil && !notAfter.IsZero() {
		r.onLoaded(notAfter)
	}
	if r.logger != nil {
		r.logger.Info("loaded TLS certificate",
			"certFile", r.certFile,
			"notAfter", notAfter.UTC().Format(time.RFC3339),
		)
	}
	return nil
}

// Run polls for certificate updates until ctx is cancelled.
func (r *Reloader) Run(ctx context.Context) {
	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := r.Reload(); err != nil {
				if r.logger != nil {
					r.logger.Error("failed to reload TLS certificate; keeping existing certificate", "error", err)
				}
				if r.onError != nil {
					r.onError()
				}
			}
		}
	}
}
