package webhook

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/fitbeard/radosgw-pod-identity-webhook/internal/config"
	"github.com/fitbeard/radosgw-pod-identity-webhook/internal/metrics"
	"github.com/fitbeard/radosgw-pod-identity-webhook/internal/tlsreload"
)

// Server coordinates the webhook HTTPS server and the observability HTTP server.
type Server struct {
	webhookSrv *http.Server
	metricsSrv *http.Server
	shutdown   time.Duration
	logger     *slog.Logger
}

// NewServer constructs both HTTP servers with hardened timeouts and TLS settings.
func NewServer(
	cfg config.Config,
	admissionHandler http.Handler,
	reloader *tlsreload.Reloader,
	met *metrics.Metrics,
	readyChecks []func() bool,
	logger *slog.Logger,
) (*Server, error) {
	tlsMin, err := config.ParseTLSMinVersion(cfg.TLSMinVersion)
	if err != nil {
		return nil, err
	}

	webhookMux := http.NewServeMux()
	webhookMux.Handle("/mutate", admissionHandler)

	webhookSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           webhookMux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		TLSConfig: &tls.Config{
			MinVersion:     tlsMin,
			GetCertificate: reloader.GetCertificate,
		},
	}

	metricsMux := http.NewServeMux()
	metricsMux.Handle("/metrics", met.Handler())
	metricsMux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	metricsMux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		for _, check := range readyChecks {
			if !check() {
				http.Error(w, "not ready", http.StatusServiceUnavailable)
				return
			}
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})

	metricsSrv := &http.Server{
		Addr:              cfg.MetricsAddr,
		Handler:           metricsMux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	return &Server{
		webhookSrv: webhookSrv,
		metricsSrv: metricsSrv,
		shutdown:   cfg.ShutdownTimeout,
		logger:     logger,
	}, nil
}

// Run starts both servers and gracefully shuts them down when ctx is cancelled.
func (s *Server) Run(ctx context.Context) error {
	errCh := make(chan error, 2)

	go func() {
		if s.logger != nil {
			s.logger.Info("starting observability server", "addr", s.metricsSrv.Addr)
		}
		if err := s.metricsSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("observability server: %w", err)
		}
	}()

	go func() {
		if s.logger != nil {
			s.logger.Info("starting admission webhook server", "addr", s.webhookSrv.Addr)
		}
		// Certs are supplied dynamically by TLSConfig.GetCertificate.
		if err := s.webhookSrv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("webhook server: %w", err)
		}
	}()

	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-errCh:
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), s.shutdown)
	defer cancel()

	if s.logger != nil {
		s.logger.Info("shutting down servers", "timeout", s.shutdown.String())
	}

	if err := s.webhookSrv.Shutdown(shutdownCtx); err != nil {
		runErr = errors.Join(runErr, fmt.Errorf("shutdown webhook server: %w", err))
	}
	if err := s.metricsSrv.Shutdown(shutdownCtx); err != nil {
		runErr = errors.Join(runErr, fmt.Errorf("shutdown observability server: %w", err))
	}
	return runErr
}
