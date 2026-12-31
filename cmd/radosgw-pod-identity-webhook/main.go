package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/fitbeard/radosgw-pod-identity-webhook/internal/buildinfo"
	"github.com/fitbeard/radosgw-pod-identity-webhook/internal/config"
	"github.com/fitbeard/radosgw-pod-identity-webhook/internal/metrics"
	"github.com/fitbeard/radosgw-pod-identity-webhook/internal/mutator"
	"github.com/fitbeard/radosgw-pod-identity-webhook/internal/resolver"
	"github.com/fitbeard/radosgw-pod-identity-webhook/internal/tlsreload"
	"github.com/fitbeard/radosgw-pod-identity-webhook/internal/webhook"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	cfg := config.Default()
	var showVersion bool
	var tokenFileModeStr string

	flag.BoolVar(&showVersion, "version", false, "Print version information and exit")
	flag.StringVar(&cfg.ListenAddr, "listen-addr", cfg.ListenAddr, "Webhook HTTPS listen address")
	flag.StringVar(&cfg.MetricsAddr, "metrics-addr", cfg.MetricsAddr, "Observability HTTP listen address (/metrics, /healthz, /readyz)")
	flag.StringVar(&cfg.TLSCertFile, "tls-cert-file", cfg.TLSCertFile, "Path to TLS server certificate PEM")
	flag.StringVar(&cfg.TLSKeyFile, "tls-key-file", cfg.TLSKeyFile, "Path to TLS server private key PEM")
	flag.StringVar(&cfg.TLSMinVersion, "tls-min-version", cfg.TLSMinVersion, "Minimum TLS version (1.2 or 1.3)")
	flag.DurationVar(&cfg.TLSReloadInterval, "tls-reload-interval", cfg.TLSReloadInterval, "Interval for checking TLS cert/key file updates")
	flag.DurationVar(&cfg.ShutdownTimeout, "shutdown-timeout", cfg.ShutdownTimeout, "Graceful HTTP shutdown timeout")
	flag.StringVar(&cfg.Kubeconfig, "kubeconfig", "", "Path to kubeconfig (uses in-cluster config when empty)")

	flag.StringVar(&cfg.AnnotationPrefix, "annotation-prefix", cfg.AnnotationPrefix, "Annotation key prefix")
	flag.StringVar(&cfg.TokenAudience, "token-audience", cfg.TokenAudience, "Default projected ServiceAccount JWT audience")
	flag.StringVar(&cfg.TokenMountPath, "token-mount-path", cfg.TokenMountPath, "Mount directory for projected ServiceAccount JWT")
	flag.StringVar(&cfg.TokenFilename, "token-filename", cfg.TokenFilename, "Filename for projected ServiceAccount JWT")
	flag.Int64Var(&cfg.TokenExpiration, "token-expiration", cfg.TokenExpiration, "Default projected JWT expiration in seconds")
	flag.Int64Var(&cfg.MinTokenExpiration, "min-token-expiration", cfg.MinTokenExpiration, "Minimum allowed JWT expiration in seconds (>= 600)")
	flag.Int64Var(&cfg.MaxTokenExpiration, "max-token-expiration", cfg.MaxTokenExpiration, "Maximum allowed JWT expiration in seconds")
	flag.Int64Var(&cfg.TokenExpirationJitter, "token-expiration-jitter", cfg.TokenExpirationJitter, "Optional random jitter in seconds added to token expiration (capped at max-token-expiration)")
	flag.StringVar(&tokenFileModeStr, "token-file-mode", fmt.Sprintf("0%o", cfg.TokenFileMode), "Octal file mode for projected token and CA bundle volumes")

	flag.StringVar(&cfg.EndpointURL, "endpoint-url", "", "Default AWS_ENDPOINT_URL injected into mutated pods")
	flag.StringVar(&cfg.EndpointURLSTS, "endpoint-url-sts", "", "Default AWS_ENDPOINT_URL_STS injected into mutated pods")
	flag.StringVar(&cfg.EndpointURLS3, "endpoint-url-s3", "", "Default AWS_ENDPOINT_URL_S3 injected into mutated pods")
	flag.StringVar(&cfg.Region, "region", "", "Default AWS_REGION and AWS_DEFAULT_REGION (RGW zonegroup)")

	flag.StringVar(&cfg.CABundleConfigMap, "ca-bundle-configmap", "", "Default ConfigMap name (in pod namespace) containing the RGW CA bundle")
	flag.StringVar(&cfg.CABundleSecret, "ca-bundle-secret", "", "Default Secret name (in pod namespace) containing the RGW CA bundle")
	flag.StringVar(&cfg.CABundleKey, "ca-bundle-key", cfg.CABundleKey, "Data key inside the CA bundle ConfigMap/Secret")
	flag.StringVar(&cfg.CABundleMountPath, "ca-bundle-mount-path", cfg.CABundleMountPath, "Mount directory for the CA bundle volume")

	flag.StringVar(&cfg.RoleSessionName, "role-session-name", "", "Default AWS_ROLE_SESSION_NAME value or Go template ({{.Namespace}}, {{.PodName}}, {{.ServiceAccount}})")
	flag.DurationVar(&cfg.SACacheGracePeriod, "sa-cache-grace-period", cfg.SACacheGracePeriod, "Timeout for direct API fallback on ServiceAccount informer cache miss (0 disables fallback)")

	flag.StringVar(&cfg.RoleMapConfigMap, "role-map-configmap", "", "Optional ConfigMap name providing ServiceAccount-to-role mappings")
	flag.StringVar(&cfg.RoleMapNamespace, "role-map-namespace", os.Getenv("POD_NAMESPACE"), "Namespace of --role-map-configmap (defaults to POD_NAMESPACE)")
	flag.StringVar(&cfg.RoleMapKey, "role-map-key", cfg.RoleMapKey, "Data key inside --role-map-configmap")

	flag.StringVar(&cfg.LogLevel, "log-level", cfg.LogLevel, "Log level (debug, info, warn, error)")
	flag.StringVar(&cfg.LogFormat, "log-format", cfg.LogFormat, "Log format (json, text)")

	flag.Parse()

	if showVersion {
		fmt.Println("radosgw-pod-identity-webhook", buildinfo.String())
		return nil
	}

	parsedMode, err := strconv.ParseUint(tokenFileModeStr, 8, 32)
	if err != nil {
		return fmt.Errorf("invalid --token-file-mode %q: %w", tokenFileModeStr, err)
	}
	if parsedMode == 0 || parsedMode > 0o777 {
		return fmt.Errorf("invalid --token-file-mode %q: must be in (0, 0777]", tokenFileModeStr)
	}
	cfg.TokenFileMode = int32(parsedMode) //nolint:gosec // bounds checked above (1..0o777)

	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}

	logger := newLogger(cfg.LogLevel, cfg.LogFormat)
	logger.Info("starting radosgw-pod-identity-webhook",
		"version", buildinfo.Version,
		"commit", buildinfo.Commit,
		"annotationPrefix", cfg.AnnotationPrefix,
		"defaultAudience", cfg.TokenAudience,
		"tlsMinVersion", cfg.TLSMinVersion,
	)

	met := metrics.New()

	reloader, err := tlsreload.New(
		cfg.TLSCertFile,
		cfg.TLSKeyFile,
		cfg.TLSReloadInterval,
		met.SetTLSCertExpiry,
		met.IncTLSCertReloadError,
		logger,
	)
	if err != nil {
		return fmt.Errorf("initialize TLS reloader: %w", err)
	}

	kubeClient, err := newKubeClient(cfg.Kubeconfig)
	if err != nil {
		return fmt.Errorf("initialize kubernetes client: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Trigger immediate TLS reload on SIGHUP.
	sighupCh := make(chan os.Signal, 1)
	signal.Notify(sighupCh, syscall.SIGHUP)
	defer signal.Stop(sighupCh)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-sighupCh:
				logger.Info("received SIGHUP; reloading TLS certificate")
				if err := reloader.Reload(); err != nil {
					logger.Error("SIGHUP TLS reload failed", "error", err)
					met.IncTLSCertReloadError()
				}
			}
		}
	}()
	go reloader.Run(ctx)

	saFactory := informers.NewSharedInformerFactory(kubeClient, 10*time.Minute)
	saStore := resolver.NewInformerSAStore(saFactory, kubeClient, cfg.SACacheGracePeriod, met.IncSACacheFallback, logger)

	readyChecks := []func() bool{
		reloader.IsLoaded,
		saStore.HasSynced,
	}

	var roleMapStore *resolver.RoleMapStore
	if cfg.RoleMapConfigMap != "" {
		roleMapStore = resolver.NewRoleMapStore()
		watcher, err := resolver.NewRoleMapWatcher(
			kubeClient,
			cfg.RoleMapNamespace,
			cfg.RoleMapConfigMap,
			cfg.RoleMapKey,
			roleMapStore,
			met.SetRoleMapEntries,
			met.IncRoleMapReloadError,
			logger,
		)
		if err != nil {
			return fmt.Errorf("initialize role-map watcher: %w", err)
		}
		watcher.Start(ctx.Done())
		readyChecks = append(readyChecks, watcher.HasSynced)
	}

	saFactory.Start(ctx.Done())

	res := resolver.New(cfg, saStore, roleMapStore)
	mut := mutator.New(cfg)
	handler := webhook.NewHandler(res, mut, met, logger)

	srv, err := webhook.NewServer(cfg, handler, reloader, met, readyChecks, logger)
	if err != nil {
		return fmt.Errorf("initialize webhook server: %w", err)
	}

	return srv.Run(ctx)
}

func newKubeClient(kubeconfig string) (kubernetes.Interface, error) {
	var restCfg *rest.Config
	var err error
	if kubeconfig != "" {
		restCfg, err = clientcmd.BuildConfigFromFlags("", kubeconfig)
	} else {
		restCfg, err = rest.InClusterConfig()
	}
	if err != nil {
		return nil, err
	}
	return kubernetes.NewForConfig(restCfg)
}

func newLogger(level, format string) *slog.Logger {
	var lvl slog.Level
	switch strings.ToLower(level) {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}

	opts := &slog.HandlerOptions{Level: lvl}
	if strings.EqualFold(format, "text") {
		return slog.New(slog.NewTextHandler(os.Stdout, opts))
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, opts))
}
