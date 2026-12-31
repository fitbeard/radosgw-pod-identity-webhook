package config

import (
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"net/url"
	"path"
	"strings"
	"text/template"
	"time"
)

const (
	// Kubernetes requires projected ServiceAccount token expiration >= 600s.
	K8sMinTokenExpiration int64 = 600

	DefaultListenAddr            = ":8443"
	DefaultMetricsAddr           = ":9090"
	DefaultTLSCertFile           = "/etc/webhook/certs/tls.crt"
	DefaultTLSKeyFile            = "/etc/webhook/certs/tls.key"
	DefaultTLSMinVersion         = "1.3"
	DefaultTLSReloadInterval     = 30 * time.Second
	DefaultShutdownTimeout       = 15 * time.Second
	DefaultAnnotationPrefix      = "radosgw.ceph.io"
	DefaultTokenAudience         = "radosgw-sts" //nolint:gosec // default OIDC audience name, not a credential
	DefaultTokenMountPath        = "/var/run/secrets/radosgw.ceph.io/serviceaccount" //nolint:gosec // default mount path, not a credential
	DefaultTokenFilename         = "token"
	DefaultTokenExpiration       = int64(86400)
	DefaultMinTokenExpiration    = K8sMinTokenExpiration
	DefaultMaxTokenExpiration    = int64(86400)
	DefaultTokenFileMode         = int32(0o444)
	DefaultCABundleKey           = "ca.crt"
	DefaultCABundleMountPath     = "/var/run/secrets/radosgw.ceph.io/ca"
	DefaultSACacheGracePeriod    = 5 * time.Second
	DefaultRoleMapKey            = "mappings.yaml"
	DefaultLogLevel              = "info"
	DefaultLogFormat             = "json"
	DefaultTokenVolumeName       = "radosgw-sts-token" //nolint:gosec // Kubernetes volume name, not a credential
	DefaultCABundleVolumeName    = "radosgw-ca-bundle"
)

// Config holds all runtime settings for the webhook.
type Config struct {
	ListenAddr        string
	MetricsAddr       string
	TLSCertFile       string
	TLSKeyFile        string
	TLSMinVersion     string
	TLSReloadInterval time.Duration
	ShutdownTimeout   time.Duration

	Kubeconfig string

	AnnotationPrefix      string
	TokenAudience         string
	TokenMountPath        string
	TokenFilename         string
	TokenExpiration       int64
	MinTokenExpiration    int64
	MaxTokenExpiration    int64
	TokenExpirationJitter int64
	TokenFileMode         int32

	EndpointURL    string
	EndpointURLSTS string
	EndpointURLS3  string
	Region         string

	CABundleConfigMap string
	CABundleSecret    string
	CABundleKey       string
	CABundleMountPath string

	RoleSessionName string

	SACacheGracePeriod time.Duration

	RoleMapConfigMap string
	RoleMapNamespace string
	RoleMapKey       string

	LogLevel  string
	LogFormat string
}

// Default returns a Config populated with safe defaults.
func Default() Config {
	return Config{
		ListenAddr:            DefaultListenAddr,
		MetricsAddr:           DefaultMetricsAddr,
		TLSCertFile:           DefaultTLSCertFile,
		TLSKeyFile:            DefaultTLSKeyFile,
		TLSMinVersion:         DefaultTLSMinVersion,
		TLSReloadInterval:     DefaultTLSReloadInterval,
		ShutdownTimeout:       DefaultShutdownTimeout,
		AnnotationPrefix:      DefaultAnnotationPrefix,
		TokenAudience:         DefaultTokenAudience,
		TokenMountPath:        DefaultTokenMountPath,
		TokenFilename:         DefaultTokenFilename,
		TokenExpiration:       DefaultTokenExpiration,
		MinTokenExpiration:    DefaultMinTokenExpiration,
		MaxTokenExpiration:    DefaultMaxTokenExpiration,
		TokenExpirationJitter: 0,
		TokenFileMode:         DefaultTokenFileMode,
		CABundleKey:           DefaultCABundleKey,
		CABundleMountPath:     DefaultCABundleMountPath,
		SACacheGracePeriod:    DefaultSACacheGracePeriod,
		RoleMapKey:            DefaultRoleMapKey,
		LogLevel:              DefaultLogLevel,
		LogFormat:             DefaultLogFormat,
	}
}

// Validate checks all fields and returns an error describing the first violation.
func (c *Config) Validate() error {
	if strings.TrimSpace(c.ListenAddr) == "" {
		return errors.New("listen-addr must not be empty")
	}
	if strings.TrimSpace(c.MetricsAddr) == "" {
		return errors.New("metrics-addr must not be empty")
	}
	if strings.TrimSpace(c.TLSCertFile) == "" || strings.TrimSpace(c.TLSKeyFile) == "" {
		return errors.New("tls-cert-file and tls-key-file must both be set")
	}
	if _, err := ParseTLSMinVersion(c.TLSMinVersion); err != nil {
		return err
	}
	if c.TLSReloadInterval <= 0 {
		return errors.New("tls-reload-interval must be positive")
	}
	if c.ShutdownTimeout <= 0 {
		return errors.New("shutdown-timeout must be positive")
	}
	if strings.TrimSpace(c.AnnotationPrefix) == "" || strings.Contains(c.AnnotationPrefix, "/") {
		return fmt.Errorf("annotation-prefix %q must be non-empty and must not contain '/'", c.AnnotationPrefix)
	}
	if err := ValidateMountPath(c.TokenMountPath); err != nil {
		return fmt.Errorf("token-mount-path: %w", err)
	}
	if err := ValidateSafeFilename(c.TokenFilename); err != nil {
		return fmt.Errorf("token-filename: %w", err)
	}
	if c.MinTokenExpiration < K8sMinTokenExpiration {
		return fmt.Errorf("min-token-expiration (%d) must be >= %d", c.MinTokenExpiration, K8sMinTokenExpiration)
	}
	if c.MaxTokenExpiration < c.MinTokenExpiration {
		return fmt.Errorf("max-token-expiration (%d) must be >= min-token-expiration (%d)", c.MaxTokenExpiration, c.MinTokenExpiration)
	}
	if c.TokenExpiration < c.MinTokenExpiration || c.TokenExpiration > c.MaxTokenExpiration {
		return fmt.Errorf("token-expiration (%d) must be between %d and %d", c.TokenExpiration, c.MinTokenExpiration, c.MaxTokenExpiration)
	}
	if c.TokenExpirationJitter < 0 {
		return fmt.Errorf("token-expiration-jitter (%d) must be >= 0", c.TokenExpirationJitter)
	}
	if c.TokenFileMode <= 0 || c.TokenFileMode > 0o777 {
		return fmt.Errorf("token-file-mode (%#o) must be in (0, 0777]", c.TokenFileMode)
	}
	if err := ValidateOptionalURL("endpoint-url", c.EndpointURL); err != nil {
		return err
	}
	if err := ValidateOptionalURL("endpoint-url-sts", c.EndpointURLSTS); err != nil {
		return err
	}
	if err := ValidateOptionalURL("endpoint-url-s3", c.EndpointURLS3); err != nil {
		return err
	}
	if c.CABundleConfigMap != "" && c.CABundleSecret != "" {
		return errors.New("ca-bundle-configmap and ca-bundle-secret are mutually exclusive")
	}
	if err := ValidateSafeFilename(c.CABundleKey); err != nil {
		return fmt.Errorf("ca-bundle-key: %w", err)
	}
	if err := ValidateMountPath(c.CABundleMountPath); err != nil {
		return fmt.Errorf("ca-bundle-mount-path: %w", err)
	}
	if path.Clean(c.TokenMountPath) == path.Clean(c.CABundleMountPath) {
		return errors.New("token-mount-path and ca-bundle-mount-path must be distinct")
	}
	if c.RoleSessionName != "" {
		if err := ValidateSessionNameTemplate(c.RoleSessionName); err != nil {
			return fmt.Errorf("role-session-name: %w", err)
		}
	}
	if c.SACacheGracePeriod < 0 {
		return errors.New("sa-cache-grace-period must be >= 0")
	}
	if c.RoleMapConfigMap != "" {
		if strings.TrimSpace(c.RoleMapNamespace) == "" {
			return errors.New("role-map-namespace must be set when role-map-configmap is specified")
		}
		if err := ValidateSafeFilename(c.RoleMapKey); err != nil {
			return fmt.Errorf("role-map-key: %w", err)
		}
	}
	switch strings.ToLower(c.LogLevel) {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("invalid log-level %q (expected debug, info, warn, error)", c.LogLevel)
	}
	switch strings.ToLower(c.LogFormat) {
	case "json", "text":
	default:
		return fmt.Errorf("invalid log-format %q (expected json, text)", c.LogFormat)
	}
	return nil
}

// ParseTLSMinVersion converts "1.2" or "1.3" into crypto/tls version constants.
func ParseTLSMinVersion(v string) (uint16, error) {
	switch strings.TrimSpace(v) {
	case "1.2":
		return tls.VersionTLS12, nil
	case "1.3":
		return tls.VersionTLS13, nil
	default:
		return 0, fmt.Errorf("unsupported tls-min-version %q (supported: 1.2, 1.3)", v)
	}
}

// ValidateOptionalURL validates an HTTP/HTTPS URL when non-empty.
func ValidateOptionalURL(name, raw string) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid %s %q: %w", name, raw, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("invalid %s %q: must use http or https scheme with a non-empty host", name, raw)
	}
	return nil
}

// ValidateSafeFilename ensures a filename or ConfigMap/Secret key is a single
// safe path segment (no slashes, backslashes, or traversal).
func ValidateSafeFilename(name string) error {
	if name == "" || name == "." || name == ".." {
		return fmt.Errorf("invalid filename %q", name)
	}
	if strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") {
		return fmt.Errorf("filename %q must not contain path separators or traversal", name)
	}
	return nil
}

// ValidateMountPath ensures a container mount path is absolute and clean.
func ValidateMountPath(p string) error {
	if p == "" || !strings.HasPrefix(p, "/") {
		return fmt.Errorf("mount path %q must be absolute", p)
	}
	if strings.Contains(p, "..") || strings.Contains(p, `\`) {
		return fmt.Errorf("mount path %q must not contain traversal or backslashes", p)
	}
	if path.Clean(p) == "/" {
		return errors.New("mount path must not be root '/'")
	}
	return nil
}

// ValidateSessionNameTemplate verifies that a role-session-name template parses
// and executes cleanly against the supported fields (Namespace, PodName, ServiceAccount).
func ValidateSessionNameTemplate(tmplStr string) error {
	if tmplStr == "" || !strings.Contains(tmplStr, "{{") {
		return nil
	}
	t, err := template.New("session").Option("missingkey=error").Parse(tmplStr)
	if err != nil {
		return fmt.Errorf("invalid template %q: %w", tmplStr, err)
	}
	var buf bytes.Buffer
	sample := struct {
		Namespace      string
		PodName        string
		ServiceAccount string
	}{
		Namespace:      "default",
		PodName:        "pod",
		ServiceAccount: "default",
	}
	if err := t.Execute(&buf, sample); err != nil {
		return fmt.Errorf("invalid template %q: %w", tmplStr, err)
	}
	return nil
}
