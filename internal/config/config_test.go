package config

import (
	"crypto/tls"
	"testing"
)

func TestDefaultConfigValid(t *testing.T) {
	cfg := Default()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Default().Validate() returned unexpected error: %v", err)
	}
}

func TestConfigValidation(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*Config)
		wantErr bool
	}{
		{
			name:   "valid full RGW config",
			mutate: func(c *Config) {
				c.EndpointURL = "https://s3.ceph.internal:443"
				c.EndpointURLSTS = "https://sts.ceph.internal:443"
				c.EndpointURLS3 = "https://s3.ceph.internal:443"
				c.Region = "default"
				c.CABundleConfigMap = "radosgw-ca"
				c.RoleMapConfigMap = "radosgw-role-map"
				c.RoleMapNamespace = "radosgw-webhook"
				c.TLSMinVersion = "1.2"
			},
			wantErr: false,
		},
		{
			name:    "invalid tls version",
			mutate:  func(c *Config) { c.TLSMinVersion = "1.1" },
			wantErr: true,
		},
		{
			name:    "min expiration below k8s floor",
			mutate:  func(c *Config) { c.MinTokenExpiration = 300 },
			wantErr: true,
		},
		{
			name:    "token expiration above max",
			mutate:  func(c *Config) { c.TokenExpiration = 100000; c.MaxTokenExpiration = 86400 },
			wantErr: true,
		},
		{
			name:    "mutually exclusive CA bundle sources",
			mutate:  func(c *Config) { c.CABundleConfigMap = "cm"; c.CABundleSecret = "sec" },
			wantErr: true,
		},
		{
			name:    "CA bundle key path traversal",
			mutate:  func(c *Config) { c.CABundleKey = "../ca.crt" },
			wantErr: true,
		},
		{
			name:    "invalid endpoint URL scheme",
			mutate:  func(c *Config) { c.EndpointURL = "ftp://s3.example.com" },
			wantErr: true,
		},
		{
			name:    "role map without namespace",
			mutate:  func(c *Config) { c.RoleMapConfigMap = "role-map" },
			wantErr: true,
		},
		{
			name:    "colliding mount paths",
			mutate:  func(c *Config) { c.CABundleMountPath = c.TokenMountPath },
			wantErr: true,
		},
		{
			name:    "annotation prefix with slash",
			mutate:  func(c *Config) { c.AnnotationPrefix = "radosgw.ceph.io/foo" },
			wantErr: true,
		},
		{
			name:    "invalid log level",
			mutate:  func(c *Config) { c.LogLevel = "trace" },
			wantErr: true,
		},
		{
			name:    "valid role session name template",
			mutate:  func(c *Config) { c.RoleSessionName = "{{.Namespace}}-{{.PodName}}-{{.ServiceAccount}}" },
			wantErr: false,
		},
		{
			name:    "invalid role session name template syntax",
			mutate:  func(c *Config) { c.RoleSessionName = "{{.Namespace" },
			wantErr: true,
		},
		{
			name:    "unknown role session name template field",
			mutate:  func(c *Config) { c.RoleSessionName = "{{.UnknownField}}" },
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			tc.mutate(&cfg)
			err := cfg.Validate()
			if tc.wantErr && err == nil {
				t.Fatalf("expected error, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestParseTLSMinVersion(t *testing.T) {
	v, err := ParseTLSMinVersion("1.3")
	if err != nil || v != tls.VersionTLS13 {
		t.Fatalf("got (%v, %v), want (%v, nil)", v, err, tls.VersionTLS13)
	}
	v, err = ParseTLSMinVersion("1.2")
	if err != nil || v != tls.VersionTLS12 {
		t.Fatalf("got (%v, %v), want (%v, nil)", v, err, tls.VersionTLS12)
	}
	if _, err := ParseTLSMinVersion("1.0"); err == nil {
		t.Fatal("expected error for TLS 1.0")
	}
}
