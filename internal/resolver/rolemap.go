package resolver

import (
	"errors"
	"fmt"
	"strings"
	"sync"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/yaml"

	"github.com/fitbeard/radosgw-pod-identity-webhook/internal/arn"
	"github.com/fitbeard/radosgw-pod-identity-webhook/internal/config"
)

// RoleMapEntry defines per-ServiceAccount identity settings loaded from a ConfigMap.
type RoleMapEntry struct {
	RoleARN           string `json:"roleArn,omitempty"`
	Audience          string `json:"audience,omitempty"`
	TokenExpiration   *int64 `json:"tokenExpiration,omitempty"`
	EndpointURL       string `json:"endpointUrl,omitempty"`
	EndpointURLSTS    string `json:"endpointUrlSts,omitempty"`
	EndpointURLS3     string `json:"endpointUrlS3,omitempty"`
	Region            string `json:"region,omitempty"`
	CABundleConfigMap string `json:"caBundleConfigMap,omitempty"`
	CABundleSecret    string `json:"caBundleSecret,omitempty"`
	CABundleKey       string `json:"caBundleKey,omitempty"`
	RoleSessionName   string `json:"roleSessionName,omitempty"`
}

// RoleMapStore provides thread-safe read/write access to ConfigMap SA-to-role mappings.
type RoleMapStore struct {
	mu      sync.RWMutex
	entries map[string]RoleMapEntry
}

// NewRoleMapStore returns an empty RoleMapStore.
func NewRoleMapStore() *RoleMapStore {
	return &RoleMapStore{
		entries: make(map[string]RoleMapEntry),
	}
}

// Lookup returns the mapping for namespace/serviceAccount if present.
func (s *RoleMapStore) Lookup(namespace, serviceAccount string) (RoleMapEntry, bool) {
	if s == nil {
		return RoleMapEntry{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.entries[namespace+"/"+serviceAccount]
	return e, ok
}

// Len returns the current number of loaded mappings.
func (s *RoleMapStore) Len() int {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.entries)
}

// Clear resets the store to empty (e.g., when the backing ConfigMap is deleted).
func (s *RoleMapStore) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries = make(map[string]RoleMapEntry)
}

// UpdateFromConfigMap parses data[key] and atomically swaps the store contents.
// On parse or validation error, the previous map is preserved untouched.
func (s *RoleMapStore) UpdateFromConfigMap(cm *corev1.ConfigMap, key string) (int, error) {
	if cm == nil {
		return 0, errors.New("configmap is nil")
	}
	raw, ok := cm.Data[key]
	if !ok || strings.TrimSpace(raw) == "" {
		s.Clear()
		return 0, nil
	}
	parsed, err := ParseRoleMap([]byte(raw))
	if err != nil {
		return s.Len(), fmt.Errorf("parse role-map configmap %s/%s[%s]: %w", cm.Namespace, cm.Name, key, err)
	}
	s.mu.Lock()
	s.entries = parsed
	s.mu.Unlock()
	return len(parsed), nil
}

// ParseRoleMap parses and validates YAML/JSON mappings keyed by "<namespace>/<serviceaccount>".
func ParseRoleMap(raw []byte) (map[string]RoleMapEntry, error) {
	var parsed map[string]RoleMapEntry
	if err := yaml.UnmarshalStrict(raw, &parsed); err != nil {
		return nil, err
	}
	if parsed == nil {
		return make(map[string]RoleMapEntry), nil
	}
	for k, entry := range parsed {
		ns, sa, ok := strings.Cut(k, "/")
		if !ok || ns == "" || sa == "" || strings.Contains(sa, "/") {
			return nil, fmt.Errorf("invalid role-map key %q: expected '<namespace>/<serviceaccount>'", k)
		}
		if err := validateRoleMapEntry(k, entry); err != nil {
			return nil, err
		}
	}
	return parsed, nil
}

func validateRoleMapEntry(key string, e RoleMapEntry) error {
	if e.RoleARN == "" {
		return fmt.Errorf("role-map entry %q: roleArn is required", key)
	}
	if err := arn.Validate(e.RoleARN); err != nil {
		return fmt.Errorf("role-map entry %q: %w", key, err)
	}
	if err := config.ValidateOptionalURL("endpointUrl", e.EndpointURL); err != nil {
		return fmt.Errorf("role-map entry %q: %w", key, err)
	}
	if err := config.ValidateOptionalURL("endpointUrlSts", e.EndpointURLSTS); err != nil {
		return fmt.Errorf("role-map entry %q: %w", key, err)
	}
	if err := config.ValidateOptionalURL("endpointUrlS3", e.EndpointURLS3); err != nil {
		return fmt.Errorf("role-map entry %q: %w", key, err)
	}
	if e.CABundleConfigMap != "" && e.CABundleSecret != "" {
		return fmt.Errorf("role-map entry %q: caBundleConfigMap and caBundleSecret are mutually exclusive", key)
	}
	if e.CABundleKey != "" {
		if err := config.ValidateSafeFilename(e.CABundleKey); err != nil {
			return fmt.Errorf("role-map entry %q: caBundleKey: %w", key, err)
		}
	}
	if e.TokenExpiration != nil && *e.TokenExpiration < config.K8sMinTokenExpiration {
		return fmt.Errorf("role-map entry %q: tokenExpiration (%d) must be >= %d", key, *e.TokenExpiration, config.K8sMinTokenExpiration)
	}
	if e.RoleSessionName != "" {
		if err := config.ValidateSessionNameTemplate(e.RoleSessionName); err != nil {
			return fmt.Errorf("role-map entry %q: roleSessionName: %w", key, err)
		}
	}
	return nil
}
