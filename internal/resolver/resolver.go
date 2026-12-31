package resolver

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"

	"github.com/fitbeard/radosgw-pod-identity-webhook/internal/arn"
	"github.com/fitbeard/radosgw-pod-identity-webhook/internal/config"
)

// ValidationError signals malformed explicit SA or Pod annotations (fail-closed).
type ValidationError struct {
	Msg string
}

func (e *ValidationError) Error() string {
	return e.Msg
}

// IsValidationError reports whether err (or a wrapped error) is a ValidationError.
func IsValidationError(err error) bool {
	var ve *ValidationError
	return errors.As(err, &ve)
}

// ResolvedIdentity contains the effective, validated RGW STS settings for a Pod.
type ResolvedIdentity struct {
	RoleARN           string
	Audience          string
	TokenExpiration   int64
	EndpointURL       string
	EndpointURLSTS    string
	EndpointURLS3     string
	Region            string
	CABundleConfigMap string
	CABundleSecret    string
	CABundleKey       string
	RoleSessionName   string
	SkipContainers    map[string]struct{}
}

// Resolver combines ServiceAccount annotations, ConfigMap role-map entries,
// Pod annotations, and global defaults into a ResolvedIdentity.
type Resolver struct {
	cfg      config.Config
	saStore  SAStore
	roleMap  *RoleMapStore
	jitterFn func(max int64) int64
}

// New creates a Resolver. roleMap may be nil when ConfigMap mapping is disabled.
func New(cfg config.Config, saStore SAStore, roleMap *RoleMapStore) *Resolver {
	return &Resolver{
		cfg:      cfg,
		saStore:  saStore,
		roleMap:  roleMap,
		jitterFn: cryptoRandInt64,
	}
}

// WithJitterFunc overrides the jitter generator (intended for deterministic tests).
func (r *Resolver) WithJitterFunc(fn func(max int64) int64) *Resolver {
	r.jitterFn = fn
	return r
}

func (r *Resolver) ann(suffix string) string {
	return r.cfg.AnnotationPrefix + "/" + suffix
}

// Resolve determines whether pod in namespace should be mutated and returns its
// effective ResolvedIdentity.
//
// Returns:
//   - (nil, nil) if the pod opted out or has no RGW role configured.
//   - (nil, *ValidationError) if explicit SA/Pod annotations are malformed (fail-closed).
//   - (nil, err) on infrastructure/lookup errors.
func (r *Resolver) Resolve(ctx context.Context, namespace string, pod *corev1.Pod) (*ResolvedIdentity, error) {
	if pod == nil {
		return nil, &ValidationError{Msg: "pod object is nil"}
	}
	if namespace == "" {
		namespace = pod.Namespace
	}
	if namespace == "" {
		namespace = metav1DefaultNamespace
	}

	// Check per-pod opt-out annotation first.
	if rawInject, ok := pod.Annotations[r.ann("inject")]; ok {
		switch strings.ToLower(strings.TrimSpace(rawInject)) {
		case "false":
			return nil, nil
		case "true":
			// continue
		default:
			return nil, &ValidationError{
				Msg: fmt.Sprintf("invalid pod annotation %s=%q: expected 'true' or 'false'", r.ann("inject"), rawInject),
			}
		}
	}

	saName := pod.Spec.ServiceAccountName
	if saName == "" {
		saName = pod.Spec.DeprecatedServiceAccount //nolint:staticcheck // intentional fallback for legacy Pod specs
	}
	if saName == "" {
		saName = "default"
	}

	var sa *corev1.ServiceAccount
	if r.saStore != nil {
		var err error
		sa, err = r.saStore.Get(ctx, namespace, saName)
		if err != nil {
			return nil, err
		}
	}

	var saAnns map[string]string
	if sa != nil {
		saAnns = sa.Annotations
	}

	cmEntry, hasCM := r.roleMap.Lookup(namespace, saName)

	// Start from global defaults.
	id := &ResolvedIdentity{
		Audience:          r.cfg.TokenAudience,
		TokenExpiration:   r.cfg.TokenExpiration,
		EndpointURL:       r.cfg.EndpointURL,
		EndpointURLSTS:    r.cfg.EndpointURLSTS,
		EndpointURLS3:     r.cfg.EndpointURLS3,
		Region:            r.cfg.Region,
		CABundleConfigMap: r.cfg.CABundleConfigMap,
		CABundleSecret:    r.cfg.CABundleSecret,
		CABundleKey:       r.cfg.CABundleKey,
		RoleSessionName:   r.cfg.RoleSessionName,
	}

	// Layer 2: ConfigMap role-map entry.
	if hasCM {
		if cmEntry.RoleARN != "" {
			id.RoleARN = cmEntry.RoleARN
		}
		if cmEntry.Audience != "" {
			id.Audience = cmEntry.Audience
		}
		if cmEntry.TokenExpiration != nil {
			id.TokenExpiration = *cmEntry.TokenExpiration
		}
		if cmEntry.EndpointURL != "" {
			id.EndpointURL = cmEntry.EndpointURL
		}
		if cmEntry.EndpointURLSTS != "" {
			id.EndpointURLSTS = cmEntry.EndpointURLSTS
		}
		if cmEntry.EndpointURLS3 != "" {
			id.EndpointURLS3 = cmEntry.EndpointURLS3
		}
		if cmEntry.Region != "" {
			id.Region = cmEntry.Region
		}
		if cmEntry.CABundleConfigMap != "" {
			id.CABundleConfigMap = cmEntry.CABundleConfigMap
			id.CABundleSecret = ""
		} else if cmEntry.CABundleSecret != "" {
			id.CABundleSecret = cmEntry.CABundleSecret
			id.CABundleConfigMap = ""
		}
		if cmEntry.CABundleKey != "" {
			id.CABundleKey = cmEntry.CABundleKey
		}
		if cmEntry.RoleSessionName != "" {
			id.RoleSessionName = cmEntry.RoleSessionName
		}
	}

	// Layer 3: ServiceAccount annotations (highest precedence for identity fields).
	if rawRoleARN, ok := saAnns[r.ann("role-arn")]; ok {
		trimmed := strings.TrimSpace(rawRoleARN)
		if trimmed == "" {
			return nil, &ValidationError{
				Msg: fmt.Sprintf("serviceaccount %s/%s annotation %s must not be empty", namespace, saName, r.ann("role-arn")),
			}
		}
		id.RoleARN = trimmed
	}

	// If neither SA annotation nor ConfigMap mapped a role ARN, skip mutation.
	if id.RoleARN == "" {
		return nil, nil
	}

	if err := arn.Validate(id.RoleARN); err != nil {
		return nil, &ValidationError{
			Msg: fmt.Sprintf("serviceaccount %s/%s: %v", namespace, saName, err),
		}
	}

	if rawAud, ok := saAnns[r.ann("audience")]; ok {
		trimmed := strings.TrimSpace(rawAud)
		if trimmed == "" {
			return nil, &ValidationError{
				Msg: fmt.Sprintf("serviceaccount %s/%s annotation %s must not be empty", namespace, saName, r.ann("audience")),
			}
		}
		id.Audience = trimmed
	}
	if id.Audience == "" {
		return nil, &ValidationError{
			Msg: fmt.Sprintf("serviceaccount %s/%s: resolved token audience must not be empty", namespace, saName),
		}
	}

	if rawExp, ok := saAnns[r.ann("token-expiration")]; ok {
		exp, err := r.parseExpiration(fmt.Sprintf("serviceaccount %s/%s annotation %s", namespace, saName, r.ann("token-expiration")), rawExp)
		if err != nil {
			return nil, err
		}
		id.TokenExpiration = exp
	}

	if err := r.applyOptionalURL(saAnns, "endpoint-url", namespace, saName, &id.EndpointURL); err != nil {
		return nil, err
	}
	if err := r.applyOptionalURL(saAnns, "endpoint-url-sts", namespace, saName, &id.EndpointURLSTS); err != nil {
		return nil, err
	}
	if err := r.applyOptionalURL(saAnns, "endpoint-url-s3", namespace, saName, &id.EndpointURLS3); err != nil {
		return nil, err
	}

	if rawRegion, ok := saAnns[r.ann("region")]; ok {
		id.Region = strings.TrimSpace(rawRegion)
	}

	cmVal, hasCMAnn := saAnns[r.ann("ca-bundle-configmap")]
	secVal, hasSecAnn := saAnns[r.ann("ca-bundle-secret")]
	if hasCMAnn && hasSecAnn && strings.TrimSpace(cmVal) != "" && strings.TrimSpace(secVal) != "" {
		return nil, &ValidationError{
			Msg: fmt.Sprintf("serviceaccount %s/%s: %s and %s are mutually exclusive",
				namespace, saName, r.ann("ca-bundle-configmap"), r.ann("ca-bundle-secret")),
		}
	}
	if hasCMAnn {
		id.CABundleConfigMap = strings.TrimSpace(cmVal)
		if id.CABundleConfigMap != "" {
			id.CABundleSecret = ""
		}
	}
	if hasSecAnn {
		id.CABundleSecret = strings.TrimSpace(secVal)
		if id.CABundleSecret != "" {
			id.CABundleConfigMap = ""
		}
	}

	if rawKey, ok := saAnns[r.ann("ca-bundle-key")]; ok {
		trimmed := strings.TrimSpace(rawKey)
		if err := config.ValidateSafeFilename(trimmed); err != nil {
			return nil, &ValidationError{
				Msg: fmt.Sprintf("serviceaccount %s/%s annotation %s: %v", namespace, saName, r.ann("ca-bundle-key"), err),
			}
		}
		id.CABundleKey = trimmed
	}

	if rawSession, ok := saAnns[r.ann("role-session-name")]; ok {
		id.RoleSessionName = strings.TrimSpace(rawSession)
	}

	// Layer 4: Pod-level overrides.
	if rawPodExp, ok := pod.Annotations[r.ann("token-expiration")]; ok {
		exp, err := r.parseExpiration(fmt.Sprintf("pod annotation %s", r.ann("token-expiration")), rawPodExp)
		if err != nil {
			return nil, err
		}
		id.TokenExpiration = exp
	}

	// Validate expiration even when sourced from ConfigMap.
	if id.TokenExpiration < r.cfg.MinTokenExpiration || id.TokenExpiration > r.cfg.MaxTokenExpiration {
		return nil, &ValidationError{
			Msg: fmt.Sprintf("token expiration %d must be between %d and %d seconds",
				id.TokenExpiration, r.cfg.MinTokenExpiration, r.cfg.MaxTokenExpiration),
		}
	}

	// Apply optional jitter capped at MaxTokenExpiration.
	if r.cfg.TokenExpirationJitter > 0 && r.jitterFn != nil {
		jitter := r.jitterFn(r.cfg.TokenExpirationJitter)
		if jitter > 0 {
			id.TokenExpiration = min(id.TokenExpiration+jitter, r.cfg.MaxTokenExpiration)
		}
	}

	// Parse skip-containers list.
	if rawSkip, ok := pod.Annotations[r.ann("skip-containers")]; ok && strings.TrimSpace(rawSkip) != "" {
		skip := make(map[string]struct{})
		for part := range strings.SplitSeq(rawSkip, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				skip[trimmed] = struct{}{}
			}
		}
		if len(skip) > 0 {
			id.SkipContainers = skip
		}
	}

	return id, nil
}

const metav1DefaultNamespace = "default"

func (r *Resolver) parseExpiration(source, raw string) (int64, error) {
	trimmed := strings.TrimSpace(raw)
	val, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil {
		return 0, &ValidationError{
			Msg: fmt.Sprintf("%s=%q is not a valid integer number of seconds", source, raw),
		}
	}
	if val < r.cfg.MinTokenExpiration || val > r.cfg.MaxTokenExpiration {
		return 0, &ValidationError{
			Msg: fmt.Sprintf("%s=%d must be between %d and %d seconds", source, val, r.cfg.MinTokenExpiration, r.cfg.MaxTokenExpiration),
		}
	}
	return val, nil
}

func (r *Resolver) applyOptionalURL(anns map[string]string, suffix, namespace, saName string, dst *string) error {
	raw, ok := anns[r.ann(suffix)]
	if !ok {
		return nil
	}
	trimmed := strings.TrimSpace(raw)
	if err := config.ValidateOptionalURL(r.ann(suffix), trimmed); err != nil {
		return &ValidationError{
			Msg: fmt.Sprintf("serviceaccount %s/%s: %v", namespace, saName, err),
		}
	}
	*dst = trimmed
	return nil
}

func cryptoRandInt64(maxVal int64) int64 {
	if maxVal <= 0 {
		return 0
	}
	n, err := rand.Int(rand.Reader, big.NewInt(maxVal+1))
	if err != nil {
		return 0
	}
	return n.Int64()
}
