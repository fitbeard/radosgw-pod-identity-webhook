package mutator

import (
	"fmt"
	"path"

	corev1 "k8s.io/api/core/v1"

	"github.com/fitbeard/radosgw-pod-identity-webhook/internal/config"
	"github.com/fitbeard/radosgw-pod-identity-webhook/internal/resolver"
)

// Mutator produces minimal, idempotent RFC 6902 JSON Patch operations for Pods.
type Mutator struct {
	cfg config.Config
}

// New creates a Mutator configured with cfg.
func New(cfg config.Config) *Mutator {
	return &Mutator{cfg: cfg}
}

// Mutate computes the JSON Patch operations needed to inject RGW STS WebIdentity
// credentials into pod. It never mutates the input pod struct in place.
func (m *Mutator) Mutate(pod *corev1.Pod, namespace string, id *resolver.ResolvedIdentity) ([]PatchOp, bool, error) {
	if pod == nil || id == nil {
		return nil, false, nil
	}

	tokenMountPath := path.Clean(m.cfg.TokenMountPath)
	tokenFilePath := path.Join(tokenMountPath, m.cfg.TokenFilename)

	hasCA := id.CABundleConfigMap != "" || id.CABundleSecret != ""
	caMountPath := path.Clean(m.cfg.CABundleMountPath)
	caFilePath := path.Join(caMountPath, id.CABundleKey)

	saName := pod.Spec.ServiceAccountName
	if saName == "" {
		saName = pod.Spec.DeprecatedServiceAccount //nolint:staticcheck // intentional fallback for legacy Pod specs
	}
	if saName == "" {
		saName = "default"
	}

	sessionName, err := RenderSessionName(id.RoleSessionName, namespace, pod.Name, pod.GenerateName, saName)
	if err != nil {
		return nil, false, &resolver.ValidationError{Msg: err.Error()}
	}

	desiredEnv := m.buildDesiredEnv(id, tokenFilePath, hasCA, caFilePath, sessionName)

	var ops []PatchOp
	tokenVolumeUsed := false
	caVolumeUsed := false

	initOps, initTokenUsed, initCAUsed := m.mutateContainers(
		"initContainers", pod.Spec.InitContainers, id.SkipContainers,
		desiredEnv, tokenMountPath, hasCA, caMountPath,
	)
	ops = append(ops, initOps...)
	tokenVolumeUsed = tokenVolumeUsed || initTokenUsed
	caVolumeUsed = caVolumeUsed || initCAUsed

	contOps, contTokenUsed, contCAUsed := m.mutateContainers(
		"containers", pod.Spec.Containers, id.SkipContainers,
		desiredEnv, tokenMountPath, hasCA, caMountPath,
	)
	ops = append(ops, contOps...)
	tokenVolumeUsed = tokenVolumeUsed || contTokenUsed
	caVolumeUsed = caVolumeUsed || contCAUsed

	var newVolumes []corev1.Volume
	if tokenVolumeUsed && !hasVolume(pod.Spec.Volumes, config.DefaultTokenVolumeName) {
		exp := id.TokenExpiration
		mode := m.cfg.TokenFileMode
		newVolumes = append(newVolumes, corev1.Volume{
			Name: config.DefaultTokenVolumeName,
			VolumeSource: corev1.VolumeSource{
				Projected: &corev1.ProjectedVolumeSource{
					DefaultMode: &mode,
					Sources: []corev1.VolumeProjection{
						{
							ServiceAccountToken: &corev1.ServiceAccountTokenProjection{
								Audience:          id.Audience,
								ExpirationSeconds: &exp,
								Path:              m.cfg.TokenFilename,
							},
						},
					},
				},
			},
		})
	}

	if caVolumeUsed && !hasVolume(pod.Spec.Volumes, config.DefaultCABundleVolumeName) {
		mode := m.cfg.TokenFileMode
		var vs corev1.VolumeSource
		if id.CABundleConfigMap != "" {
			vs.ConfigMap = &corev1.ConfigMapVolumeSource{
				LocalObjectReference: corev1.LocalObjectReference{Name: id.CABundleConfigMap},
				Items: []corev1.KeyToPath{
					{Key: id.CABundleKey, Path: id.CABundleKey},
				},
				DefaultMode: &mode,
			}
		} else {
			vs.Secret = &corev1.SecretVolumeSource{
				SecretName: id.CABundleSecret,
				Items: []corev1.KeyToPath{
					{Key: id.CABundleKey, Path: id.CABundleKey},
				},
				DefaultMode: &mode,
			}
		}
		newVolumes = append(newVolumes, corev1.Volume{
			Name:         config.DefaultCABundleVolumeName,
			VolumeSource: vs,
		})
	}

	if len(newVolumes) > 0 {
		if pod.Spec.Volumes == nil {
			ops = append(ops, PatchOp{
				Op:    "add",
				Path:  "/spec/volumes",
				Value: newVolumes,
			})
		} else {
			for _, v := range newVolumes {
				ops = append(ops, PatchOp{
					Op:    "add",
					Path:  "/spec/volumes/-",
					Value: v,
				})
			}
		}
	}

	return ops, len(ops) > 0, nil
}

func (m *Mutator) buildDesiredEnv(
	id *resolver.ResolvedIdentity,
	tokenFilePath string,
	hasCA bool,
	caFilePath string,
	sessionName string,
) []corev1.EnvVar {
	envs := []corev1.EnvVar{
		{Name: "AWS_ROLE_ARN", Value: id.RoleARN},
		{Name: "AWS_WEB_IDENTITY_TOKEN_FILE", Value: tokenFilePath},
	}
	if id.EndpointURL != "" {
		envs = append(envs, corev1.EnvVar{Name: "AWS_ENDPOINT_URL", Value: id.EndpointURL})
	}
	if id.EndpointURLSTS != "" {
		envs = append(envs, corev1.EnvVar{Name: "AWS_ENDPOINT_URL_STS", Value: id.EndpointURLSTS})
	}
	if id.EndpointURLS3 != "" {
		envs = append(envs, corev1.EnvVar{Name: "AWS_ENDPOINT_URL_S3", Value: id.EndpointURLS3})
	}
	if id.Region != "" {
		envs = append(envs,
			corev1.EnvVar{Name: "AWS_REGION", Value: id.Region},
			corev1.EnvVar{Name: "AWS_DEFAULT_REGION", Value: id.Region},
		)
	}
	if hasCA {
		envs = append(envs, corev1.EnvVar{Name: "AWS_CA_BUNDLE", Value: caFilePath})
	}
	if sessionName != "" {
		envs = append(envs, corev1.EnvVar{Name: "AWS_ROLE_SESSION_NAME", Value: sessionName})
	}
	return envs
}

func (m *Mutator) mutateContainers(
	field string,
	containers []corev1.Container,
	skip map[string]struct{},
	desiredEnv []corev1.EnvVar,
	tokenMountPath string,
	hasCA bool,
	caMountPath string,
) ([]PatchOp, bool, bool) {
	var ops []PatchOp
	tokenUsed := false
	caUsed := false

	for i, c := range containers {
		if _, skipped := skip[c.Name]; skipped {
			continue
		}

		base := fmt.Sprintf("/spec/%s/%d", field, i)

		existingEnv := make(map[string]struct{}, len(c.Env))
		for _, e := range c.Env {
			existingEnv[e.Name] = struct{}{}
		}

		var envToAdd []corev1.EnvVar
		for _, e := range desiredEnv {
			if _, exists := existingEnv[e.Name]; !exists {
				envToAdd = append(envToAdd, e)
			}
		}

		if len(envToAdd) > 0 {
			if c.Env == nil {
				ops = append(ops, PatchOp{
					Op:    "add",
					Path:  base + "/env",
					Value: envToAdd,
				})
			} else {
				for _, e := range envToAdd {
					ops = append(ops, PatchOp{
						Op:    "add",
						Path:  base + "/env/-",
						Value: e,
					})
				}
			}
		}

		var mountsToAdd []corev1.VolumeMount
		if !hasVolumeMount(c.VolumeMounts, config.DefaultTokenVolumeName, tokenMountPath) {
			mountsToAdd = append(mountsToAdd, corev1.VolumeMount{
				Name:      config.DefaultTokenVolumeName,
				MountPath: tokenMountPath,
				ReadOnly:  true,
			})
			tokenUsed = true
		}

		if hasCA && !hasVolumeMount(c.VolumeMounts, config.DefaultCABundleVolumeName, caMountPath) {
			mountsToAdd = append(mountsToAdd, corev1.VolumeMount{
				Name:      config.DefaultCABundleVolumeName,
				MountPath: caMountPath,
				ReadOnly:  true,
			})
			caUsed = true
		}

		if len(mountsToAdd) > 0 {
			if c.VolumeMounts == nil {
				ops = append(ops, PatchOp{
					Op:    "add",
					Path:  base + "/volumeMounts",
					Value: mountsToAdd,
				})
			} else {
				for _, vm := range mountsToAdd {
					ops = append(ops, PatchOp{
						Op:    "add",
						Path:  base + "/volumeMounts/-",
						Value: vm,
					})
				}
			}
		}
	}

	return ops, tokenUsed, caUsed
}

func hasVolume(volumes []corev1.Volume, name string) bool {
	for _, v := range volumes {
		if v.Name == name {
			return true
		}
	}
	return false
}

func hasVolumeMount(mounts []corev1.VolumeMount, name, mountPath string) bool {
	cleanTarget := path.Clean(mountPath)
	for _, vm := range mounts {
		if vm.Name == name || path.Clean(vm.MountPath) == cleanTarget {
			return true
		}
	}
	return false
}
