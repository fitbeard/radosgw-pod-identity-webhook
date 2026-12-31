package mutator

import (
	"encoding/json"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/fitbeard/radosgw-pod-identity-webhook/internal/config"
	"github.com/fitbeard/radosgw-pod-identity-webhook/internal/resolver"
)

func TestMutateFullRGWInjection(t *testing.T) {
	cfg := config.Default()
	m := New(cfg)

	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			GenerateName: "backup-job-",
			Namespace:    "storage",
		},
		Spec: corev1.PodSpec{
			ServiceAccountName: "backup-sa",
			InitContainers: []corev1.Container{
				{Name: "init-fetch", Image: "busybox"},
			},
			Containers: []corev1.Container{
				{Name: "app", Image: "myapp:1.0"},
				{Name: "istio-proxy", Image: "envoy:1.0"},
			},
		},
	}

	id := &resolver.ResolvedIdentity{
		RoleARN:           "arn:aws:iam::RGW12345678901234567:role/backup-writer",
		Audience:          "radosgw-sts",
		TokenExpiration:   3600,
		EndpointURL:       "https://s3.ceph.internal",
		EndpointURLSTS:    "https://sts.ceph.internal",
		EndpointURLS3:     "https://s3data.ceph.internal",
		Region:            "default",
		CABundleConfigMap: "radosgw-ca",
		CABundleKey:       "ca.crt",
		RoleSessionName:   "{{.Namespace}}-{{.PodName}}-{{.ServiceAccount}}",
		SkipContainers:    map[string]struct{}{"istio-proxy": {}},
	}

	ops, mutated, err := m.Mutate(pod, "storage", id)
	if err != nil {
		t.Fatalf("Mutate error: %v", err)
	}
	if !mutated || len(ops) == 0 {
		t.Fatal("expected pod to be mutated")
	}

	// Ensure valid JSON serialization and verify expected patch paths.
	raw, err := json.Marshal(ops)
	if err != nil {
		t.Fatalf("marshal patch ops: %v", err)
	}
	patchJSON := string(raw)

	wantSubstrings := []string{
		`"/spec/initContainers/0/env"`,
		`"/spec/initContainers/0/volumeMounts"`,
		`"/spec/containers/0/env"`,
		`"/spec/containers/0/volumeMounts"`,
		`"/spec/volumes"`,
		`"AWS_ROLE_ARN"`,
		`"arn:aws:iam::RGW12345678901234567:role/backup-writer"`,
		`"AWS_WEB_IDENTITY_TOKEN_FILE"`,
		`"/var/run/secrets/radosgw.ceph.io/serviceaccount/token"`,
		`"AWS_ENDPOINT_URL"`,
		`"https://s3.ceph.internal"`,
		`"AWS_ENDPOINT_URL_STS"`,
		`"https://sts.ceph.internal"`,
		`"AWS_ENDPOINT_URL_S3"`,
		`"https://s3data.ceph.internal"`,
		`"AWS_REGION"`,
		`"AWS_DEFAULT_REGION"`,
		`"AWS_CA_BUNDLE"`,
		`"/var/run/secrets/radosgw.ceph.io/ca/ca.crt"`,
		`"AWS_ROLE_SESSION_NAME"`,
		`"storage-backup-job-backup-sa"`,
		`"radosgw-sts-token"`,
		`"radosgw-ca-bundle"`,
	}
	for _, s := range wantSubstrings {
		if !strings.Contains(patchJSON, s) {
			t.Errorf("patch JSON missing expected substring %s\nfull patch: %s", s, patchJSON)
		}
	}

	// Container index 1 (istio-proxy) must be skipped.
	if strings.Contains(patchJSON, "/spec/containers/1/") {
		t.Errorf("skipped container istio-proxy was unexpectedly mutated:\n%s", patchJSON)
	}
}

func TestMutateIdempotentDoesNotClobberUserValues(t *testing.T) {
	cfg := config.Default()
	m := New(cfg)

	pod := &corev1.Pod{
		Spec: corev1.PodSpec{
			ServiceAccountName: "app",
			Containers: []corev1.Container{
				{
					Name: "app",
					Env: []corev1.EnvVar{
						{Name: "AWS_ROLE_ARN", Value: "arn:aws:iam:::role/custom-user-role"},
						{Name: "AWS_WEB_IDENTITY_TOKEN_FILE", Value: "/custom/token"},
						{Name: "AWS_ENDPOINT_URL", Value: "https://custom.s3"},
					},
					VolumeMounts: []corev1.VolumeMount{
						{Name: config.DefaultTokenVolumeName, MountPath: cfg.TokenMountPath, ReadOnly: true},
					},
				},
			},
			Volumes: []corev1.Volume{
				{Name: config.DefaultTokenVolumeName},
			},
		},
	}

	id := &resolver.ResolvedIdentity{
		RoleARN:         "arn:aws:iam:::role/from-sa",
		Audience:        "radosgw-sts",
		TokenExpiration: 3600,
		EndpointURL:     "https://from-sa.s3",
	}

	ops, mutated, err := m.Mutate(pod, "default", id)
	if err != nil {
		t.Fatalf("Mutate error: %v", err)
	}
	if mutated || len(ops) != 0 {
		t.Fatalf("expected no-op for already-configured pod, got mutated=%v ops=%+v", mutated, ops)
	}
}

func TestMutateSecretCABundleAppendsToExistingSlices(t *testing.T) {
	cfg := config.Default()
	m := New(cfg)

	pod := &corev1.Pod{
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{
				{
					Name: "app",
					Env:  []corev1.EnvVar{{Name: "FOO", Value: "bar"}},
					VolumeMounts: []corev1.VolumeMount{
						{Name: "data", MountPath: "/data"},
					},
				},
			},
			Volumes: []corev1.Volume{{Name: "data"}},
		},
	}

	id := &resolver.ResolvedIdentity{
		RoleARN:         "arn:aws:iam:::role/app",
		Audience:        "radosgw-sts",
		TokenExpiration: 7200,
		CABundleSecret:  "custom-ca-secret",
		CABundleKey:     "bundle.pem",
	}

	ops, mutated, err := m.Mutate(pod, "default", id)
	if err != nil || !mutated {
		t.Fatalf("Mutate = (%+v, %v, %v)", ops, mutated, err)
	}

	// Verify append paths ("/-") are used when slices already exist.
	sawEnvAppend := false
	sawMountAppend := false
	sawVolAppend := false
	for _, op := range ops {
		switch op.Path {
		case "/spec/containers/0/env/-":
			sawEnvAppend = true
		case "/spec/containers/0/volumeMounts/-":
			sawMountAppend = true
		case "/spec/volumes/-":
			sawVolAppend = true
		}
	}
	if !sawEnvAppend || !sawMountAppend || !sawVolAppend {
		t.Fatalf("expected append ops for existing slices, got: %+v", ops)
	}
}

func TestMutateAllContainersSkippedIsNoop(t *testing.T) {
	m := New(config.Default())
	pod := &corev1.Pod{
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "only"}},
		},
	}
	id := &resolver.ResolvedIdentity{
		RoleARN:         "arn:aws:iam:::role/app",
		Audience:        "radosgw-sts",
		TokenExpiration: 3600,
		SkipContainers:  map[string]struct{}{"only": {}},
	}
	ops, mutated, err := m.Mutate(pod, "default", id)
	if err != nil || mutated || len(ops) != 0 {
		t.Fatalf("expected no-op when all containers skipped, got (%+v, %v, %v)", ops, mutated, err)
	}
}

func TestRenderSessionName(t *testing.T) {
	got, err := RenderSessionName("{{.Namespace}}/{{.PodName}}", "prod", "api-0", "", "api-sa")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "prod-api-0" {
		t.Fatalf("got %q, want %q", got, "prod-api-0")
	}

	// Long output truncated to 64 chars.
	longName := strings.Repeat("a", 80)
	got, err = RenderSessionName(longName, "ns", "pod", "", "sa")
	if err != nil || len(got) != 64 {
		t.Fatalf("len(got)=%d err=%v, want len=64", len(got), err)
	}

	// 1-char padded to min length 2.
	got, err = RenderSessionName("x", "ns", "pod", "", "sa")
	if err != nil || len(got) != 2 {
		t.Fatalf("got=%q err=%v, want len=2", got, err)
	}

	// Bad template returns error.
	if _, err := RenderSessionName("{{.NoSuchField}}", "ns", "pod", "", "sa"); err == nil {
		t.Fatal("expected error for unknown template field")
	}
}
