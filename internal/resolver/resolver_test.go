package resolver

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/tools/cache"

	"github.com/fitbeard/radosgw-pod-identity-webhook/internal/config"
)

type staticSAStore struct {
	sas map[string]*corev1.ServiceAccount
}

func (s *staticSAStore) Get(_ context.Context, ns, name string) (*corev1.ServiceAccount, error) {
	return s.sas[ns+"/"+name], nil
}

func (s *staticSAStore) HasSynced() bool { return true }

func TestResolvePrecedenceAndOverrides(t *testing.T) {
	cfg := config.Default()
	cfg.EndpointURL = "https://global.s3.internal"
	cfg.Region = "default"
	cfg.CABundleConfigMap = "global-ca"
	cfg.TokenExpirationJitter = 300

	roleMap := NewRoleMapStore()
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "role-map", Namespace: "webhook"},
		Data: map[string]string{
			"mappings.yaml": `
"apps/cm-only":
  roleArn: "arn:aws:iam::RGW12345678901234567:role/cm-role"
  audience: "cm-audience"
  tokenExpiration: 3600
  endpointUrl: "https://cm.s3.internal"
  endpointUrlSts: "https://cm.sts.internal"
  endpointUrlS3: "https://cm.s3data.internal"
  region: "zg-cm"
  caBundleSecret: "cm-ca-secret"
  caBundleKey: "root.pem"
  roleSessionName: "{{.Namespace}}-{{.PodName}}"
"apps/merged":
  roleArn: "arn:aws:iam:::role/from-cm"
  audience: "cm-aud"
  endpointUrl: "https://cm.s3.internal"
`,
		},
	}
	count, err := roleMap.UpdateFromConfigMap(cm, "mappings.yaml")
	if err != nil || count != 2 {
		t.Fatalf("UpdateFromConfigMap = (%d, %v), want (2, nil)", count, err)
	}

	sas := &staticSAStore{
		sas: map[string]*corev1.ServiceAccount{
			"apps/sa-only": {
				ObjectMeta: metav1.ObjectMeta{
					Name:      "sa-only",
					Namespace: "apps",
					Annotations: map[string]string{
						"radosgw.ceph.io/role-arn":         "arn:aws:iam::team_a:role/s3/reader",
						"radosgw.ceph.io/endpoint-url-sts": "https://sa.sts.internal",
						"radosgw.ceph.io/endpoint-url-s3":  "https://sa.s3.internal",
					},
				},
			},
			"apps/merged": {
				ObjectMeta: metav1.ObjectMeta{
					Name:      "merged",
					Namespace: "apps",
					Annotations: map[string]string{
						"radosgw.ceph.io/role-arn":         "arn:aws:iam:::role/from-sa",
						"radosgw.ceph.io/ca-bundle-secret": "sa-secret-ca",
					},
				},
			},
		},
	}

	r := New(cfg, sas, roleMap).WithJitterFunc(func(_ int64) int64 { return 120 })

	t.Run("ConfigMap only mapping", func(t *testing.T) {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "worker-1",
				Namespace: "apps",
				Annotations: map[string]string{
					"radosgw.ceph.io/skip-containers": "sidecar, init-wait",
				},
			},
			Spec: corev1.PodSpec{ServiceAccountName: "cm-only"},
		}
		id, err := r.Resolve(context.Background(), "apps", pod)
		if err != nil {
			t.Fatalf("Resolve error: %v", err)
		}
		if id == nil {
			t.Fatal("expected non-nil ResolvedIdentity")
		}
		if id.RoleARN != "arn:aws:iam::RGW12345678901234567:role/cm-role" {
			t.Fatalf("RoleARN = %q", id.RoleARN)
		}
		if id.Audience != "cm-audience" {
			t.Fatalf("Audience = %q", id.Audience)
		}
		if id.TokenExpiration != 3720 { // 3600 + 120 jitter
			t.Fatalf("TokenExpiration = %d, want 3720", id.TokenExpiration)
		}
		if id.CABundleSecret != "cm-ca-secret" || id.CABundleConfigMap != "" || id.CABundleKey != "root.pem" {
			t.Fatalf("unexpected CA bundle: cm=%q sec=%q key=%q", id.CABundleConfigMap, id.CABundleSecret, id.CABundleKey)
		}
		if _, ok := id.SkipContainers["sidecar"]; !ok {
			t.Fatalf("expected sidecar in skip containers: %+v", id.SkipContainers)
		}
		if _, ok := id.SkipContainers["init-wait"]; !ok {
			t.Fatalf("expected init-wait in skip containers: %+v", id.SkipContainers)
		}
	})

	t.Run("SA overrides ConfigMap and switches CA from ConfigMap to Secret", func(t *testing.T) {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "apps",
				Annotations: map[string]string{
					"radosgw.ceph.io/token-expiration": "1200",
				},
			},
			Spec: corev1.PodSpec{ServiceAccountName: "merged"},
		}
		id, err := r.Resolve(context.Background(), "apps", pod)
		if err != nil {
			t.Fatalf("Resolve error: %v", err)
		}
		if id.RoleARN != "arn:aws:iam:::role/from-sa" {
			t.Fatalf("RoleARN = %q, want SA override", id.RoleARN)
		}
		if id.Audience != "cm-aud" {
			t.Fatalf("Audience = %q, want inherited CM audience", id.Audience)
		}
		if id.TokenExpiration != 1320 { // 1200 pod override + 120 jitter
			t.Fatalf("TokenExpiration = %d, want 1320", id.TokenExpiration)
		}
		if id.CABundleSecret != "sa-secret-ca" || id.CABundleConfigMap != "" {
			t.Fatalf("expected SA secret CA to clear global ConfigMap CA: cm=%q sec=%q", id.CABundleConfigMap, id.CABundleSecret)
		}
	})

	t.Run("Pod opt-out via inject=false", func(t *testing.T) {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Annotations: map[string]string{"radosgw.ceph.io/inject": "false"},
			},
			Spec: corev1.PodSpec{ServiceAccountName: "sa-only"},
		}
		id, err := r.Resolve(context.Background(), "apps", pod)
		if err != nil || id != nil {
			t.Fatalf("expected (nil, nil) on opt-out, got (%+v, %v)", id, err)
		}
	})

	t.Run("Unannotated SA returns nil without error", func(t *testing.T) {
		pod := &corev1.Pod{Spec: corev1.PodSpec{ServiceAccountName: "plain"}}
		id, err := r.Resolve(context.Background(), "apps", pod)
		if err != nil || id != nil {
			t.Fatalf("expected (nil, nil), got (%+v, %v)", id, err)
		}
	})
}

func TestResolveFailClosedValidationErrors(t *testing.T) {
	cfg := config.Default()

	tests := []struct {
		name    string
		saAnns  map[string]string
		podAnns map[string]string
	}{
		{
			name:   "malformed role ARN",
			saAnns: map[string]string{"radosgw.ceph.io/role-arn": "not-an-arn"},
		},
		{
			name:   "empty explicit role ARN",
			saAnns: map[string]string{"radosgw.ceph.io/role-arn": "  "},
		},
		{
			name: "expiration below 600s",
			saAnns: map[string]string{
				"radosgw.ceph.io/role-arn":         "arn:aws:iam:::role/app",
				"radosgw.ceph.io/token-expiration": "300",
			},
		},
		{
			name: "non-integer pod expiration",
			saAnns: map[string]string{
				"radosgw.ceph.io/role-arn": "arn:aws:iam:::role/app",
			},
			podAnns: map[string]string{
				"radosgw.ceph.io/token-expiration": "1h",
			},
		},
		{
			name: "mutually exclusive CA bundle annotations",
			saAnns: map[string]string{
				"radosgw.ceph.io/role-arn":            "arn:aws:iam:::role/app",
				"radosgw.ceph.io/ca-bundle-configmap": "cm-a",
				"radosgw.ceph.io/ca-bundle-secret":    "sec-b",
			},
		},
		{
			name: "path traversal in CA bundle key",
			saAnns: map[string]string{
				"radosgw.ceph.io/role-arn":      "arn:aws:iam:::role/app",
				"radosgw.ceph.io/ca-bundle-key": "../etc/passwd",
			},
		},
		{
			name: "invalid endpoint URL",
			saAnns: map[string]string{
				"radosgw.ceph.io/role-arn":     "arn:aws:iam:::role/app",
				"radosgw.ceph.io/endpoint-url": "s3.internal:443",
			},
		},
		{
			name:    "invalid inject annotation value",
			saAnns:  map[string]string{"radosgw.ceph.io/role-arn": "arn:aws:iam:::role/app"},
			podAnns: map[string]string{"radosgw.ceph.io/inject": "maybe"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sas := &staticSAStore{
				sas: map[string]*corev1.ServiceAccount{
					"default/app": {
						ObjectMeta: metav1.ObjectMeta{
							Name:        "app",
							Namespace:   "default",
							Annotations: tc.saAnns,
						},
					},
				},
			}
			r := New(cfg, sas, nil)
			pod := &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Annotations: tc.podAnns},
				Spec:       corev1.PodSpec{ServiceAccountName: "app"},
			}
			_, err := r.Resolve(context.Background(), "default", pod)
			if err == nil {
				t.Fatal("expected ValidationError, got nil")
			}
			if !IsValidationError(err) {
				t.Fatalf("expected ValidationError, got %T: %v", err, err)
			}
		})
	}
}

func TestRoleMapKeepsLastKnownGoodOnInvalidUpdate(t *testing.T) {
	store := NewRoleMapStore()

	good := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "rm", Namespace: "sys"},
		Data: map[string]string{
			"mappings.yaml": `"ns/sa": { roleArn: "arn:aws:iam:::role/good" }`,
		},
	}
	if n, err := store.UpdateFromConfigMap(good, "mappings.yaml"); err != nil || n != 1 {
		t.Fatalf("good update failed: n=%d err=%v", n, err)
	}

	bad := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "rm", Namespace: "sys"},
		Data: map[string]string{
			"mappings.yaml": `"ns/sa": { unknownField: "boom" }`,
		},
	}
	if _, err := store.UpdateFromConfigMap(bad, "mappings.yaml"); err == nil {
		t.Fatal("expected strict YAML parse error")
	}

	entry, ok := store.Lookup("ns", "sa")
	if !ok || entry.RoleARN != "arn:aws:iam:::role/good" {
		t.Fatalf("expected previous good entry to be preserved, got (%+v, %v)", entry, ok)
	}
}

func TestInformerSAStoreFallback(t *testing.T) {
	client := fake.NewClientset()
	factory := informers.NewSharedInformerFactory(client, 0)

	fallbackCalled := 0
	store := NewInformerSAStore(factory, client, 2*time.Second, func() {
		fallbackCalled++
	}, nil)

	stopCh := make(chan struct{})
	defer close(stopCh)
	factory.Start(stopCh)
	if !cache.WaitForCacheSync(stopCh, store.HasSynced) {
		t.Fatal("cache failed to sync")
	}

	// Create SA directly in API server and query immediately (if not yet in cache, fallback fetches it).
	sa := &corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "fresh-sa",
			Namespace: "default",
			Annotations: map[string]string{
				"radosgw.ceph.io/role-arn": "arn:aws:iam:::role/fresh",
			},
		},
	}
	if _, err := client.CoreV1().ServiceAccounts("default").Create(context.Background(), sa, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create SA: %v", err)
	}

	got, err := store.Get(context.Background(), "default", "fresh-sa")
	if err != nil {
		t.Fatalf("store.Get error: %v", err)
	}
	if got == nil || got.Name != "fresh-sa" {
		t.Fatalf("got %+v, want fresh-sa", got)
	}

	// Missing SA returns (nil, nil).
	missing, err := store.Get(context.Background(), "default", "does-not-exist")
	if err != nil || missing != nil {
		t.Fatalf("missing SA = (%+v, %v), want (nil, nil)", missing, err)
	}
	if fallbackCalled == 0 {
		t.Fatal("expected fallback callback to be invoked for missing SA")
	}
}

func TestRoleMapRejectsInvalidSessionNameTemplate(t *testing.T) {
	store := NewRoleMapStore()
	bad := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "rm", Namespace: "sys"},
		Data: map[string]string{
			"mappings.yaml": `"ns/sa": { roleArn: "arn:aws:iam:::role/app", roleSessionName: "{{.NoSuchField}}" }`,
		},
	}
	if _, err := store.UpdateFromConfigMap(bad, "mappings.yaml"); err == nil {
		t.Fatal("expected error for invalid roleSessionName template in ConfigMap")
	}
}

func TestRoleMapWatcherLifecycle(t *testing.T) {
	client := fake.NewClientset()
	store := NewRoleMapStore()

	var lastCount atomic.Int64
	var errCount atomic.Int64

	watcher, err := NewRoleMapWatcher(
		client,
		"webhook",
		"role-map",
		"mappings.yaml",
		store,
		func(n int) { lastCount.Store(int64(n)) },
		func() { errCount.Add(1) },
		nil,
	)
	if err != nil {
		t.Fatalf("NewRoleMapWatcher: %v", err)
	}

	stopCh := make(chan struct{})
	defer close(stopCh)
	watcher.Start(stopCh)
	if !cache.WaitForCacheSync(stopCh, watcher.HasSynced) {
		t.Fatal("role-map watcher failed to sync")
	}

	waitFor := func(desc string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if cond() {
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s", desc)
	}

	// 1. Add valid ConfigMap.
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "role-map", Namespace: "webhook"},
		Data: map[string]string{
			"mappings.yaml": `"apps/worker": { roleArn: "arn:aws:iam:::role/worker-v1" }`,
		},
	}
	if _, err := client.CoreV1().ConfigMaps("webhook").Create(context.Background(), cm, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create ConfigMap: %v", err)
	}
	waitFor("initial entry loaded", func() bool {
		e, ok := store.Lookup("apps", "worker")
		return ok && e.RoleARN == "arn:aws:iam:::role/worker-v1" && lastCount.Load() == 1
	})

	// 2. Update with invalid template -> keeps v1 and increments error count.
	cm.Data["mappings.yaml"] = `"apps/worker": { roleArn: "arn:aws:iam:::role/worker-v2", roleSessionName: "{{.BadField}}" }`
	if _, err := client.CoreV1().ConfigMaps("webhook").Update(context.Background(), cm, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("update invalid ConfigMap: %v", err)
	}
	waitFor("error callback invoked", func() bool { return errCount.Load() >= 1 })
	if e, ok := store.Lookup("apps", "worker"); !ok || e.RoleARN != "arn:aws:iam:::role/worker-v1" {
		t.Fatalf("expected v1 preserved after bad update, got (%+v, %v)", e, ok)
	}

	// 3. Delete ConfigMap -> clears store.
	if err := client.CoreV1().ConfigMaps("webhook").Delete(context.Background(), "role-map", metav1.DeleteOptions{}); err != nil {
		t.Fatalf("delete ConfigMap: %v", err)
	}
	waitFor("store cleared on delete", func() bool { return store.Len() == 0 && lastCount.Load() == 0 })
}
