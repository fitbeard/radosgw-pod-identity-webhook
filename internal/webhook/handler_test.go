package webhook

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"

	"github.com/fitbeard/radosgw-pod-identity-webhook/internal/config"
	"github.com/fitbeard/radosgw-pod-identity-webhook/internal/metrics"
	"github.com/fitbeard/radosgw-pod-identity-webhook/internal/mutator"
	"github.com/fitbeard/radosgw-pod-identity-webhook/internal/resolver"
)

type fakeSAStore struct {
	sas map[string]*corev1.ServiceAccount
}

func (f *fakeSAStore) Get(_ context.Context, ns, name string) (*corev1.ServiceAccount, error) {
	return f.sas[ns+"/"+name], nil
}

func (f *fakeSAStore) HasSynced() bool { return true }

func makeReviewRequest(t *testing.T, uid string, ns string, pod *corev1.Pod) *http.Request {
	t.Helper()
	podBytes, err := json.Marshal(pod)
	if err != nil {
		t.Fatal(err)
	}
	review := admissionv1.AdmissionReview{
		TypeMeta: metav1.TypeMeta{
			APIVersion: "admission.k8s.io/v1",
			Kind:       "AdmissionReview",
		},
		Request: &admissionv1.AdmissionRequest{
			UID:       types.UID(uid),
			Namespace: ns,
			Operation: admissionv1.Create,
			Resource:  metav1.GroupVersionResource{Version: "v1", Resource: "pods"},
			Kind:      metav1.GroupVersionKind{Version: "v1", Kind: "Pod"},
			Object:    runtime.RawExtension{Raw: podBytes},
		},
	}
	body, err := json.Marshal(review)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/mutate", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	return req
}

func TestHandlerMutatesValidPod(t *testing.T) {
	cfg := config.Default()
	cfg.EndpointURL = "https://s3.ceph.internal"
	cfg.Region = "default"

	store := &fakeSAStore{
		sas: map[string]*corev1.ServiceAccount{
			"prod/app-sa": {
				ObjectMeta: metav1.ObjectMeta{
					Name:      "app-sa",
					Namespace: "prod",
					Annotations: map[string]string{
						"radosgw.ceph.io/role-arn": "arn:aws:iam::RGW12345678901234567:role/app",
					},
				},
			},
		},
	}

	h := NewHandler(resolver.New(cfg, store, nil), mutator.New(cfg), metrics.New(), nil)

	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "app-0"},
		Spec: corev1.PodSpec{
			ServiceAccountName: "app-sa",
			Containers:         []corev1.Container{{Name: "app", Image: "alpine"}},
		},
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, makeReviewRequest(t, "uid-123", "prod", pod))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}

	var resp admissionv1.AdmissionReview
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.APIVersion != "admission.k8s.io/v1" || resp.Kind != "AdmissionReview" {
		t.Fatalf("unexpected TypeMeta: %+v", resp.TypeMeta)
	}
	if resp.Response == nil || resp.Response.UID != "uid-123" || !resp.Response.Allowed {
		t.Fatalf("unexpected response: %+v", resp.Response)
	}
	if resp.Response.PatchType == nil || *resp.Response.PatchType != admissionv1.PatchTypeJSONPatch {
		t.Fatalf("expected JSONPatch, got %v", resp.Response.PatchType)
	}
	if !strings.Contains(string(resp.Response.Patch), "arn:aws:iam::RGW12345678901234567:role/app") {
		t.Fatalf("patch missing role ARN: %s", string(resp.Response.Patch))
	}
}

func TestHandlerDeniesInvalidAnnotationFailClosed(t *testing.T) {
	cfg := config.Default()
	store := &fakeSAStore{
		sas: map[string]*corev1.ServiceAccount{
			"default/bad-sa": {
				ObjectMeta: metav1.ObjectMeta{
					Name:      "bad-sa",
					Namespace: "default",
					Annotations: map[string]string{
						"radosgw.ceph.io/role-arn": "arn:wrong:format",
					},
				},
			},
		},
	}

	h := NewHandler(resolver.New(cfg, store, nil), mutator.New(cfg), metrics.New(), nil)

	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "bad-pod"},
		Spec: corev1.PodSpec{
			ServiceAccountName: "bad-sa",
			Containers:         []corev1.Container{{Name: "app", Image: "alpine"}},
		},
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, makeReviewRequest(t, "uid-bad", "default", pod))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 AdmissionReview denial", rec.Code)
	}

	var resp admissionv1.AdmissionReview
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.Response == nil || resp.Response.Allowed {
		t.Fatalf("expected fail-closed denial, got %+v", resp.Response)
	}
	if resp.Response.UID != "uid-bad" {
		t.Fatalf("UID = %q, want uid-bad", resp.Response.UID)
	}
	if resp.Response.Result == nil || resp.Response.Result.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 status result, got %+v", resp.Response.Result)
	}
}

func TestHandlerRejectsBadHTTPRequests(t *testing.T) {
	cfg := config.Default()
	h := NewHandler(resolver.New(cfg, &fakeSAStore{}, nil), mutator.New(cfg), metrics.New(), nil)

	// GET -> 405
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/mutate", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET status = %d, want 405", rec.Code)
	}

	// Wrong Content-Type -> 415
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/mutate", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "text/plain")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("bad content-type status = %d, want 415", rec.Code)
	}

	// Missing request object -> 400
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/mutate", strings.NewReader(`{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview"}`))
	req.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("missing request status = %d, want 400", rec.Code)
	}
}
