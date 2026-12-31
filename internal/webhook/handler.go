package webhook

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/fitbeard/radosgw-pod-identity-webhook/internal/metrics"
	"github.com/fitbeard/radosgw-pod-identity-webhook/internal/mutator"
	"github.com/fitbeard/radosgw-pod-identity-webhook/internal/resolver"
)

const maxAdmissionBodyBytes = 1 << 20 // 1 MiB

// Handler serves admission.k8s.io/v1 MutatingAdmissionWebhook HTTP requests.
type Handler struct {
	resolver *resolver.Resolver
	mutator  *mutator.Mutator
	metrics  *metrics.Metrics
	logger   *slog.Logger
}

// NewHandler creates a webhook HTTP handler.
func NewHandler(r *resolver.Resolver, m *mutator.Mutator, met *metrics.Metrics, logger *slog.Logger) *Handler {
	return &Handler{
		resolver: r,
		mutator:  m,
		metrics:  met,
		logger:   logger,
	}
}

// ServeHTTP handles POST /mutate with an admission.k8s.io/v1 AdmissionReview payload.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()

	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	ct := r.Header.Get("Content-Type")
	if !strings.HasPrefix(ct, "application/json") {
		http.Error(w, "unsupported content type: expected application/json", http.StatusUnsupportedMediaType)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxAdmissionBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		h.metrics.ObserveAdmission(metrics.OutcomeError, time.Since(start))
		http.Error(w, fmt.Sprintf("read request body: %v", err), http.StatusBadRequest)
		return
	}

	var review admissionv1.AdmissionReview
	if err := json.Unmarshal(body, &review); err != nil {
		h.metrics.ObserveAdmission(metrics.OutcomeError, time.Since(start))
		http.Error(w, fmt.Sprintf("decode AdmissionReview: %v", err), http.StatusBadRequest)
		return
	}
	if review.Request == nil {
		h.metrics.ObserveAdmission(metrics.OutcomeError, time.Since(start))
		http.Error(w, "AdmissionReview.request is required", http.StatusBadRequest)
		return
	}

	req := review.Request
	resp := &admissionv1.AdmissionResponse{
		UID:     req.UID,
		Allowed: true,
	}

	outcome := metrics.OutcomeUnchanged

	// Only mutate Pod CREATE requests; pass everything else through unchanged.
	if req.Operation == admissionv1.Create && (req.Resource.Resource == "pods" || req.Kind.Kind == "Pod") {
		var pod corev1.Pod
		if err := json.Unmarshal(req.Object.Raw, &pod); err != nil {
			h.metrics.ObserveAdmission(metrics.OutcomeError, time.Since(start))
			http.Error(w, fmt.Sprintf("decode Pod object: %v", err), http.StatusBadRequest)
			return
		}

		id, err := h.resolver.Resolve(r.Context(), req.Namespace, &pod)
		if err != nil {
			if resolver.IsValidationError(err) {
				outcome = metrics.OutcomeDeniedValidation
				resp.Allowed = false
				resp.Result = &metav1.Status{
					Status:  metav1.StatusFailure,
					Reason:  metav1.StatusReasonInvalid,
					Code:    http.StatusBadRequest,
					Message: err.Error(),
				}
				if h.logger != nil {
					h.logger.Warn("denied pod due to invalid RGW pod identity configuration",
						"uid", req.UID, "namespace", req.Namespace, "pod", podDisplayName(&pod), "error", err)
				}
				h.writeReview(w, resp, outcome, start)
				return
			}
			// Infrastructure/lookup failure -> HTTP 500 so Kubernetes failurePolicy applies.
			h.metrics.ObserveAdmission(metrics.OutcomeError, time.Since(start))
			if h.logger != nil {
				h.logger.Error("failed to resolve RGW pod identity",
					"uid", req.UID, "namespace", req.Namespace, "pod", podDisplayName(&pod), "error", err)
			}
			http.Error(w, fmt.Sprintf("resolve pod identity: %v", err), http.StatusInternalServerError)
			return
		}

		if id != nil {
			ops, mutated, err := h.mutator.Mutate(&pod, req.Namespace, id)
			if err != nil {
				if resolver.IsValidationError(err) {
					outcome = metrics.OutcomeDeniedValidation
					resp.Allowed = false
					resp.Result = &metav1.Status{
						Status:  metav1.StatusFailure,
						Reason:  metav1.StatusReasonInvalid,
						Code:    http.StatusBadRequest,
						Message: err.Error(),
					}
					if h.logger != nil {
						h.logger.Warn("denied pod due to invalid mutation template/config",
							"uid", req.UID, "namespace", req.Namespace, "pod", podDisplayName(&pod), "error", err)
					}
					h.writeReview(w, resp, outcome, start)
					return
				}
				h.metrics.ObserveAdmission(metrics.OutcomeError, time.Since(start))
				http.Error(w, fmt.Sprintf("mutate pod: %v", err), http.StatusInternalServerError)
				return
			}

			if mutated {
				patchBytes, err := json.Marshal(ops)
				if err != nil {
					h.metrics.ObserveAdmission(metrics.OutcomeError, time.Since(start))
					http.Error(w, fmt.Sprintf("marshal JSON patch: %v", err), http.StatusInternalServerError)
					return
				}
				patchType := admissionv1.PatchTypeJSONPatch
				resp.PatchType = &patchType
				resp.Patch = patchBytes
				outcome = metrics.OutcomeMutated
				if h.logger != nil {
					h.logger.Info("mutated pod for RGW STS web identity",
						"uid", req.UID,
						"namespace", req.Namespace,
						"pod", podDisplayName(&pod),
						"roleArn", id.RoleARN,
						"patchOps", len(ops),
					)
				}
			}
		}
	}

	h.writeReview(w, resp, outcome, start)
}

func (h *Handler) writeReview(w http.ResponseWriter, resp *admissionv1.AdmissionResponse, outcome string, start time.Time) {
	out := admissionv1.AdmissionReview{
		TypeMeta: metav1.TypeMeta{
			APIVersion: admissionv1.SchemeGroupVersion.String(),
			Kind:       "AdmissionReview",
		},
		Response: resp,
	}

	payload, err := json.Marshal(out)
	if err != nil {
		h.metrics.ObserveAdmission(metrics.OutcomeError, time.Since(start))
		http.Error(w, fmt.Sprintf("encode AdmissionReview: %v", err), http.StatusInternalServerError)
		return
	}

	h.metrics.ObserveAdmission(outcome, time.Since(start))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(payload)
}

func podDisplayName(pod *corev1.Pod) string {
	if pod.Name != "" {
		return pod.Name
	}
	if pod.GenerateName != "" {
		return pod.GenerateName + "*"
	}
	return "<unnamed>"
}
