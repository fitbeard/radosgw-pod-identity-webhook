package metrics

import (
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/fitbeard/radosgw-pod-identity-webhook/internal/buildinfo"
)

const namespace = "radosgw_webhook"

// Outcome label values for admission_requests_total and admission_duration_seconds.
const (
	OutcomeMutated          = "mutated"
	OutcomeUnchanged        = "unchanged"
	OutcomeDeniedValidation = "denied_validation"
	OutcomeError            = "error"
)

// Metrics encapsulates a dedicated Prometheus registry and all webhook collectors.
type Metrics struct {
	registry             *prometheus.Registry
	admissionRequests    *prometheus.CounterVec
	admissionDuration    *prometheus.HistogramVec
	saCacheFallbacks     prometheus.Counter
	roleMapEntries       prometheus.Gauge
	roleMapReloadErrors  prometheus.Counter
	tlsCertExpirySeconds prometheus.Gauge
	tlsCertReloadErrors  prometheus.Counter
}

// New creates a Metrics instance backed by an isolated Prometheus registry.
func New() *Metrics {
	reg := prometheus.NewRegistry()
	reg.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)

	m := &Metrics{
		registry: reg,
		admissionRequests: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Namespace: namespace,
				Name:      "admission_requests_total",
				Help:      "Total number of admission review requests processed by outcome.",
			},
			[]string{"outcome"},
		),
		admissionDuration: prometheus.NewHistogramVec(
			prometheus.HistogramOpts{
				Namespace: namespace,
				Name:      "admission_duration_seconds",
				Help:      "Duration of admission review handling in seconds.",
				Buckets:   prometheus.DefBuckets,
			},
			[]string{"outcome"},
		),
		saCacheFallbacks: prometheus.NewCounter(
			prometheus.CounterOpts{
				Namespace: namespace,
				Name:      "sa_cache_fallback_total",
				Help:      "Total number of direct Kubernetes API fallbacks after a ServiceAccount informer cache miss.",
			},
		),
		roleMapEntries: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Namespace: namespace,
				Name:      "rolemap_entries",
				Help:      "Current number of ServiceAccount-to-role entries loaded from the role-map ConfigMap.",
			},
		),
		roleMapReloadErrors: prometheus.NewCounter(
			prometheus.CounterOpts{
				Namespace: namespace,
				Name:      "rolemap_reload_errors_total",
				Help:      "Total number of failed role-map ConfigMap reload attempts.",
			},
		),
		tlsCertExpirySeconds: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Namespace: namespace,
				Name:      "tls_cert_expiry_timestamp_seconds",
				Help:      "Unix timestamp when the currently loaded webhook TLS certificate expires.",
			},
		),
		tlsCertReloadErrors: prometheus.NewCounter(
			prometheus.CounterOpts{
				Namespace: namespace,
				Name:      "tls_cert_reload_errors_total",
				Help:      "Total number of failed TLS certificate reload attempts.",
			},
		),
	}

	buildInfo := prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Namespace: namespace,
			Name:      "build_info",
			Help:      "Build metadata for radosgw-pod-identity-webhook.",
		},
		[]string{"version", "commit", "date"},
	)
	buildInfo.WithLabelValues(buildinfo.Version, buildinfo.Commit, buildinfo.Date).Set(1)

	reg.MustRegister(
		m.admissionRequests,
		m.admissionDuration,
		m.saCacheFallbacks,
		m.roleMapEntries,
		m.roleMapReloadErrors,
		m.tlsCertExpirySeconds,
		m.tlsCertReloadErrors,
		buildInfo,
	)

	return m
}

// Handler returns the HTTP handler serving Prometheus metrics.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{})
}

func (m *Metrics) ObserveAdmission(outcome string, dur time.Duration) {
	if m == nil {
		return
	}
	m.admissionRequests.WithLabelValues(outcome).Inc()
	m.admissionDuration.WithLabelValues(outcome).Observe(dur.Seconds())
}

func (m *Metrics) IncSACacheFallback() {
	if m != nil {
		m.saCacheFallbacks.Inc()
	}
}

func (m *Metrics) SetRoleMapEntries(n int) {
	if m != nil {
		m.roleMapEntries.Set(float64(n))
	}
}

func (m *Metrics) IncRoleMapReloadError() {
	if m != nil {
		m.roleMapReloadErrors.Inc()
	}
}

func (m *Metrics) SetTLSCertExpiry(notAfter time.Time) {
	if m != nil {
		m.tlsCertExpirySeconds.Set(float64(notAfter.Unix()))
	}
}

func (m *Metrics) IncTLSCertReloadError() {
	if m != nil {
		m.tlsCertReloadErrors.Inc()
	}
}
