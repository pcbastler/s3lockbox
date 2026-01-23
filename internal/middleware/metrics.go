package middleware

import (
	"net/http"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var (
	// RequestsTotal counts total requests by method and status.
	RequestsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "s3lockbox_requests_total",
			Help: "Total number of requests",
		},
		[]string{"method", "status"},
	)

	// RequestDuration tracks request duration by method.
	RequestDuration = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "s3lockbox_request_duration_seconds",
			Help:    "Request duration in seconds",
			Buckets: prometheus.DefBuckets,
		},
		[]string{"method"},
	)

	// EncryptedBytesTotal tracks total bytes encrypted.
	EncryptedBytesTotal = promauto.NewCounter(
		prometheus.CounterOpts{
			Name: "s3lockbox_encrypted_bytes_total",
			Help: "Total bytes encrypted",
		},
	)

	// ActiveMultipartUploads tracks number of active multipart uploads.
	ActiveMultipartUploads = promauto.NewGauge(
		prometheus.GaugeOpts{
			Name: "s3lockbox_active_multipart_uploads",
			Help: "Number of active multipart uploads",
		},
	)
)

// metricsResponseWriter wraps http.ResponseWriter to capture status code.
type metricsResponseWriter struct {
	http.ResponseWriter
	statusCode int
}

func (rw *metricsResponseWriter) WriteHeader(code int) {
	rw.statusCode = code
	rw.ResponseWriter.WriteHeader(code)
}

// Metrics is a middleware that records Prometheus metrics for each request.
func Metrics(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()

		wrapped := &metricsResponseWriter{ResponseWriter: w, statusCode: http.StatusOK}
		next.ServeHTTP(wrapped, r)

		duration := time.Since(start).Seconds()
		status := strconv.Itoa(wrapped.statusCode)

		RequestsTotal.WithLabelValues(r.Method, status).Inc()
		RequestDuration.WithLabelValues(r.Method).Observe(duration)
	})
}

// RecordEncryptedBytes adds bytes to the encrypted bytes counter.
func RecordEncryptedBytes(bytes int64) {
	EncryptedBytesTotal.Add(float64(bytes))
}

// IncrementActiveMultipartUploads increments the active multipart uploads gauge.
func IncrementActiveMultipartUploads() {
	ActiveMultipartUploads.Inc()
}

// DecrementActiveMultipartUploads decrements the active multipart uploads gauge.
func DecrementActiveMultipartUploads() {
	ActiveMultipartUploads.Dec()
}
