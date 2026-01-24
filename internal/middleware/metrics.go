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

	// OrphanCleanupTotal counts total orphaned uploads aborted.
	OrphanCleanupTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "s3lockbox_orphan_cleanup_total",
			Help: "Total orphaned multipart uploads aborted",
		},
		[]string{"bucket", "status"},
	)

	// OrphanScannedTotal counts total uploads scanned during cleanup.
	OrphanScannedTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "s3lockbox_orphan_scanned_total",
			Help: "Total multipart uploads scanned during orphan cleanup",
		},
		[]string{"bucket"},
	)

	// OrphanCleanupDuration tracks cleanup duration per bucket.
	OrphanCleanupDuration = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "s3lockbox_orphan_cleanup_duration_seconds",
			Help:    "Orphan cleanup scan duration in seconds",
			Buckets: prometheus.ExponentialBuckets(0.1, 2, 10), // 0.1s to ~102s
		},
		[]string{"bucket"},
	)

	// OrphanCleanupLastRun tracks when the last cleanup ran.
	OrphanCleanupLastRun = promauto.NewGauge(
		prometheus.GaugeOpts{
			Name: "s3lockbox_orphan_cleanup_last_run_timestamp",
			Help: "Unix timestamp of last orphan cleanup run",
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

// OrphanCleanerMetricsRecorder implements OrphanCleanerMetrics using Prometheus.
type OrphanCleanerMetricsRecorder struct{}

// NewOrphanCleanerMetrics creates a new metrics recorder for orphan cleanup.
func NewOrphanCleanerMetrics() *OrphanCleanerMetricsRecorder {
	return &OrphanCleanerMetricsRecorder{}
}

// RecordOrphanCleanup records an orphan cleanup operation.
func (m *OrphanCleanerMetricsRecorder) RecordOrphanCleanup(bucket string, success bool) {
	status := "success"
	if !success {
		status = "failed"
	}
	OrphanCleanupTotal.WithLabelValues(bucket, status).Inc()
}

// RecordOrphanScanned records the number of uploads scanned.
func (m *OrphanCleanerMetricsRecorder) RecordOrphanScanned(bucket string, count int) {
	OrphanScannedTotal.WithLabelValues(bucket).Add(float64(count))
}

// RecordOrphanCleanupDuration records the cleanup scan duration.
func (m *OrphanCleanerMetricsRecorder) RecordOrphanCleanupDuration(bucket string, duration time.Duration) {
	OrphanCleanupDuration.WithLabelValues(bucket).Observe(duration.Seconds())
}

// RecordOrphanCleanupTimestamp records the current timestamp as last cleanup run.
func (m *OrphanCleanerMetricsRecorder) RecordOrphanCleanupTimestamp() {
	OrphanCleanupLastRun.SetToCurrentTime()
}
