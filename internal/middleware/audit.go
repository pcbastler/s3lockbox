package middleware

import (
	"log/slog"
	"net/http"
	"time"
)

// auditResponseWriter wraps http.ResponseWriter to capture status code and bytes written.
type auditResponseWriter struct {
	http.ResponseWriter
	statusCode int
	bytesOut   int64
}

func (w *auditResponseWriter) WriteHeader(code int) {
	w.statusCode = code
	w.ResponseWriter.WriteHeader(code)
}

func (w *auditResponseWriter) Write(b []byte) (int, error) {
	n, err := w.ResponseWriter.Write(b)
	w.bytesOut += int64(n)
	return n, err
}

// Audit creates a middleware that logs audit events for each request.
// The logger parameter should be a dedicated audit logger (can be same as default or separate file).
func Audit(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()

			wrapped := &auditResponseWriter{
				ResponseWriter: w,
				statusCode:     http.StatusOK,
			}

			next.ServeHTTP(wrapped, r)

			duration := time.Since(start)

			logger.Info("audit",
				"timestamp", start.UTC().Format(time.RFC3339),
				"request_id", GetRequestID(r.Context()),
				"method", r.Method,
				"path", r.URL.Path,
				"client_ip", GetClientIP(r.Context()),
				"user_agent", r.Header.Get("User-Agent"),
				"status", wrapped.statusCode,
				"bytes_in", r.ContentLength,
				"bytes_out", wrapped.bytesOut,
				"duration_ms", duration.Milliseconds(),
			)
		})
	}
}
