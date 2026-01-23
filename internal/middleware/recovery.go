package middleware

import (
	"encoding/xml"
	"log/slog"
	"net/http"
	"runtime/debug"
)

// Recovery is a middleware that recovers from panics and returns an S3-compatible error response.
// It logs the panic with the request ID and stack trace for debugging.
func Recovery(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if err := recover(); err != nil {
				requestID := GetRequestID(r.Context())

				slog.Error("panic recovered",
					"request_id", requestID,
					"error", err,
					"stack", string(debug.Stack()),
					"method", r.Method,
					"path", r.URL.Path)

				// S3-compatible XML error response
				type Error struct {
					XMLName   xml.Name `xml:"Error"`
					Code      string   `xml:"Code"`
					Message   string   `xml:"Message"`
					RequestID string   `xml:"RequestId,omitempty"`
				}

				w.Header().Set("Content-Type", "application/xml")
				w.WriteHeader(http.StatusInternalServerError)
				xml.NewEncoder(w).Encode(Error{
					Code:      "InternalError",
					Message:   "Internal server error",
					RequestID: requestID,
				})
			}
		}()
		next.ServeHTTP(w, r)
	})
}
