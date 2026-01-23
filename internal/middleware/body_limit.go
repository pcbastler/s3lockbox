package middleware

import (
	"encoding/xml"
	"net/http"
)

// BodyLimit creates a middleware that limits the request body size.
// Returns 413 Entity Too Large with S3-compatible error when limit is exceeded.
func BodyLimit(maxBytes int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Check Content-Length header first for early rejection
			if r.ContentLength > maxBytes {
				type Error struct {
					XMLName xml.Name `xml:"Error"`
					Code    string   `xml:"Code"`
					Message string   `xml:"Message"`
				}

				w.Header().Set("Content-Type", "application/xml")
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				xml.NewEncoder(w).Encode(Error{
					Code:    "EntityTooLarge",
					Message: "Request body exceeds maximum allowed size",
				})
				return
			}

			// Wrap the body with a max bytes reader for safety
			if maxBytes > 0 {
				r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
			}

			next.ServeHTTP(w, r)
		})
	}
}
