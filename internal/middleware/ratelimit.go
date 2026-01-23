package middleware

import (
	"encoding/xml"
	"net/http"

	"golang.org/x/time/rate"
)

// RateLimiter creates a middleware that limits requests per second.
// Returns 429 Too Many Requests with S3-compatible error when limit is exceeded.
func RateLimiter(rps float64, burst int) func(http.Handler) http.Handler {
	limiter := rate.NewLimiter(rate.Limit(rps), burst)

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !limiter.Allow() {
				type Error struct {
					XMLName xml.Name `xml:"Error"`
					Code    string   `xml:"Code"`
					Message string   `xml:"Message"`
				}

				w.Header().Set("Retry-After", "1")
				w.Header().Set("Content-Type", "application/xml")
				w.WriteHeader(http.StatusTooManyRequests)
				xml.NewEncoder(w).Encode(Error{
					Code:    "SlowDown",
					Message: "Rate limit exceeded",
				})
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
