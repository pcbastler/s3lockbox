package middleware

import "net/http"

// VersionHeader is a middleware that adds the X-S3Lockbox-Version header to all responses.
func VersionHeader(version string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-S3Lockbox-Version", version)
			next.ServeHTTP(w, r)
		})
	}
}
