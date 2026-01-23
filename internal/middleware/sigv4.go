package middleware

import (
	"log/slog"
	"net/http"

	"s3lockbox/internal/auth"
	"s3lockbox/internal/config"
)

// SigV4Auth returns a middleware that verifies AWS Signature V4 authentication.
// If SigV4 is disabled in config, the middleware passes requests through unchanged.
func SigV4Auth(cfg *config.Config) func(http.Handler) http.Handler {
	// Build credentials map from config
	credentials := make(map[string]string)
	if cfg.Auth.SigV4.Enabled {
		for _, cred := range cfg.Auth.SigV4.Credentials {
			credentials[cred.AccessKey] = cred.SecretKey
		}
	}

	verifier := auth.NewSigV4Verifier(credentials, cfg.Backend.Region)

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Skip if SigV4 is disabled
			if !cfg.Auth.SigV4.Enabled {
				next.ServeHTTP(w, r)
				return
			}

			// Skip health and metrics endpoints
			if r.URL.Path == "/_health" || r.URL.Path == "/_ready" || r.URL.Path == cfg.Metrics.Path {
				next.ServeHTTP(w, r)
				return
			}

			// Verify signature
			accessKey, err := verifier.Verify(r)
			if err != nil {
				slog.Warn("signature verification failed",
					"error", err,
					"path", r.URL.Path,
					"remote_addr", r.RemoteAddr,
				)
				writeSignatureError(w, err.Error())
				return
			}

			slog.Debug("signature verified", "access_key", accessKey, "path", r.URL.Path)
			next.ServeHTTP(w, r)
		})
	}
}

// writeSignatureError writes an S3-compatible signature error response.
func writeSignatureError(w http.ResponseWriter, message string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(http.StatusForbidden)
	w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?>
<Error>
    <Code>SignatureDoesNotMatch</Code>
    <Message>The request signature we calculated does not match the signature you provided.</Message>
    <Detail>` + message + `</Detail>
</Error>`))
}
