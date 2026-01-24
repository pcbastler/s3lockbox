package proxy

import (
	"log/slog"
	"net/http"

	"s3lockbox/internal/config"
	"s3lockbox/internal/middleware"

	"github.com/go-chi/chi/v5"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// RouterOptions contains configuration for the HTTP router.
type RouterOptions struct {
	Config      *config.Config
	Version     string
	AuditLogger *slog.Logger
}

// RouterWithOptions returns the configured HTTP router with all middleware.
func (h *Handler) RouterWithOptions(opts RouterOptions) http.Handler {
	r := chi.NewRouter()

	// === Middleware Stack (order matters!) ===

	// 1. Request ID - first to ensure all logs have it
	r.Use(middleware.RequestID)

	// 2. Panic Recovery - early to catch panics in other middleware
	r.Use(middleware.Recovery)

	// 3. Version Header
	if opts.Version != "" {
		r.Use(middleware.VersionHeader(opts.Version))
	}

	// 4. Real IP (trusted proxies)
	if len(opts.Config.Server.TrustedProxies) > 0 {
		nets, err := middleware.ParseCIDRs(opts.Config.Server.TrustedProxies)
		if err != nil {
			slog.Warn("failed to parse trusted proxies", "error", err)
		} else {
			r.Use(middleware.RealIP(nets))
		}
	}

	// 5. Rate Limiting (before heavy processing)
	if opts.Config.RateLimit.Enabled {
		r.Use(middleware.RateLimiter(
			opts.Config.RateLimit.RequestsPerSecond,
			opts.Config.RateLimit.Burst,
		))
	}

	// 6. Body Size Limits
	if opts.Config.Server.MaxRequestBody != "" {
		maxBytes, err := config.ParseSize(opts.Config.Server.MaxRequestBody)
		if err != nil {
			slog.Warn("failed to parse max_request_body", "error", err)
		} else if maxBytes > 0 {
			r.Use(middleware.BodyLimit(maxBytes))
		}
	}

	// 7. Metrics
	if opts.Config.Metrics.Enabled {
		r.Use(middleware.Metrics)
	}

	// 8. AWS Signature V4 Verification (if enabled)
	if opts.Config.Auth.SigV4.Enabled {
		r.Use(middleware.SigV4Auth(opts.Config))
	}

	// 9. Audit Logging (last middleware to capture final state)
	if opts.AuditLogger != nil {
		r.Use(middleware.Audit(opts.AuditLogger))
	}

	// === Routes ===

	// Health endpoints (no auth, before bucket routes)
	r.Get("/_health", h.handleHealth)
	r.Get("/_ready", h.handleReady)

	// Metrics endpoint
	if opts.Config.Metrics.Enabled {
		path := opts.Config.Metrics.Path
		if path == "" {
			path = "/_metrics"
		}
		r.Handle(path, promhttp.Handler())
	}

	// Presign API endpoint
	r.Post("/_presign", h.handlePresignAPI)

	// List all buckets (root path)
	r.Get("/", h.handleListBuckets)

	// S3 API endpoints
	r.Route("/{bucket}", func(r chi.Router) {
		// Bucket operations (exact path match)
		r.Head("/", h.handleHeadBucket)
		r.Get("/", h.handleListObjects)
		r.Put("/", h.handleBucketPut)    // For ?lifecycle
		r.Delete("/", h.handleBucketDelete) // For ?lifecycle

		// Object operations - use /* wildcard to capture all remaining path segments
		// This correctly handles paths like /bucket/folder/subfolder/file.txt
		r.Put("/*", h.handlePutOrMultipart)
		r.Get("/*", h.handleGetObject)
		r.Delete("/*", h.handleDeleteOrAbortMultipart)
		r.Head("/*", h.handleHeadObject)
		r.Post("/*", h.handlePostObject)
	})

	return r
}
