package proxy

import (
	"encoding/json"
	"encoding/xml"
	"log/slog"
	"net/http"
	"strings"

	"s3lockbox/internal/config"
	"s3lockbox/internal/multipart"
	"s3lockbox/internal/storage"
	"s3lockbox/internal/types"

	"github.com/go-chi/chi/v5"
)

// Handler provides HTTP handlers for S3 API.
type Handler struct {
	store     *storage.Store
	multipart *multipart.Manager
	presign   PresignService
	config    *config.Config
}

// NewHandler creates the HTTP handler.
func NewHandler(store *storage.Store, mp *multipart.Manager, presign PresignService, cfg *config.Config) *Handler {
	return &Handler{
		store:     store,
		multipart: mp,
		presign:   presign,
		config:    cfg,
	}
}

// Router returns the configured HTTP router.
func (h *Handler) Router() http.Handler {
	r := chi.NewRouter()

	// Presign API endpoint
	r.Post("/_presign", h.handlePresignAPI)

	// List all buckets (root path)
	r.Get("/", h.handleListBuckets)

	// S3 API endpoints
	r.Route("/{bucket}", func(r chi.Router) {
		// Bucket operations (exact path match)
		r.Head("/", h.handleHeadBucket)
		r.Get("/", h.handleListObjects)
		r.Put("/", h.handleBucketPut)       // For ?lifecycle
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

// checkConditionalHeaders checks If-Match and If-None-Match headers.
// Returns true if the request should continue, false if a response was sent.
func (h *Handler) checkConditionalHeaders(w http.ResponseWriter, r *http.Request, etag string) bool {
	// Skip if feature is disabled
	if !h.config.Features.ConditionalRequestsEnabled() {
		return true
	}

	// Handle If-None-Match (typically used for caching)
	if ifNoneMatch := r.Header.Get("If-None-Match"); ifNoneMatch != "" {
		// Normalize ETag for comparison (handle with/without quotes)
		normalizedETag := strings.Trim(etag, "\"")
		normalizedMatch := strings.Trim(ifNoneMatch, "\"")

		if normalizedMatch == "*" || normalizedMatch == normalizedETag {
			w.WriteHeader(http.StatusNotModified)
			return false
		}
	}

	// Handle If-Match (typically used for conditional updates)
	if ifMatch := r.Header.Get("If-Match"); ifMatch != "" {
		normalizedETag := strings.Trim(etag, "\"")
		normalizedMatch := strings.Trim(ifMatch, "\"")

		if normalizedMatch != "*" && normalizedMatch != normalizedETag {
			h.writeError(w, types.ErrPreconditionFailed)
			return false
		}
	}

	return true
}

// normalizeKey cleans up and validates an object key.
// Returns empty string for invalid keys.
// S3 keys should not have leading slashes.
func normalizeKey(key string) string {
	if key == "" {
		return ""
	}
	// Remove leading slashes (S3 keys don't use them)
	key = strings.TrimLeft(key, "/")
	// Remove duplicate slashes
	for strings.Contains(key, "//") {
		key = strings.ReplaceAll(key, "//", "/")
	}
	return key
}

// handlePresignAPI handles presigned URL generation.
func (h *Handler) handlePresignAPI(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Bucket    string `json:"bucket"`
		Key       string `json:"key"`
		Method    string `json:"method"`
		ExpiresIn int    `json:"expires_in"`
	}

	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.writeError(w, types.ErrInvalidRequest)
		return
	}

	if req.Bucket == "" {
		h.writeError(w, types.ErrInvalidRequest)
		return
	}
	if req.Method == "" {
		req.Method = "GET"
	}

	// Get client IP for potential binding
	clientIP := ExtractClientIP(r)

	url, err := h.presign.Generate(req.Bucket, req.Key, req.Method, req.ExpiresIn, clientIP)
	if err != nil {
		h.writeError(w, types.NewProxyError(types.ErrInternalError, err))
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"url": url})
}

// writeError writes an S3 error response.
func (h *Handler) writeError(w http.ResponseWriter, err error) {
	type Error struct {
		XMLName xml.Name `xml:"Error"`
		Code    string   `xml:"Code"`
		Message string   `xml:"Message"`
	}

	pe, ok := err.(*types.ProxyError)
	if !ok {
		// Log non-ProxyError errors for debugging
		slog.Error("internal error", "error", err)
		pe = types.ErrInternalError
	} else if pe.Cause != nil {
		// Log the underlying cause for ProxyErrors with internal code
		if pe.Internal != "" {
			slog.Error("request error", "code", pe.Code, "internal", pe.Internal, "cause", pe.Cause)
		} else {
			slog.Error("request error", "code", pe.Code, "cause", pe.Cause)
		}
	} else if pe.HTTPStatus >= 500 {
		// Log server errors with internal code
		if pe.Internal != "" {
			slog.Error("server error", "code", pe.Code, "internal", pe.Internal, "message", pe.Message)
		} else {
			slog.Error("server error", "code", pe.Code, "message", pe.Message)
		}
	}

	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(pe.HTTPStatus)
	xml.NewEncoder(w).Encode(Error{
		Code:    pe.Code,
		Message: pe.Message,
	})
}
