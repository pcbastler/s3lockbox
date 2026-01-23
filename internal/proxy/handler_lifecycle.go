package proxy

import (
	"io"
	"net/http"

	"s3lockbox/internal/types"

	"github.com/go-chi/chi/v5"
)

// handleBucketLifecycle handles lifecycle operations on buckets.
// Routes: PUT/GET/DELETE /{bucket}?lifecycle
func (h *Handler) handleBucketLifecycle(w http.ResponseWriter, r *http.Request) {
	// Check if feature is enabled
	if !h.config.Features.LifecycleEnabled() {
		h.writeError(w, types.ErrNotImplemented)
		return
	}

	bucket := chi.URLParam(r, "bucket")

	switch r.Method {
	case http.MethodPut:
		h.handlePutBucketLifecycle(w, r, bucket)
	case http.MethodGet:
		h.handleGetBucketLifecycle(w, r, bucket)
	case http.MethodDelete:
		h.handleDeleteBucketLifecycle(w, r, bucket)
	default:
		h.writeError(w, types.ErrInvalidRequest)
	}
}

// handlePutBucketLifecycle handles PUT /{bucket}?lifecycle
func (h *Handler) handlePutBucketLifecycle(w http.ResponseWriter, r *http.Request, bucket string) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		h.writeError(w, types.NewProxyError(types.ErrInvalidRequest, err))
		return
	}

	if err := h.store.PutBucketLifecycle(r.Context(), bucket, body); err != nil {
		h.writeError(w, err)
		return
	}

	w.WriteHeader(http.StatusOK)
}

// handleGetBucketLifecycle handles GET /{bucket}?lifecycle
func (h *Handler) handleGetBucketLifecycle(w http.ResponseWriter, r *http.Request, bucket string) {
	configXML, err := h.store.GetBucketLifecycle(r.Context(), bucket)
	if err != nil {
		h.writeError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(http.StatusOK)
	w.Write(configXML)
}

// handleDeleteBucketLifecycle handles DELETE /{bucket}?lifecycle
func (h *Handler) handleDeleteBucketLifecycle(w http.ResponseWriter, r *http.Request, bucket string) {
	if err := h.store.DeleteBucketLifecycle(r.Context(), bucket); err != nil {
		h.writeError(w, err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}
