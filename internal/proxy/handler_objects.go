package proxy

import (
	"encoding/xml"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"s3lockbox/internal/crypto"
	"s3lockbox/internal/types"

	"github.com/go-chi/chi/v5"
)

// handlePutOrMultipart handles PUT /{bucket}/{key}
func (h *Handler) handlePutOrMultipart(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()

	// Check for multipart upload part
	if query.Has("uploadId") && query.Has("partNumber") {
		h.handleUploadPart(w, r)
		return
	}

	// Check for copy operation (x-amz-copy-source header)
	if copySource := r.Header.Get("x-amz-copy-source"); copySource != "" {
		h.handleCopyObject(w, r, copySource)
		return
	}

	h.handlePutObject(w, r)
}

// handleCopyObject handles PUT with x-amz-copy-source header.
func (h *Handler) handleCopyObject(w http.ResponseWriter, r *http.Request, copySource string) {
	// Check if feature is enabled
	if !h.config.Features.CopyObjectEnabled() {
		h.writeError(w, types.ErrNotImplemented)
		return
	}

	// Check if AAD is enabled (CopyObject not supported with AAD)
	if h.config.Encryption.AAD.Enabled {
		h.writeError(w, &types.ProxyError{
			Code:       "NotImplemented",
			Message:    "CopyObject not supported when AAD is enabled. Disable AAD or use GET+PUT.",
			HTTPStatus: 501,
		})
		return
	}

	dstBucket := chi.URLParam(r, "bucket")
	dstKey := normalizeKey(chi.URLParam(r, "*"))

	if dstKey == "" {
		h.writeError(w, types.ErrInvalidRequest)
		return
	}

	// Parse copy source: /bucket/key or bucket/key
	srcBucket, srcKey, err := parseCopySource(copySource)
	if err != nil {
		h.writeError(w, types.ErrInvalidCopySource)
		return
	}

	if err := h.store.CopyObject(r.Context(), srcBucket, srcKey, dstBucket, dstKey); err != nil {
		h.writeError(w, err)
		return
	}

	// Return CopyObjectResult XML
	type CopyObjectResult struct {
		XMLName      xml.Name `xml:"CopyObjectResult"`
		LastModified string   `xml:"LastModified"`
		ETag         string   `xml:"ETag"`
	}

	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(http.StatusOK)
	xml.NewEncoder(w).Encode(CopyObjectResult{
		LastModified: "2024-01-01T00:00:00.000Z", // Placeholder, ideally from backend
		ETag:         `""`,
	})
}

// parseCopySource parses the x-amz-copy-source header.
// Format: /bucket/key or bucket/key (URL-encoded)
func parseCopySource(source string) (bucket, key string, err error) {
	// Remove leading slash if present
	source = strings.TrimPrefix(source, "/")

	// URL decode
	decoded, err := url.PathUnescape(source)
	if err != nil {
		return "", "", err
	}

	// Split into bucket and key
	parts := strings.SplitN(decoded, "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", fmt.Errorf("invalid copy source format")
	}

	return parts[0], parts[1], nil
}

// handlePutObject handles PUT /{bucket}/{key}
func (h *Handler) handlePutObject(w http.ResponseWriter, r *http.Request) {
	bucket := chi.URLParam(r, "bucket")
	key := normalizeKey(chi.URLParam(r, "*"))
	contentType := r.Header.Get("Content-Type")

	if key == "" {
		h.writeError(w, types.ErrInvalidRequest)
		return
	}

	// Extract user metadata from x-amz-meta-* headers
	userMetadata := extractUserMetadata(r)

	if err := h.store.Put(r.Context(), bucket, key, r.Body, r.ContentLength, contentType, userMetadata); err != nil {
		h.writeError(w, err)
		return
	}

	w.WriteHeader(http.StatusOK)
}

// extractUserMetadata extracts x-amz-meta-* headers from the request.
func extractUserMetadata(r *http.Request) map[string]string {
	metadata := make(map[string]string)
	for key, values := range r.Header {
		lowerKey := strings.ToLower(key)
		if strings.HasPrefix(lowerKey, "x-amz-meta-") && len(values) > 0 {
			// Remove the x-amz-meta- prefix
			metaKey := strings.TrimPrefix(lowerKey, "x-amz-meta-")
			metadata[metaKey] = values[0]
		}
	}
	return metadata
}

// handleGetObject handles GET /{bucket}/{key}
func (h *Handler) handleGetObject(w http.ResponseWriter, r *http.Request) {
	// Check for presigned URL
	if h.presign.IsPresigned(r) {
		bucket, key, method, valid := h.presign.Validate(r)
		if !valid {
			h.writeError(w, types.ErrPresignInvalid)
			return
		}
		if method != "GET" && method != r.Method {
			h.writeError(w, types.ErrAccessDenied)
			return
		}
		h.doGetObject(w, r, bucket, key)
		return
	}

	bucket := chi.URLParam(r, "bucket")
	key := normalizeKey(chi.URLParam(r, "*"))
	h.doGetObject(w, r, bucket, key)
}

func (h *Handler) doGetObject(w http.ResponseWriter, r *http.Request, bucket, key string) {
	if key == "" {
		h.writeError(w, types.ErrInvalidRequest)
		return
	}

	// Check for version ID query parameter
	versionId := r.URL.Query().Get("versionId")

	// Check for range request (range requests with versioning handled separately)
	rangeHeader := r.Header.Get("Range")
	if rangeHeader != "" && versionId == "" {
		h.handleRangeRequest(w, r, bucket, key, rangeHeader)
		return
	}

	var body io.ReadCloser
	var meta *types.ObjectMeta
	var err error

	if versionId != "" {
		if !h.config.Features.VersioningEnabled() {
			h.writeError(w, types.ErrNotImplemented)
			return
		}
		body, meta, err = h.store.GetVersion(r.Context(), bucket, key, versionId)
	} else {
		body, meta, err = h.store.Get(r.Context(), bucket, key)
	}

	if err != nil {
		h.writeError(w, err)
		return
	}

	// Handle delete marker
	if meta.IsDeleteMarker {
		w.Header().Set("x-amz-delete-marker", "true")
		if meta.VersionId != "" {
			w.Header().Set("x-amz-version-id", meta.VersionId)
		}
		h.writeError(w, types.ErrMethodNotAllowed)
		return
	}

	defer body.Close()

	// Check conditional headers (If-Match, If-None-Match)
	if meta.ETag != "" && !h.checkConditionalHeaders(w, r, meta.ETag) {
		return // Response already sent (304 or 412)
	}

	// Set version ID header if present
	if meta.VersionId != "" {
		w.Header().Set("x-amz-version-id", meta.VersionId)
	}

	// Set headers
	w.Header().Set("Content-Length", strconv.FormatInt(meta.Size, 10))
	if meta.ContentType != "" {
		w.Header().Set("Content-Type", meta.ContentType)
	}
	if meta.ETag != "" {
		w.Header().Set("ETag", meta.ETag)
	}
	if !meta.LastModified.IsZero() {
		w.Header().Set("Last-Modified", meta.LastModified.UTC().Format(http.TimeFormat))
	}

	// Set user metadata as x-amz-meta-* headers
	setUserMetadataHeaders(w, meta.Metadata)

	if _, err := io.Copy(w, body); err != nil {
		slog.Error("streaming GET failed", "bucket", bucket, "key", key, "error", err)
	}
}

// setUserMetadataHeaders writes user metadata as x-amz-meta-* response headers.
func setUserMetadataHeaders(w http.ResponseWriter, metadata map[string]string) {
	for key, value := range metadata {
		w.Header().Set("x-amz-meta-"+key, value)
	}
}

// handleRangeRequest handles GET with Range header
func (h *Handler) handleRangeRequest(w http.ResponseWriter, r *http.Request, bucket, key, rangeHeader string) {
	// First get total size
	meta, err := h.store.Head(r.Context(), bucket, key)
	if err != nil {
		h.writeError(w, err)
		return
	}

	start, end, ok := crypto.ParseRangeHeader(rangeHeader, meta.Size)
	if !ok {
		h.writeError(w, types.ErrInvalidRange)
		return
	}

	body, length, err := h.store.GetRange(r.Context(), bucket, key, start, end)
	if err != nil {
		h.writeError(w, err)
		return
	}
	defer body.Close()

	w.Header().Set("Content-Length", strconv.FormatInt(length, 10))
	w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, meta.Size))
	w.Header().Set("Accept-Ranges", "bytes")
	if meta.ContentType != "" {
		w.Header().Set("Content-Type", meta.ContentType)
	}
	w.WriteHeader(http.StatusPartialContent)

	if _, err := io.Copy(w, body); err != nil {
		slog.Error("streaming RANGE failed", "bucket", bucket, "key", key, "error", err)
	}
}

// handleDeleteOrAbortMultipart handles DELETE /{bucket}/{key}
func (h *Handler) handleDeleteOrAbortMultipart(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()

	// Check for multipart abort
	if query.Has("uploadId") {
		h.handleAbortMultipart(w, r)
		return
	}

	h.handleDeleteObject(w, r)
}

// handleDeleteObject handles DELETE /{bucket}/{key}
func (h *Handler) handleDeleteObject(w http.ResponseWriter, r *http.Request) {
	bucket := chi.URLParam(r, "bucket")
	key := normalizeKey(chi.URLParam(r, "*"))

	if key == "" {
		h.writeError(w, types.ErrInvalidRequest)
		return
	}

	versionId := r.URL.Query().Get("versionId")

	var result *types.DeleteResult
	var err error

	if versionId != "" {
		if !h.config.Features.VersioningEnabled() {
			h.writeError(w, types.ErrNotImplemented)
			return
		}
		result, err = h.store.DeleteVersion(r.Context(), bucket, key, versionId)
	} else {
		result, err = h.store.Delete(r.Context(), bucket, key)
	}

	if err != nil {
		h.writeError(w, err)
		return
	}

	// Set version headers if present
	if result != nil {
		if result.VersionId != "" {
			w.Header().Set("x-amz-version-id", result.VersionId)
		}
		if result.DeleteMarker {
			w.Header().Set("x-amz-delete-marker", "true")
		}
	}

	w.WriteHeader(http.StatusNoContent)
}

// handleHeadObject handles HEAD /{bucket}/{key}
func (h *Handler) handleHeadObject(w http.ResponseWriter, r *http.Request) {
	bucket := chi.URLParam(r, "bucket")
	key := normalizeKey(chi.URLParam(r, "*"))

	if key == "" {
		h.writeError(w, types.ErrInvalidRequest)
		return
	}

	versionId := r.URL.Query().Get("versionId")

	var meta *types.ObjectMeta
	var err error

	if versionId != "" {
		if !h.config.Features.VersioningEnabled() {
			h.writeError(w, types.ErrNotImplemented)
			return
		}
		meta, err = h.store.HeadVersion(r.Context(), bucket, key, versionId)
	} else {
		meta, err = h.store.Head(r.Context(), bucket, key)
	}

	if err != nil {
		h.writeError(w, err)
		return
	}

	// Handle delete marker
	if meta.IsDeleteMarker {
		w.Header().Set("x-amz-delete-marker", "true")
		if meta.VersionId != "" {
			w.Header().Set("x-amz-version-id", meta.VersionId)
		}
		h.writeError(w, types.ErrMethodNotAllowed)
		return
	}

	// Check conditional headers (If-Match, If-None-Match)
	if meta.ETag != "" && !h.checkConditionalHeaders(w, r, meta.ETag) {
		return // Response already sent (304 or 412)
	}

	// Set version ID header if present
	if meta.VersionId != "" {
		w.Header().Set("x-amz-version-id", meta.VersionId)
	}

	w.Header().Set("Content-Length", strconv.FormatInt(meta.Size, 10))
	if meta.ContentType != "" {
		w.Header().Set("Content-Type", meta.ContentType)
	}
	if meta.ETag != "" {
		w.Header().Set("ETag", meta.ETag)
	}
	if !meta.LastModified.IsZero() {
		w.Header().Set("Last-Modified", meta.LastModified.UTC().Format(http.TimeFormat))
	}

	// Set user metadata as x-amz-meta-* headers
	setUserMetadataHeaders(w, meta.Metadata)

	w.WriteHeader(http.StatusOK)
}
