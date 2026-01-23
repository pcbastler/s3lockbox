package proxy

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"s3lockbox/internal/crypto"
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

// NewHandler creates the HTTP handler.
func NewHandler(store *storage.Store, mp *multipart.Manager, presign PresignService) *Handler {
	return &Handler{
		store:     store,
		multipart: mp,
		presign:   presign,
	}
}

// Router returns the configured HTTP router.
func (h *Handler) Router() http.Handler {
	r := chi.NewRouter()

	// Presign API endpoint
	r.Post("/_presign", h.handlePresignAPI)

	// S3 API endpoints
	r.Route("/{bucket}", func(r chi.Router) {
		// Bucket operations (exact path match)
		r.Head("/", h.handleHeadBucket)
		r.Get("/", h.handleListObjects)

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

// handleHeadBucket handles HEAD /{bucket}
func (h *Handler) handleHeadBucket(w http.ResponseWriter, r *http.Request) {
	bucket := chi.URLParam(r, "bucket")

	if err := h.store.HeadBucket(r.Context(), bucket); err != nil {
		h.writeError(w, err)
		return
	}

	w.WriteHeader(http.StatusOK)
}

// handleListObjects handles GET /{bucket}
func (h *Handler) handleListObjects(w http.ResponseWriter, r *http.Request) {
	bucket := chi.URLParam(r, "bucket")
	query := r.URL.Query()

	prefix := query.Get("prefix")
	delimiter := query.Get("delimiter")
	maxKeysStr := query.Get("max-keys")
	token := query.Get("continuation-token")

	maxKeys := 1000
	if maxKeysStr != "" {
		if n, err := strconv.Atoi(maxKeysStr); err == nil && n > 0 {
			maxKeys = n
		}
	}

	result, err := h.store.List(r.Context(), bucket, prefix, delimiter, maxKeys, token)
	if err != nil {
		h.writeError(w, err)
		return
	}

	h.writeListResponse(w, bucket, prefix, delimiter, maxKeys, result)
}

// handlePutOrMultipart handles PUT /{bucket}/{key}
func (h *Handler) handlePutOrMultipart(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()

	// Check for multipart upload part
	if query.Has("uploadId") && query.Has("partNumber") {
		h.handleUploadPart(w, r)
		return
	}

	h.handlePutObject(w, r)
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

	if err := h.store.Put(r.Context(), bucket, key, r.Body, r.ContentLength, contentType); err != nil {
		h.writeError(w, err)
		return
	}

	w.WriteHeader(http.StatusOK)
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

	// Check for range request
	rangeHeader := r.Header.Get("Range")
	if rangeHeader != "" {
		h.handleRangeRequest(w, r, bucket, key, rangeHeader)
		return
	}

	body, meta, err := h.store.Get(r.Context(), bucket, key)
	if err != nil {
		h.writeError(w, err)
		return
	}
	defer body.Close()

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

	if _, err := io.Copy(w, body); err != nil {
		slog.Error("streaming GET failed", "bucket", bucket, "key", key, "error", err)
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

	if err := h.store.Delete(r.Context(), bucket, key); err != nil {
		h.writeError(w, err)
		return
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

	meta, err := h.store.Head(r.Context(), bucket, key)
	if err != nil {
		h.writeError(w, err)
		return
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

	w.WriteHeader(http.StatusOK)
}

// handlePostObject handles POST /{bucket}/{key}
func (h *Handler) handlePostObject(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()

	// Create multipart upload
	if query.Has("uploads") {
		h.handleCreateMultipart(w, r)
		return
	}

	// Complete multipart upload
	if query.Has("uploadId") {
		h.handleCompleteMultipart(w, r)
		return
	}

	h.writeError(w, types.ErrInvalidRequest)
}

// handleCreateMultipart handles POST /{bucket}/{key}?uploads
func (h *Handler) handleCreateMultipart(w http.ResponseWriter, r *http.Request) {
	bucket := chi.URLParam(r, "bucket")
	key := normalizeKey(chi.URLParam(r, "*"))
	contentType := r.Header.Get("Content-Type")

	if key == "" {
		h.writeError(w, types.ErrInvalidRequest)
		return
	}

	uploadID, err := h.multipart.Create(r.Context(), bucket, key, contentType)
	if err != nil {
		h.writeError(w, err)
		return
	}

	type InitiateMultipartUploadResult struct {
		XMLName  xml.Name `xml:"InitiateMultipartUploadResult"`
		Bucket   string   `xml:"Bucket"`
		Key      string   `xml:"Key"`
		UploadId string   `xml:"UploadId"`
	}

	result := InitiateMultipartUploadResult{
		Bucket:   bucket,
		Key:      key,
		UploadId: uploadID,
	}

	w.Header().Set("Content-Type", "application/xml")
	xml.NewEncoder(w).Encode(result)
}

// handleUploadPart handles PUT /{bucket}/{key}?uploadId=X&partNumber=N
func (h *Handler) handleUploadPart(w http.ResponseWriter, r *http.Request) {
	bucket := chi.URLParam(r, "bucket")
	key := normalizeKey(chi.URLParam(r, "*"))
	query := r.URL.Query()

	if key == "" {
		h.writeError(w, types.ErrInvalidRequest)
		return
	}

	uploadID := query.Get("uploadId")
	partNumStr := query.Get("partNumber")

	partNum, err := strconv.Atoi(partNumStr)
	if err != nil || partNum < 1 {
		h.writeError(w, types.ErrInvalidRequest)
		return
	}

	etag, err := h.multipart.UploadPart(r.Context(), bucket, key, uploadID, partNum, r.Body)
	if err != nil {
		h.writeError(w, err)
		return
	}

	w.Header().Set("ETag", etag)
	w.WriteHeader(http.StatusOK)
}

// handleCompleteMultipart handles POST /{bucket}/{key}?uploadId=X
func (h *Handler) handleCompleteMultipart(w http.ResponseWriter, r *http.Request) {
	bucket := chi.URLParam(r, "bucket")
	key := normalizeKey(chi.URLParam(r, "*"))
	uploadID := r.URL.Query().Get("uploadId")

	if key == "" {
		h.writeError(w, types.ErrInvalidRequest)
		return
	}

	// Parse request body
	type Part struct {
		PartNumber int    `xml:"PartNumber"`
		ETag       string `xml:"ETag"`
	}
	type CompleteMultipartUpload struct {
		Parts []Part `xml:"Part"`
	}

	var req CompleteMultipartUpload
	if err := xml.NewDecoder(r.Body).Decode(&req); err != nil {
		h.writeError(w, types.ErrInvalidRequest)
		return
	}

	parts := make([]types.CompletedPart, len(req.Parts))
	for i, p := range req.Parts {
		parts[i] = types.CompletedPart{
			PartNumber: p.PartNumber,
			ETag:       p.ETag,
		}
	}

	if err := h.multipart.Complete(r.Context(), bucket, key, uploadID, parts); err != nil {
		h.writeError(w, err)
		return
	}

	type CompleteMultipartUploadResult struct {
		XMLName  xml.Name `xml:"CompleteMultipartUploadResult"`
		Bucket   string   `xml:"Bucket"`
		Key      string   `xml:"Key"`
		ETag     string   `xml:"ETag"`
	}

	result := CompleteMultipartUploadResult{
		Bucket: bucket,
		Key:    key,
		ETag:   "\"merged\"",
	}

	w.Header().Set("Content-Type", "application/xml")
	xml.NewEncoder(w).Encode(result)
}

// handleAbortMultipart handles DELETE /{bucket}/{key}?uploadId=X
func (h *Handler) handleAbortMultipart(w http.ResponseWriter, r *http.Request) {
	bucket := chi.URLParam(r, "bucket")
	key := normalizeKey(chi.URLParam(r, "*"))
	uploadID := r.URL.Query().Get("uploadId")

	if key == "" {
		h.writeError(w, types.ErrInvalidRequest)
		return
	}

	if err := h.multipart.Abort(r.Context(), bucket, key, uploadID); err != nil {
		h.writeError(w, err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// writeListResponse writes ListObjectsV2 response.
func (h *Handler) writeListResponse(w http.ResponseWriter, bucket, prefix, delimiter string, maxKeys int, result *types.ListResult) {
	type Contents struct {
		Key          string `xml:"Key"`
		Size         int64  `xml:"Size"`
		LastModified string `xml:"LastModified"`
		ETag         string `xml:"ETag"`
	}

	type CommonPrefix struct {
		Prefix string `xml:"Prefix"`
	}

	type ListBucketResult struct {
		XMLName               xml.Name       `xml:"ListBucketResult"`
		Name                  string         `xml:"Name"`
		Prefix                string         `xml:"Prefix,omitempty"`
		Delimiter             string         `xml:"Delimiter,omitempty"`
		MaxKeys               int            `xml:"MaxKeys"`
		IsTruncated           bool           `xml:"IsTruncated"`
		Contents              []Contents     `xml:"Contents"`
		CommonPrefixes        []CommonPrefix `xml:"CommonPrefixes,omitempty"`
		NextContinuationToken string         `xml:"NextContinuationToken,omitempty"`
	}

	resp := ListBucketResult{
		Name:        bucket,
		Prefix:      prefix,
		Delimiter:   delimiter,
		MaxKeys:     maxKeys,
		IsTruncated: result.IsTruncated,
	}

	if result.NextToken != "" {
		resp.NextContinuationToken = result.NextToken
	}

	for _, obj := range result.Objects {
		resp.Contents = append(resp.Contents, Contents{
			Key:          strings.TrimPrefix(obj.Key, "/"),
			Size:         obj.Size,
			LastModified: obj.LastModified.UTC().Format("2006-01-02T15:04:05.000Z"),
			ETag:         obj.ETag,
		})
	}

	for _, p := range result.CommonPrefixes {
		resp.CommonPrefixes = append(resp.CommonPrefixes, CommonPrefix{
			Prefix: strings.TrimPrefix(p, "/"),
		})
	}

	w.Header().Set("Content-Type", "application/xml")
	xml.NewEncoder(w).Encode(resp)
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
		// Log the underlying cause for ProxyErrors
		slog.Error("request error", "code", pe.Code, "error", pe.Cause)
	} else if pe.HTTPStatus >= 500 {
		// Log server errors
		slog.Error("server error", "code", pe.Code, "message", pe.Message)
	}

	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(pe.HTTPStatus)
	xml.NewEncoder(w).Encode(Error{
		Code:    pe.Code,
		Message: pe.Message,
	})
}
