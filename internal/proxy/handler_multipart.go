package proxy

import (
	"encoding/xml"
	"net/http"
	"strconv"

	"s3lockbox/internal/types"

	"github.com/go-chi/chi/v5"
)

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
		XMLName xml.Name `xml:"CompleteMultipartUploadResult"`
		Bucket  string   `xml:"Bucket"`
		Key     string   `xml:"Key"`
		ETag    string   `xml:"ETag"`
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
