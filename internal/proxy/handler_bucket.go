package proxy

import (
	"encoding/xml"
	"net/http"
	"strconv"
	"strings"

	"s3lockbox/internal/types"

	"github.com/go-chi/chi/v5"
)

// handleListBuckets handles GET / (list all buckets)
func (h *Handler) handleListBuckets(w http.ResponseWriter, r *http.Request) {
	buckets, err := h.store.ListBuckets(r.Context())
	if err != nil {
		h.writeError(w, err)
		return
	}

	type Bucket struct {
		Name         string `xml:"Name"`
		CreationDate string `xml:"CreationDate"`
	}

	type ListAllMyBucketsResult struct {
		XMLName xml.Name `xml:"ListAllMyBucketsResult"`
		Xmlns   string   `xml:"xmlns,attr"`
		Owner   struct {
			ID          string `xml:"ID"`
			DisplayName string `xml:"DisplayName"`
		} `xml:"Owner"`
		Buckets struct {
			Bucket []Bucket `xml:"Bucket"`
		} `xml:"Buckets"`
	}

	resp := ListAllMyBucketsResult{
		Xmlns: "http://s3.amazonaws.com/doc/2006-03-01/",
	}
	resp.Owner.ID = "s3lockbox"
	resp.Owner.DisplayName = "S3 Lockbox"

	for _, name := range buckets {
		resp.Buckets.Bucket = append(resp.Buckets.Bucket, Bucket{
			Name:         name,
			CreationDate: "2024-01-01T00:00:00.000Z",
		})
	}

	w.Header().Set("Content-Type", "application/xml")
	xml.NewEncoder(w).Encode(resp)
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

// handleBucketPut handles PUT /{bucket} (for ?lifecycle)
func (h *Handler) handleBucketPut(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Has("lifecycle") {
		h.handleBucketLifecycle(w, r)
		return
	}

	// No other bucket PUT operations supported yet
	h.writeError(w, types.ErrNotImplemented)
}

// handleBucketDelete handles DELETE /{bucket} (for ?lifecycle)
func (h *Handler) handleBucketDelete(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Has("lifecycle") {
		h.handleBucketLifecycle(w, r)
		return
	}

	// No other bucket DELETE operations supported yet
	h.writeError(w, types.ErrNotImplemented)
}

// handleListObjects handles GET /{bucket}
func (h *Handler) handleListObjects(w http.ResponseWriter, r *http.Request) {
	// Check for versions query parameter
	if r.URL.Query().Has("versions") {
		h.handleListObjectVersions(w, r)
		return
	}

	// Check for lifecycle query parameter
	if r.URL.Query().Has("lifecycle") {
		h.handleBucketLifecycle(w, r)
		return
	}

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
