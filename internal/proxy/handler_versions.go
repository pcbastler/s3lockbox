package proxy

import (
	"encoding/xml"
	"net/http"
	"strconv"

	"s3lockbox/internal/types"

	"github.com/go-chi/chi/v5"
)

// handleListObjectVersions handles GET /{bucket}?versions
func (h *Handler) handleListObjectVersions(w http.ResponseWriter, r *http.Request) {
	if !h.config.Features.VersioningEnabled() {
		h.writeError(w, types.ErrNotImplemented)
		return
	}

	bucket := chi.URLParam(r, "bucket")
	query := r.URL.Query()

	prefix := query.Get("prefix")
	keyMarker := query.Get("key-marker")
	versionIdMarker := query.Get("version-id-marker")
	maxKeysStr := query.Get("max-keys")

	maxKeys := 1000
	if maxKeysStr != "" {
		if n, err := strconv.Atoi(maxKeysStr); err == nil && n > 0 {
			maxKeys = n
		}
	}

	result, err := h.store.ListVersions(r.Context(), bucket, prefix, keyMarker, versionIdMarker, maxKeys)
	if err != nil {
		h.writeError(w, err)
		return
	}

	h.writeListVersionsResponse(w, bucket, prefix, maxKeys, result)
}

func (h *Handler) writeListVersionsResponse(w http.ResponseWriter, bucket, prefix string, maxKeys int, result *types.ListVersionsResult) {
	type Version struct {
		Key          string `xml:"Key"`
		VersionId    string `xml:"VersionId"`
		IsLatest     bool   `xml:"IsLatest"`
		LastModified string `xml:"LastModified"`
		ETag         string `xml:"ETag,omitempty"`
		Size         int64  `xml:"Size,omitempty"`
	}

	type DeleteMarker struct {
		Key          string `xml:"Key"`
		VersionId    string `xml:"VersionId"`
		IsLatest     bool   `xml:"IsLatest"`
		LastModified string `xml:"LastModified"`
	}

	type CommonPrefix struct {
		Prefix string `xml:"Prefix"`
	}

	type ListVersionsResult struct {
		XMLName             xml.Name       `xml:"ListVersionsResult"`
		Xmlns               string         `xml:"xmlns,attr"`
		Name                string         `xml:"Name"`
		Prefix              string         `xml:"Prefix,omitempty"`
		MaxKeys             int            `xml:"MaxKeys"`
		IsTruncated         bool           `xml:"IsTruncated"`
		KeyMarker           string         `xml:"KeyMarker,omitempty"`
		VersionIdMarker     string         `xml:"VersionIdMarker,omitempty"`
		NextKeyMarker       string         `xml:"NextKeyMarker,omitempty"`
		NextVersionIdMarker string         `xml:"NextVersionIdMarker,omitempty"`
		Version             []Version      `xml:"Version,omitempty"`
		DeleteMarker        []DeleteMarker `xml:"DeleteMarker,omitempty"`
		CommonPrefixes      []CommonPrefix `xml:"CommonPrefixes,omitempty"`
	}

	resp := ListVersionsResult{
		Xmlns:               "http://s3.amazonaws.com/doc/2006-03-01/",
		Name:                bucket,
		Prefix:              prefix,
		MaxKeys:             maxKeys,
		IsTruncated:         result.IsTruncated,
		NextKeyMarker:       result.NextKeyMarker,
		NextVersionIdMarker: result.NextVersionIdMarker,
	}

	for _, v := range result.Versions {
		resp.Version = append(resp.Version, Version{
			Key:          v.Key,
			VersionId:    v.VersionId,
			IsLatest:     v.IsLatest,
			LastModified: v.LastModified.UTC().Format("2006-01-02T15:04:05.000Z"),
			ETag:         v.ETag,
			Size:         v.Size,
		})
	}

	for _, dm := range result.DeleteMarkers {
		resp.DeleteMarker = append(resp.DeleteMarker, DeleteMarker{
			Key:          dm.Key,
			VersionId:    dm.VersionId,
			IsLatest:     dm.IsLatest,
			LastModified: dm.LastModified.UTC().Format("2006-01-02T15:04:05.000Z"),
		})
	}

	for _, p := range result.CommonPrefixes {
		resp.CommonPrefixes = append(resp.CommonPrefixes, CommonPrefix{Prefix: p})
	}

	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(http.StatusOK)
	w.Write([]byte(xml.Header))
	xml.NewEncoder(w).Encode(resp)
}
