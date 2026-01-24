package backend

import (
	"bytes"
	"context"
	"io"
	"sort"
	"strings"
	"sync"
	"time"

	"s3lockbox/internal/types"
)

// MockS3Backend is an in-memory S3 backend for testing.
type MockS3Backend struct {
	mu          sync.RWMutex
	buckets     map[string]map[string]*mockObject
	uploads     map[string]*mockUpload
	minPartSize int // Minimum size for non-final parts (0 = no validation)
}

type mockObject struct {
	data        []byte
	contentType string
	metadata    map[string]string
	lastMod     time.Time
}

type mockUpload struct {
	bucket      string
	key         string
	contentType string
	metadata    map[string]string
	parts       map[int][]byte
	initiated   time.Time
}

// NewMockS3Backend creates a new mock backend with no size validation (permissive).
func NewMockS3Backend() *MockS3Backend {
	return &MockS3Backend{
		buckets:     make(map[string]map[string]*mockObject),
		uploads:     make(map[string]*mockUpload),
		minPartSize: 0, // No validation by default
	}
}

// NewMockS3BackendWithMinPartSize creates a mock backend that enforces minimum part size.
// Non-final parts smaller than minPartSize will cause CompleteMultipartUpload to fail
// with EntityTooSmall error, similar to real S3 behavior.
func NewMockS3BackendWithMinPartSize(minPartSize int) *MockS3Backend {
	return &MockS3Backend{
		buckets:     make(map[string]map[string]*mockObject),
		uploads:     make(map[string]*mockUpload),
		minPartSize: minPartSize,
	}
}

// CreateBucket creates a bucket in the mock backend.
func (m *MockS3Backend) CreateBucket(bucket string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.buckets[bucket] == nil {
		m.buckets[bucket] = make(map[string]*mockObject)
	}
}

// PutObject stores an object.
func (m *MockS3Backend) PutObject(ctx context.Context, bucket, key string, body io.Reader, size int64, contentType string, metadata map[string]string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.buckets[bucket] == nil {
		return types.ErrNoSuchBucket
	}

	data, err := io.ReadAll(body)
	if err != nil {
		return err
	}

	m.buckets[bucket][key] = &mockObject{
		data:        data,
		contentType: contentType,
		metadata:    metadata,
		lastMod:     time.Now(),
	}

	return nil
}

// GetObject retrieves an object.
func (m *MockS3Backend) GetObject(ctx context.Context, bucket, key string) (io.ReadCloser, *types.ObjectMeta, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.buckets[bucket] == nil {
		return nil, nil, types.ErrNoSuchBucket
	}

	obj, ok := m.buckets[bucket][key]
	if !ok {
		return nil, nil, types.ErrNoSuchKey
	}

	meta := &types.ObjectMeta{
		Size:         int64(len(obj.data)),
		ContentType:  obj.contentType,
		LastModified: obj.lastMod,
		ETag:         "\"mock-etag\"",
		Metadata:     obj.metadata,
	}

	return io.NopCloser(bytes.NewReader(obj.data)), meta, nil
}

// GetObjectRange retrieves a byte range.
func (m *MockS3Backend) GetObjectRange(ctx context.Context, bucket, key string, start, end int64) (io.ReadCloser, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.buckets[bucket] == nil {
		return nil, types.ErrNoSuchBucket
	}

	obj, ok := m.buckets[bucket][key]
	if !ok {
		return nil, types.ErrNoSuchKey
	}

	if start < 0 {
		start = 0
	}
	if end >= int64(len(obj.data)) {
		end = int64(len(obj.data)) - 1
	}
	if start > end {
		return nil, types.ErrInvalidRange
	}

	return io.NopCloser(bytes.NewReader(obj.data[start : end+1])), nil
}

// DeleteObject removes an object.
func (m *MockS3Backend) DeleteObject(ctx context.Context, bucket, key string) (*types.DeleteResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.buckets[bucket] == nil {
		return nil, types.ErrNoSuchBucket
	}

	delete(m.buckets[bucket], key)
	return &types.DeleteResult{}, nil
}

// GetObjectVersion retrieves a specific version of an object (mock returns current object).
func (m *MockS3Backend) GetObjectVersion(ctx context.Context, bucket, key, versionId string) (io.ReadCloser, *types.ObjectMeta, error) {
	// Mock: just return the current object, ignoring version ID
	body, meta, err := m.GetObject(ctx, bucket, key)
	if err != nil {
		return nil, nil, err
	}
	meta.VersionId = versionId
	return body, meta, nil
}

// HeadObjectVersion retrieves metadata for a specific version (mock returns current metadata).
func (m *MockS3Backend) HeadObjectVersion(ctx context.Context, bucket, key, versionId string) (*types.ObjectMeta, error) {
	meta, err := m.HeadObject(ctx, bucket, key)
	if err != nil {
		return nil, err
	}
	meta.VersionId = versionId
	return meta, nil
}

// DeleteObjectVersion removes a specific version (mock just deletes the object).
func (m *MockS3Backend) DeleteObjectVersion(ctx context.Context, bucket, key, versionId string) (*types.DeleteResult, error) {
	return m.DeleteObject(ctx, bucket, key)
}

// ListObjectVersions lists all versions of objects in a bucket (mock returns current objects as versions).
func (m *MockS3Backend) ListObjectVersions(ctx context.Context, bucket, prefix, keyMarker, versionIdMarker string, maxKeys int) (*types.ListVersionsResult, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.buckets[bucket] == nil {
		return nil, types.ErrNoSuchBucket
	}

	result := &types.ListVersionsResult{}

	// Collect and sort keys
	var keys []string
	for key := range m.buckets[bucket] {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	for _, key := range keys {
		obj := m.buckets[bucket][key]

		// Apply prefix filter
		if prefix != "" && !strings.HasPrefix(key, prefix) {
			continue
		}

		// Apply key marker
		if keyMarker != "" && key <= keyMarker {
			continue
		}

		result.Versions = append(result.Versions, types.ObjectVersion{
			Key:          key,
			VersionId:    "mock-version-1",
			IsLatest:     true,
			LastModified: obj.lastMod,
			ETag:         "\"mock-etag\"",
			Size:         int64(len(obj.data)),
		})

		if maxKeys > 0 && len(result.Versions) >= maxKeys {
			result.IsTruncated = true
			break
		}
	}

	return result, nil
}

// HeadObject gets object metadata.
func (m *MockS3Backend) HeadObject(ctx context.Context, bucket, key string) (*types.ObjectMeta, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.buckets[bucket] == nil {
		return nil, types.ErrNoSuchBucket
	}

	obj, ok := m.buckets[bucket][key]
	if !ok {
		return nil, types.ErrNoSuchKey
	}

	return &types.ObjectMeta{
		Size:         int64(len(obj.data)),
		ContentType:  obj.contentType,
		LastModified: obj.lastMod,
		ETag:         "\"mock-etag\"",
		Metadata:     obj.metadata,
	}, nil
}

// HeadBucket checks bucket existence.
func (m *MockS3Backend) HeadBucket(ctx context.Context, bucket string) error {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.buckets[bucket] == nil {
		return types.ErrNoSuchBucket
	}
	return nil
}

// ListBuckets returns all bucket names.
func (m *MockS3Backend) ListBuckets(ctx context.Context) ([]string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var buckets []string
	for name := range m.buckets {
		buckets = append(buckets, name)
	}
	sort.Strings(buckets)
	return buckets, nil
}

// ListObjects lists objects with prefix filtering.
func (m *MockS3Backend) ListObjects(ctx context.Context, bucket, prefix, delimiter string, maxKeys int, token string) (*types.ListResult, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.buckets[bucket] == nil {
		return nil, types.ErrNoSuchBucket
	}

	result := &types.ListResult{}
	prefixSet := make(map[string]bool)

	// Collect and sort keys
	var keys []string
	for key := range m.buckets[bucket] {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	for _, key := range keys {
		obj := m.buckets[bucket][key]

		// Apply prefix filter
		if prefix != "" && !strings.HasPrefix(key, prefix) {
			continue
		}

		// Apply delimiter (for common prefixes)
		if delimiter != "" {
			suffix := key[len(prefix):]
			if idx := strings.Index(suffix, delimiter); idx >= 0 {
				commonPrefix := prefix + suffix[:idx+1]
				if !prefixSet[commonPrefix] {
					prefixSet[commonPrefix] = true
					result.CommonPrefixes = append(result.CommonPrefixes, commonPrefix)
				}
				continue
			}
		}

		result.Objects = append(result.Objects, types.S3Object{
			Key:          key,
			Size:         int64(len(obj.data)),
			LastModified: obj.lastMod,
			ETag:         "\"mock-etag\"",
		})

		if maxKeys > 0 && len(result.Objects) >= maxKeys {
			result.IsTruncated = true
			break
		}
	}

	return result, nil
}

// CreateMultipartUpload initiates a multipart upload.
func (m *MockS3Backend) CreateMultipartUpload(ctx context.Context, bucket, key, contentType string, metadata map[string]string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.buckets[bucket] == nil {
		return "", types.ErrNoSuchBucket
	}

	uploadID := "mock-upload-" + key
	m.uploads[uploadID] = &mockUpload{
		bucket:      bucket,
		key:         key,
		contentType: contentType,
		metadata:    metadata,
		parts:       make(map[int][]byte),
		initiated:   time.Now(),
	}

	return uploadID, nil
}

// UploadPart uploads a part.
func (m *MockS3Backend) UploadPart(ctx context.Context, bucket, key, uploadID string, partNum int, body io.Reader, size int64) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	upload, ok := m.uploads[uploadID]
	if !ok {
		return "", types.ErrNoSuchKey
	}

	data, err := io.ReadAll(body)
	if err != nil {
		return "", err
	}

	upload.parts[partNum] = data
	return "\"mock-part-etag\"", nil
}

// CompleteMultipartUpload finalizes the upload.
func (m *MockS3Backend) CompleteMultipartUpload(ctx context.Context, bucket, key, uploadID string, parts []types.CompletedPart) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	upload, ok := m.uploads[uploadID]
	if !ok {
		return types.ErrNoSuchKey
	}

	// Validate minimum part size (if configured)
	// All parts except the last must be >= minPartSize (like real S3)
	if m.minPartSize > 0 && len(parts) > 1 {
		for i := 0; i < len(parts)-1; i++ {
			partData, ok := upload.parts[parts[i].PartNumber]
			if !ok {
				return types.ErrNoSuchKey
			}
			if len(partData) < m.minPartSize {
				return types.NewEntityTooSmallError(parts[i].PartNumber, len(partData), m.minPartSize)
			}
		}
	}

	// Assemble parts in order
	var data []byte
	for _, p := range parts {
		partData, ok := upload.parts[p.PartNumber]
		if !ok {
			return types.ErrNoSuchKey
		}
		data = append(data, partData...)
	}

	// Store assembled object
	if m.buckets[bucket] == nil {
		m.buckets[bucket] = make(map[string]*mockObject)
	}
	m.buckets[bucket][key] = &mockObject{
		data:        data,
		contentType: upload.contentType,
		metadata:    upload.metadata,
		lastMod:     time.Now(),
	}

	delete(m.uploads, uploadID)
	return nil
}

// AbortMultipartUpload cancels the upload.
func (m *MockS3Backend) AbortMultipartUpload(ctx context.Context, bucket, key, uploadID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	delete(m.uploads, uploadID)
	return nil
}

// ListMultipartUploads lists in-progress multipart uploads for a bucket.
func (m *MockS3Backend) ListMultipartUploads(ctx context.Context, bucket, keyMarker, uploadIDMarker string, maxUploads int) ([]types.MultipartUploadInfo, string, string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.buckets[bucket] == nil {
		return nil, "", "", types.ErrNoSuchBucket
	}

	// Collect uploads for this bucket
	var uploads []types.MultipartUploadInfo
	for uploadID, upload := range m.uploads {
		if upload.bucket != bucket {
			continue
		}

		// Apply key marker (pagination)
		if keyMarker != "" && upload.key <= keyMarker {
			continue
		}

		uploads = append(uploads, types.MultipartUploadInfo{
			Key:       upload.key,
			UploadID:  uploadID,
			Initiated: upload.initiated,
		})
	}

	// Sort by key for consistent ordering
	sort.Slice(uploads, func(i, j int) bool {
		return uploads[i].Key < uploads[j].Key
	})

	// Apply max limit
	var nextKeyMarker, nextUploadIDMarker string
	if maxUploads > 0 && len(uploads) > maxUploads {
		nextKeyMarker = uploads[maxUploads-1].Key
		nextUploadIDMarker = uploads[maxUploads-1].UploadID
		uploads = uploads[:maxUploads]
	}

	return uploads, nextKeyMarker, nextUploadIDMarker, nil
}

// GetRawObject returns the raw stored data for testing.
func (m *MockS3Backend) GetRawObject(bucket, key string) ([]byte, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.buckets[bucket] == nil {
		return nil, false
	}
	obj, ok := m.buckets[bucket][key]
	if !ok {
		return nil, false
	}
	return obj.data, true
}

// CopyObject copies an object within the mock backend.
func (m *MockS3Backend) CopyObject(ctx context.Context, srcBucket, srcKey, dstBucket, dstKey string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.buckets[srcBucket] == nil {
		return types.ErrNoSuchBucket
	}
	if m.buckets[dstBucket] == nil {
		return types.ErrNoSuchBucket
	}

	srcObj, ok := m.buckets[srcBucket][srcKey]
	if !ok {
		return types.ErrNoSuchKey
	}

	// Create a copy of the object
	m.buckets[dstBucket][dstKey] = &mockObject{
		data:        append([]byte(nil), srcObj.data...),
		contentType: srcObj.contentType,
		metadata:    srcObj.metadata,
		lastMod:     time.Now(),
	}

	return nil
}

// PutBucketLifecycle stores lifecycle configuration (mock implementation).
func (m *MockS3Backend) PutBucketLifecycle(ctx context.Context, bucket string, config []byte) error {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.buckets[bucket] == nil {
		return types.ErrNoSuchBucket
	}
	// Mock: just validate bucket exists, don't actually store lifecycle
	return nil
}

// GetBucketLifecycle retrieves lifecycle configuration (mock implementation).
func (m *MockS3Backend) GetBucketLifecycle(ctx context.Context, bucket string) ([]byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.buckets[bucket] == nil {
		return nil, types.ErrNoSuchBucket
	}
	// Mock: return empty lifecycle configuration
	return []byte(`<LifecycleConfiguration></LifecycleConfiguration>`), nil
}

// DeleteBucketLifecycle removes lifecycle configuration (mock implementation).
func (m *MockS3Backend) DeleteBucketLifecycle(ctx context.Context, bucket string) error {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.buckets[bucket] == nil {
		return types.ErrNoSuchBucket
	}
	return nil
}
