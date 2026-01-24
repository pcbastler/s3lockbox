package storage

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"log/slog"
	"strings"

	"s3lockbox/internal/backend"
	"s3lockbox/internal/crypto"
	"s3lockbox/internal/encryption"
	"s3lockbox/internal/types"
)

// MetadataKey is the S3 custom metadata key for encrypted metadata.
const MetadataKey = "enc-meta"

// Store provides encrypted S3 operations for simple object storage.
// For multipart uploads, use the multipart.Manager instead.
type Store struct {
	backend   backend.S3Backend
	encryptor *encryption.Orchestrator
}

// NewStore creates an encrypted store.
func NewStore(backend backend.S3Backend, encryptor *encryption.Orchestrator) *Store {
	return &Store{
		backend:   backend,
		encryptor: encryptor,
	}
}

// Put encrypts and stores an object using streaming.
func (s *Store) Put(ctx context.Context, bucket, key string, body io.Reader, size int64, contentType string, userMetadata map[string]string) error {
	encKey, err := s.encryptor.EncryptPath(key)
	if err != nil {
		return err
	}

	slog.Info("PUT", "bucket", bucket, "path", key, "size", size, "encrypted_path", encKey)

	// Build and encrypt metadata (including user metadata)
	s3Metadata := s.buildEncryptedMetadata(contentType, size, userMetadata)

	// Create encrypting reader
	encReader := s.encryptor.EncryptReader(body)

	// Calculate encrypted size
	var encSize int64 = -1
	if size >= 0 {
		encSize = s.encryptor.CalcEncryptedSize(size)
	}

	return s.backend.PutObject(ctx, bucket, encKey, encReader, encSize, "application/octet-stream", s3Metadata)
}

// Get retrieves and decrypts an object using streaming.
func (s *Store) Get(ctx context.Context, bucket, key string) (io.ReadCloser, *types.ObjectMeta, error) {
	encKey, err := s.encryptor.EncryptPath(key)
	if err != nil {
		return nil, nil, err
	}

	body, meta, err := s.backend.GetObject(ctx, bucket, encKey)
	if err != nil {
		return nil, nil, err
	}

	// Decrypt metadata to restore original ContentType and Size
	storedSize := s.decryptMetadata(meta)

	// Use stored size if available, otherwise calculate from encrypted size
	var plaintextSize int64
	if storedSize >= 0 {
		plaintextSize = storedSize
	} else {
		plaintextSize = s.encryptor.CalcPlaintextSize(meta.Size)
		meta.Size = plaintextSize
	}

	slog.Info("GET", "bucket", bucket, "path", key, "size", plaintextSize, "encrypted_path", encKey)

	// Create decrypting reader
	decReader, err := s.encryptor.DecryptReader(body)
	if err != nil {
		body.Close()
		return nil, nil, fmt.Errorf("create decrypting reader: %w", err)
	}

	// Wrap to ensure body gets closed
	return &closingReader{Reader: decReader, closer: body}, meta, nil
}

// GetRange retrieves and decrypts a byte range using Tink random access.
func (s *Store) GetRange(ctx context.Context, bucket, key string, start, end int64) (io.ReadCloser, int64, error) {
	encKey, err := s.encryptor.EncryptPath(key)
	if err != nil {
		return nil, 0, err
	}

	// Get total encrypted size for plaintext size calculation
	meta, err := s.backend.HeadObject(ctx, bucket, encKey)
	if err != nil {
		return nil, 0, err
	}
	totalEncSize := meta.Size

	slog.Info("GET-RANGE", "bucket", bucket, "path", key, "start", start, "end", end, "length", end-start+1, "encrypted_path", encKey, "enc_size", totalEncSize)

	// Create S3ReaderAt for random access decryption
	readerAt := crypto.NewS3ReaderAt(func(rangeStart, rangeEnd int64) ([]byte, error) {
		body, err := s.backend.GetObjectRange(ctx, bucket, encKey, rangeStart, rangeEnd)
		if err != nil {
			return nil, err
		}
		defer body.Close()
		return io.ReadAll(body)
	})

	// Use Tink range decryption
	decReader, err := s.encryptor.DecryptRangeFromReaderAt(readerAt, start, end, totalEncSize)
	if err != nil {
		return nil, 0, fmt.Errorf("create range decrypting reader: %w", err)
	}

	length := end - start + 1
	return io.NopCloser(decReader), length, nil
}

// GetRaw retrieves an object without decrypting the content.
// The path is still encrypted to find the object, but content is returned as-is.
func (s *Store) GetRaw(ctx context.Context, bucket, key string) (io.ReadCloser, *types.ObjectMeta, error) {
	encKey, err := s.encryptor.EncryptPath(key)
	if err != nil {
		return nil, nil, err
	}

	slog.Info("GET-RAW", "bucket", bucket, "path", key, "encrypted_path", encKey)

	return s.backend.GetObject(ctx, bucket, encKey)
}

// Delete removes an object.
func (s *Store) Delete(ctx context.Context, bucket, key string) (*types.DeleteResult, error) {
	encKey, err := s.encryptor.EncryptPath(key)
	if err != nil {
		return nil, err
	}

	slog.Info("DELETE", "bucket", bucket, "path", key, "encrypted_path", encKey)

	return s.backend.DeleteObject(ctx, bucket, encKey)
}

// GetVersion retrieves and decrypts a specific version of an object.
func (s *Store) GetVersion(ctx context.Context, bucket, key, versionId string) (io.ReadCloser, *types.ObjectMeta, error) {
	encKey, err := s.encryptor.EncryptPath(key)
	if err != nil {
		return nil, nil, err
	}

	body, meta, err := s.backend.GetObjectVersion(ctx, bucket, encKey, versionId)
	if err != nil {
		return nil, nil, err
	}

	// Handle delete marker - return meta without body
	if meta.IsDeleteMarker {
		if body != nil {
			body.Close()
		}
		return nil, meta, nil
	}

	// Decrypt metadata to restore original ContentType and Size
	storedSize := s.decryptMetadata(meta)

	// Use stored size if available, otherwise calculate from encrypted size
	if storedSize < 0 {
		meta.Size = s.encryptor.CalcPlaintextSize(meta.Size)
	}

	slog.Info("GET-VERSION", "bucket", bucket, "path", key, "versionId", versionId, "encrypted_path", encKey)

	// Create decrypting reader
	decReader, err := s.encryptor.DecryptReader(body)
	if err != nil {
		body.Close()
		return nil, nil, fmt.Errorf("create decrypting reader: %w", err)
	}

	return &closingReader{Reader: decReader, closer: body}, meta, nil
}

// HeadVersion retrieves metadata for a specific version of an object.
func (s *Store) HeadVersion(ctx context.Context, bucket, key, versionId string) (*types.ObjectMeta, error) {
	encKey, err := s.encryptor.EncryptPath(key)
	if err != nil {
		return nil, err
	}

	meta, err := s.backend.HeadObjectVersion(ctx, bucket, encKey, versionId)
	if err != nil {
		return nil, err
	}

	// Don't process metadata for delete markers
	if !meta.IsDeleteMarker {
		// Decrypt metadata to restore original ContentType and Size
		storedSize := s.decryptMetadata(meta)

		// Use stored size if available, otherwise calculate from encrypted size
		if storedSize < 0 {
			meta.Size = s.encryptor.CalcPlaintextSize(meta.Size)
		}
	}

	return meta, nil
}

// DeleteVersion removes a specific version of an object.
func (s *Store) DeleteVersion(ctx context.Context, bucket, key, versionId string) (*types.DeleteResult, error) {
	encKey, err := s.encryptor.EncryptPath(key)
	if err != nil {
		return nil, err
	}

	slog.Info("DELETE-VERSION", "bucket", bucket, "path", key, "versionId", versionId, "encrypted_path", encKey)

	return s.backend.DeleteObjectVersion(ctx, bucket, encKey, versionId)
}

// CopyObject copies an object using server-side copy.
// Since content encryption has no AAD, the encrypted content can be copied directly.
func (s *Store) CopyObject(ctx context.Context, srcBucket, srcKey, dstBucket, dstKey string) error {
	// Encrypt both paths
	encSrcKey, err := s.encryptor.EncryptPath(srcKey)
	if err != nil {
		return types.NewProxyErrorWithInternal(types.ErrInternalError, types.ErrCodePathEncryption, err)
	}

	encDstKey, err := s.encryptor.EncryptPath(dstKey)
	if err != nil {
		return types.NewProxyErrorWithInternal(types.ErrInternalError, types.ErrCodePathEncryption, err)
	}

	slog.Info("COPY", "src_bucket", srcBucket, "src_path", srcKey, "dst_bucket", dstBucket, "dst_path", dstKey)

	// Server-side copy - metadata is copied as-is (already encrypted)
	return s.backend.CopyObject(ctx, srcBucket, encSrcKey, dstBucket, encDstKey)
}

// Head gets object metadata with corrected size.
func (s *Store) Head(ctx context.Context, bucket, key string) (*types.ObjectMeta, error) {
	encKey, err := s.encryptor.EncryptPath(key)
	if err != nil {
		return nil, err
	}

	meta, err := s.backend.HeadObject(ctx, bucket, encKey)
	if err != nil {
		return nil, err
	}

	// Decrypt metadata to restore original ContentType and Size
	storedSize := s.decryptMetadata(meta)

	// Use stored size if available, otherwise calculate from encrypted size
	if storedSize < 0 {
		meta.Size = s.encryptor.CalcPlaintextSize(meta.Size)
	}

	return meta, nil
}

// HeadBucket checks bucket existence.
func (s *Store) HeadBucket(ctx context.Context, bucket string) error {
	return s.backend.HeadBucket(ctx, bucket)
}

// ListBuckets returns all bucket names.
func (s *Store) ListBuckets(ctx context.Context) ([]string, error) {
	return s.backend.ListBuckets(ctx)
}

// List lists objects with decrypted keys and corrected sizes.
func (s *Store) List(ctx context.Context, bucket, prefix, delimiter string, maxKeys int, token string) (*types.ListResult, error) {
	// Encrypt prefix
	var encPrefix string
	var err error
	if prefix != "" {
		encPrefix, err = s.encryptor.EncryptPrefix(prefix)
		if err != nil {
			return nil, err
		}
	}

	slog.Info("LIST", "bucket", bucket, "prefix", prefix, "encrypted_prefix", encPrefix)

	// List encrypted objects
	result, err := s.backend.ListObjects(ctx, bucket, encPrefix, delimiter, maxKeys, token)
	if err != nil {
		return nil, err
	}

	// Decrypt keys and correct sizes
	decrypted := &types.ListResult{
		IsTruncated: result.IsTruncated,
		NextToken:   result.NextToken,
	}

	for _, obj := range result.Objects {
		decKey, err := s.encryptor.DecryptPath(obj.Key)
		if err != nil {
			continue // Skip objects we can't decrypt
		}

		decrypted.Objects = append(decrypted.Objects, types.S3Object{
			Key:          decKey,
			Size:         s.encryptor.CalcPlaintextSize(obj.Size),
			LastModified: obj.LastModified,
			ETag:         obj.ETag,
		})
	}

	for _, p := range result.CommonPrefixes {
		decPrefix, err := s.encryptor.DecryptPath(p)
		if err != nil {
			continue
		}
		decrypted.CommonPrefixes = append(decrypted.CommonPrefixes, decPrefix)
	}

	return decrypted, nil
}

// ListVersions lists object versions with decrypted keys and corrected sizes.
func (s *Store) ListVersions(ctx context.Context, bucket, prefix, keyMarker, versionIdMarker string, maxKeys int) (*types.ListVersionsResult, error) {
	// Encrypt prefix
	var encPrefix string
	var err error
	if prefix != "" {
		encPrefix, err = s.encryptor.EncryptPrefix(prefix)
		if err != nil {
			return nil, err
		}
	}

	// Encrypt key marker (it's a full key, not a prefix)
	var encKeyMarker string
	if keyMarker != "" {
		encKeyMarker, err = s.encryptor.EncryptPath(keyMarker)
		if err != nil {
			return nil, err
		}
	}

	slog.Info("LIST-VERSIONS", "bucket", bucket, "prefix", prefix, "encrypted_prefix", encPrefix)

	result, err := s.backend.ListObjectVersions(ctx, bucket, encPrefix, encKeyMarker, versionIdMarker, maxKeys)
	if err != nil {
		return nil, err
	}

	// Decrypt keys and correct sizes
	decrypted := &types.ListVersionsResult{
		IsTruncated:         result.IsTruncated,
		NextVersionIdMarker: result.NextVersionIdMarker,
	}

	// Decrypt next key marker
	if result.NextKeyMarker != "" {
		if decKey, err := s.encryptor.DecryptPath(result.NextKeyMarker); err == nil {
			decrypted.NextKeyMarker = decKey
		}
	}

	// Decrypt versions
	for _, v := range result.Versions {
		decKey, err := s.encryptor.DecryptPath(v.Key)
		if err != nil {
			continue // Skip objects we can't decrypt
		}

		decrypted.Versions = append(decrypted.Versions, types.ObjectVersion{
			Key:          decKey,
			VersionId:    v.VersionId,
			IsLatest:     v.IsLatest,
			LastModified: v.LastModified,
			ETag:         v.ETag,
			Size:         s.encryptor.CalcPlaintextSize(v.Size),
		})
	}

	// Decrypt delete markers
	for _, dm := range result.DeleteMarkers {
		decKey, err := s.encryptor.DecryptPath(dm.Key)
		if err != nil {
			continue
		}

		decrypted.DeleteMarkers = append(decrypted.DeleteMarkers, types.ObjectVersion{
			Key:            decKey,
			VersionId:      dm.VersionId,
			IsLatest:       dm.IsLatest,
			LastModified:   dm.LastModified,
			IsDeleteMarker: true,
		})
	}

	// Decrypt common prefixes
	for _, p := range result.CommonPrefixes {
		decPrefix, err := s.encryptor.DecryptPath(p)
		if err != nil {
			continue
		}
		decrypted.CommonPrefixes = append(decrypted.CommonPrefixes, decPrefix)
	}

	return decrypted, nil
}

// Backend returns the underlying S3 backend.
// Useful for multipart manager which needs direct backend access.
func (s *Store) Backend() backend.S3Backend {
	return s.backend
}

// Encryptor returns the encryption orchestrator.
// Useful for multipart manager which needs encryption access.
func (s *Store) Encryptor() *encryption.Orchestrator {
	return s.encryptor
}

// buildEncryptedMetadata creates S3 metadata with encrypted content type, size, and user metadata.
// User metadata keys are prefixed with "u_" to distinguish from system metadata.
func (s *Store) buildEncryptedMetadata(contentType string, size int64, userMetadata map[string]string) map[string]string {
	metadata := make(map[string]string)
	if contentType != "" {
		metadata["ct"] = contentType
	}
	if size >= 0 {
		metadata["sz"] = fmt.Sprintf("%d", size)
	}

	// Add user metadata with "u_" prefix
	for k, v := range userMetadata {
		metadata["u_"+k] = v
	}

	if len(metadata) == 0 {
		return nil
	}

	encMeta, err := s.encryptor.EncryptMetadata(metadata)
	if err != nil {
		return nil
	}

	return map[string]string{MetadataKey: encMeta}
}

// decryptMetadata decrypts metadata and restores original ContentType, Size, and user metadata.
// Returns the plaintext size from metadata, or -1 if not present.
func (s *Store) decryptMetadata(meta *types.ObjectMeta) int64 {
	if meta.Metadata == nil {
		return -1
	}

	encMeta, ok := meta.Metadata[MetadataKey]
	if !ok || encMeta == "" {
		return -1
	}

	decMeta, err := s.encryptor.DecryptMetadata(encMeta)
	if err != nil {
		return -1
	}

	if ct, ok := decMeta["ct"]; ok {
		meta.ContentType = ct
	}

	var storedSize int64 = -1
	if sz, ok := decMeta["sz"]; ok {
		if _, err := fmt.Sscanf(sz, "%d", &storedSize); err == nil && storedSize >= 0 {
			meta.Size = storedSize
		}
	}

	// Restore user metadata (keys prefixed with "u_")
	userMeta := make(map[string]string)
	for k, v := range decMeta {
		if strings.HasPrefix(k, "u_") {
			userMeta[strings.TrimPrefix(k, "u_")] = v
		}
	}

	// Set user metadata in response (or nil if empty)
	if len(userMeta) > 0 {
		meta.Metadata = userMeta
	} else {
		meta.Metadata = nil
	}

	return storedSize
}

// closingReader wraps a Reader and closes an underlying Closer when done.
type closingReader struct {
	io.Reader
	closer io.Closer
}

func (c *closingReader) Close() error {
	return c.closer.Close()
}

// PutBucketLifecycle sets a lifecycle configuration with encrypted prefixes.
func (s *Store) PutBucketLifecycle(ctx context.Context, bucket string, configXML []byte) error {
	// Parse the lifecycle configuration
	var lc types.LifecycleConfiguration
	if err := xml.Unmarshal(configXML, &lc); err != nil {
		return types.NewProxyErrorWithInternal(types.ErrInvalidRequest, types.ErrCodeLifecycleConfig, err)
	}

	// Encrypt all prefixes in the configuration
	for i := range lc.Rules {
		rule := &lc.Rules[i]

		// Handle Filter.Prefix
		if rule.Filter != nil && rule.Filter.Prefix != "" {
			encPrefix, err := s.encryptor.EncryptPrefix(rule.Filter.Prefix)
			if err != nil {
				return types.NewProxyErrorWithInternal(types.ErrInternalError, types.ErrCodePathEncryption, err)
			}
			rule.Filter.Prefix = encPrefix
		}

		// Handle Filter.And.Prefix
		if rule.Filter != nil && rule.Filter.And != nil && rule.Filter.And.Prefix != "" {
			encPrefix, err := s.encryptor.EncryptPrefix(rule.Filter.And.Prefix)
			if err != nil {
				return types.NewProxyErrorWithInternal(types.ErrInternalError, types.ErrCodePathEncryption, err)
			}
			rule.Filter.And.Prefix = encPrefix
		}

		// Handle legacy Prefix field
		if rule.Prefix != "" {
			encPrefix, err := s.encryptor.EncryptPrefix(rule.Prefix)
			if err != nil {
				return types.NewProxyErrorWithInternal(types.ErrInternalError, types.ErrCodePathEncryption, err)
			}
			rule.Prefix = encPrefix
		}
	}

	// Re-marshal the modified configuration
	encryptedConfig, err := xml.Marshal(lc)
	if err != nil {
		return types.NewProxyErrorWithInternal(types.ErrInternalError, types.ErrCodeLifecycleConfig, err)
	}

	slog.Info("PUT-LIFECYCLE", "bucket", bucket, "rules", len(lc.Rules))

	return s.backend.PutBucketLifecycle(ctx, bucket, encryptedConfig)
}

// GetBucketLifecycle retrieves a lifecycle configuration with decrypted prefixes.
func (s *Store) GetBucketLifecycle(ctx context.Context, bucket string) ([]byte, error) {
	configXML, err := s.backend.GetBucketLifecycle(ctx, bucket)
	if err != nil {
		return nil, err
	}

	// Parse the lifecycle configuration
	var lc types.LifecycleConfiguration
	if err := xml.Unmarshal(configXML, &lc); err != nil {
		return nil, types.NewProxyErrorWithInternal(types.ErrInternalError, types.ErrCodeLifecycleConfig, err)
	}

	// Decrypt all prefixes in the configuration
	for i := range lc.Rules {
		rule := &lc.Rules[i]

		// Handle Filter.Prefix
		if rule.Filter != nil && rule.Filter.Prefix != "" {
			decPrefix, err := s.encryptor.DecryptPath(rule.Filter.Prefix)
			if err != nil {
				// Skip rules we can't decrypt (might be from different key)
				slog.Warn("failed to decrypt lifecycle prefix", "error", err)
				continue
			}
			rule.Filter.Prefix = decPrefix
		}

		// Handle Filter.And.Prefix
		if rule.Filter != nil && rule.Filter.And != nil && rule.Filter.And.Prefix != "" {
			decPrefix, err := s.encryptor.DecryptPath(rule.Filter.And.Prefix)
			if err != nil {
				slog.Warn("failed to decrypt lifecycle and-prefix", "error", err)
				continue
			}
			rule.Filter.And.Prefix = decPrefix
		}

		// Handle legacy Prefix field
		if rule.Prefix != "" {
			decPrefix, err := s.encryptor.DecryptPath(rule.Prefix)
			if err != nil {
				slog.Warn("failed to decrypt lifecycle legacy prefix", "error", err)
				continue
			}
			rule.Prefix = decPrefix
		}
	}

	slog.Info("GET-LIFECYCLE", "bucket", bucket, "rules", len(lc.Rules))

	// Re-marshal the decrypted configuration
	return xml.Marshal(lc)
}

// DeleteBucketLifecycle removes the lifecycle configuration from a bucket.
func (s *Store) DeleteBucketLifecycle(ctx context.Context, bucket string) error {
	slog.Info("DELETE-LIFECYCLE", "bucket", bucket)
	return s.backend.DeleteBucketLifecycle(ctx, bucket)
}
