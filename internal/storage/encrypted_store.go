package storage

import (
	"context"
	"fmt"
	"io"
	"log"

	"s3lockbox/internal/backend"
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
func (s *Store) Put(ctx context.Context, bucket, key string, body io.Reader, size int64, contentType string) error {
	encKey, err := s.encryptor.EncryptPath(key)
	if err != nil {
		return err
	}

	log.Printf("[PUT] bucket=%s path=%q size=%d -> encrypted=%q", bucket, key, size, encKey)

	// Build and encrypt metadata
	s3Metadata := s.buildEncryptedMetadata(contentType, size)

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

	log.Printf("[GET] bucket=%s path=%q size=%d -> encrypted=%q", bucket, key, plaintextSize, encKey)

	// Create decrypting reader
	decReader := s.encryptor.DecryptReader(body)

	// Wrap to ensure body gets closed
	return &closingReader{Reader: decReader, closer: body}, meta, nil
}

// GetRange retrieves and decrypts a byte range using streaming.
func (s *Store) GetRange(ctx context.Context, bucket, key string, start, end int64) (io.ReadCloser, int64, error) {
	encKey, err := s.encryptor.EncryptPath(key)
	if err != nil {
		return nil, 0, err
	}

	log.Printf("[GET-RANGE] bucket=%s path=%q range=%d-%d (%d bytes) -> encrypted=%q",
		bucket, key, start, end, end-start+1, encKey)

	// Calculate which chunks we need
	cr := s.encryptor.CalculateChunks(start, end)
	encStart, encEnd := s.encryptor.EncryptedByteRange(cr)

	// Get encrypted chunk range
	body, err := s.backend.GetObjectRange(ctx, bucket, encKey, encStart, encEnd-1)
	if err != nil {
		return nil, 0, err
	}

	// Calculate offset and length
	startOffset := cr.StartOffset
	length := end - start + 1

	// Create decrypting reader
	decReader := s.encryptor.DecryptRangeReader(body, startOffset, length)

	return &closingReader{Reader: decReader, closer: body}, length, nil
}

// GetRaw retrieves an object without decrypting the content.
// The path is still encrypted to find the object, but content is returned as-is.
func (s *Store) GetRaw(ctx context.Context, bucket, key string) (io.ReadCloser, *types.ObjectMeta, error) {
	encKey, err := s.encryptor.EncryptPath(key)
	if err != nil {
		return nil, nil, err
	}

	log.Printf("[GET-RAW] bucket=%s path=%q -> encrypted=%q", bucket, key, encKey)

	return s.backend.GetObject(ctx, bucket, encKey)
}

// Delete removes an object.
func (s *Store) Delete(ctx context.Context, bucket, key string) error {
	encKey, err := s.encryptor.EncryptPath(key)
	if err != nil {
		return err
	}

	log.Printf("[DELETE] bucket=%s path=%q -> encrypted=%q", bucket, key, encKey)

	return s.backend.DeleteObject(ctx, bucket, encKey)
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

	log.Printf("[LIST] bucket=%s prefix=%q -> encrypted_prefix=%q", bucket, prefix, encPrefix)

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

// buildEncryptedMetadata creates S3 metadata with encrypted content type and size.
func (s *Store) buildEncryptedMetadata(contentType string, size int64) map[string]string {
	metadata := make(map[string]string)
	if contentType != "" {
		metadata["ct"] = contentType
	}
	if size >= 0 {
		metadata["sz"] = fmt.Sprintf("%d", size)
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

// decryptMetadata decrypts metadata and restores original ContentType and Size.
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

	// Clear encrypted metadata from response
	meta.Metadata = nil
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
