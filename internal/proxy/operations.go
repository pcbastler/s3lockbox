package proxy

import (
	"context"
	"fmt"
	"io"
	"log"
	"sync"

	"s3lockbox/internal/backend"
	"s3lockbox/internal/crypto"
	"s3lockbox/internal/types"
)

// MetadataKey is the S3 custom metadata key for encrypted metadata.
const MetadataKey = "enc-meta"

// Operations provides encrypted S3 operations.
type Operations struct {
	backend       backend.S3Backend
	pathCrypto    crypto.PathEncryptor
	contentCrypto crypto.ContentEncryptor
	metaCrypto    crypto.MetadataEncryptor
	rangeCalc     *crypto.RangeCalculator

	// Upload tracking for encrypted keys and metadata
	uploadsMu sync.RWMutex
	uploads   map[string]*uploadInfo // uploadID -> upload info
}

type uploadInfo struct {
	encKey   string
	metadata map[string]string
}

// NewOperations creates the operations handler.
func NewOperations(
	backend backend.S3Backend,
	pathCrypto crypto.PathEncryptor,
	contentCrypto crypto.ContentEncryptor,
	metaCrypto crypto.MetadataEncryptor,
) *Operations {
	return &Operations{
		backend:       backend,
		pathCrypto:    pathCrypto,
		contentCrypto: contentCrypto,
		metaCrypto:    metaCrypto,
		rangeCalc:     crypto.NewRangeCalculator(contentCrypto.ChunkSize()),
		uploads:       make(map[string]*uploadInfo),
	}
}

// PutObject encrypts and stores an object using streaming.
func (o *Operations) PutObject(ctx context.Context, bucket, key string, body io.Reader, size int64, contentType string) error {
	// Encrypt path
	encKey, err := o.pathCrypto.Encrypt(key)
	if err != nil {
		return err
	}

	log.Printf("[PUT] bucket=%s path=%q size=%d -> encrypted=%q", bucket, key, size, encKey)

	// Encrypt metadata (ContentType and original size)
	metadata := make(map[string]string)
	if contentType != "" {
		metadata["ct"] = contentType
	}
	if size >= 0 {
		metadata["sz"] = fmt.Sprintf("%d", size)
	}

	var s3Metadata map[string]string
	if len(metadata) > 0 {
		encMeta, err := o.metaCrypto.Encrypt(metadata)
		if err != nil {
			return err
		}
		s3Metadata = map[string]string{MetadataKey: encMeta}
	}

	// Create encrypting reader for streaming
	encReader := o.contentCrypto.EncryptReader(body)

	// Calculate encrypted size if plaintext size is known
	var encSize int64 = -1
	if size >= 0 {
		encSize = o.contentCrypto.CalcEncryptedSize(size)
	}

	// Store encrypted content with generic content type
	return o.backend.PutObject(ctx, bucket, encKey, encReader, encSize, "application/octet-stream", s3Metadata)
}

// GetObject retrieves and decrypts an object using streaming.
func (o *Operations) GetObject(ctx context.Context, bucket, key string) (io.ReadCloser, *types.ObjectMeta, error) {
	// Encrypt path
	encKey, err := o.pathCrypto.Encrypt(key)
	if err != nil {
		return nil, nil, err
	}

	// Get encrypted content
	body, meta, err := o.backend.GetObject(ctx, bucket, encKey)
	if err != nil {
		return nil, nil, err
	}

	// Decrypt metadata to restore original ContentType and Size
	storedSize := o.decryptMetadata(meta)

	// Use stored size if available, otherwise calculate from encrypted size
	var plaintextSize int64
	if storedSize >= 0 {
		plaintextSize = storedSize
	} else {
		// Fallback for backward compatibility (objects without stored size)
		plaintextSize = o.contentCrypto.CalcPlaintextSize(meta.Size)
		meta.Size = plaintextSize
	}

	log.Printf("[GET] bucket=%s path=%q size=%d -> encrypted=%q", bucket, key, plaintextSize, encKey)

	// Create decrypting reader that wraps the body
	decReader := o.contentCrypto.DecryptReader(body)

	// Wrap to ensure body gets closed when reader is closed
	wrappedReader := &closingReader{
		Reader: decReader,
		closer: body,
	}

	return wrappedReader, meta, nil
}

// closingReader wraps a Reader and closes an underlying Closer when done.
type closingReader struct {
	io.Reader
	closer io.Closer
}

func (c *closingReader) Close() error {
	return c.closer.Close()
}

// GetObjectRange retrieves and decrypts a byte range using streaming.
// Only the requested chunks are fetched and decrypted on-the-fly.
func (o *Operations) GetObjectRange(ctx context.Context, bucket, key string, start, end int64) (io.ReadCloser, int64, error) {
	// Encrypt path
	encKey, err := o.pathCrypto.Encrypt(key)
	if err != nil {
		return nil, 0, err
	}

	log.Printf("[GET-RANGE] bucket=%s path=%q range=%d-%d (%d bytes) -> encrypted=%q", bucket, key, start, end, end-start+1, encKey)

	// Calculate which chunks we need
	cr := o.rangeCalc.CalculateChunks(start, end)
	encStart, encEnd := o.rangeCalc.EncryptedByteRange(cr)

	// Get encrypted chunk range (only fetches the required chunks, not the whole file)
	body, err := o.backend.GetObjectRange(ctx, bucket, encKey, encStart, encEnd-1)
	if err != nil {
		return nil, 0, err
	}

	// Calculate the offset within the first chunk and total length
	startOffset := cr.StartOffset
	length := end - start + 1

	// Create streaming decrypting reader
	// The body contains raw encrypted chunks (no header), DecryptRangeReader handles this
	decReader := o.contentCrypto.DecryptRangeReader(body, startOffset, length)

	// Wrap to ensure body gets closed when reader is closed
	wrappedReader := &closingReader{
		Reader: decReader,
		closer: body,
	}

	return wrappedReader, length, nil
}

// DeleteObject removes an object.
func (o *Operations) DeleteObject(ctx context.Context, bucket, key string) error {
	encKey, err := o.pathCrypto.Encrypt(key)
	if err != nil {
		return err
	}
	log.Printf("[DELETE] bucket=%s path=%q -> encrypted=%q", bucket, key, encKey)
	return o.backend.DeleteObject(ctx, bucket, encKey)
}

// HeadObject gets object metadata with corrected size.
func (o *Operations) HeadObject(ctx context.Context, bucket, key string) (*types.ObjectMeta, error) {
	encKey, err := o.pathCrypto.Encrypt(key)
	if err != nil {
		return nil, err
	}

	meta, err := o.backend.HeadObject(ctx, bucket, encKey)
	if err != nil {
		return nil, err
	}

	// Decrypt metadata to restore original ContentType and Size
	storedSize := o.decryptMetadata(meta)

	// Use stored size if available, otherwise calculate from encrypted size
	if storedSize < 0 {
		// Fallback for backward compatibility (objects without stored size)
		meta.Size = o.contentCrypto.CalcPlaintextSize(meta.Size)
	}

	return meta, nil
}

// decryptMetadata decrypts the encrypted metadata and restores original ContentType and Size.
// Returns the plaintext size from metadata, or -1 if not present.
func (o *Operations) decryptMetadata(meta *types.ObjectMeta) int64 {
	if meta.Metadata == nil {
		return -1
	}
	encMeta, ok := meta.Metadata[MetadataKey]
	if !ok || encMeta == "" {
		return -1
	}

	decMeta, err := o.metaCrypto.Decrypt(encMeta)
	if err != nil {
		// If decryption fails, keep the original (backward compatibility)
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

	// Clear the encrypted metadata from the response
	meta.Metadata = nil
	return storedSize
}

// HeadBucket checks bucket existence.
func (o *Operations) HeadBucket(ctx context.Context, bucket string) error {
	return o.backend.HeadBucket(ctx, bucket)
}

// ListObjects lists with decrypted keys and corrected sizes.
func (o *Operations) ListObjects(ctx context.Context, bucket, prefix, delimiter string, maxKeys int, token string) (*types.ListResult, error) {
	// Encrypt prefix
	var encPrefix string
	var err error
	if prefix != "" {
		encPrefix, err = o.pathCrypto.EncryptPrefix(prefix)
		if err != nil {
			return nil, err
		}
	}

	log.Printf("[LIST] bucket=%s prefix=%q -> encrypted_prefix=%q", bucket, prefix, encPrefix)

	// Encrypt delimiter path segment if present
	encDelimiter := delimiter

	// List encrypted objects
	result, err := o.backend.ListObjects(ctx, bucket, encPrefix, encDelimiter, maxKeys, token)
	if err != nil {
		return nil, err
	}

	// Decrypt keys and correct sizes
	decrypted := &types.ListResult{
		IsTruncated: result.IsTruncated,
		NextToken:   result.NextToken,
	}

	for _, obj := range result.Objects {
		decKey, err := o.pathCrypto.Decrypt(obj.Key)
		if err != nil {
			// Skip objects we can't decrypt (might be from different key)
			continue
		}

		decrypted.Objects = append(decrypted.Objects, types.S3Object{
			Key:          decKey,
			Size:         o.contentCrypto.CalcPlaintextSize(obj.Size),
			LastModified: obj.LastModified,
			ETag:         obj.ETag,
		})
	}

	for _, prefix := range result.CommonPrefixes {
		decPrefix, err := o.pathCrypto.Decrypt(prefix)
		if err != nil {
			continue
		}
		decrypted.CommonPrefixes = append(decrypted.CommonPrefixes, decPrefix)
	}

	return decrypted, nil
}

// CreateMultipartUpload initiates an encrypted multipart upload.
func (o *Operations) CreateMultipartUpload(ctx context.Context, bucket, key, contentType string) (string, error) {
	encKey, err := o.pathCrypto.Encrypt(key)
	if err != nil {
		return "", err
	}

	// Encrypt metadata (ContentType)
	var s3Metadata map[string]string
	if contentType != "" {
		encMeta, err := o.metaCrypto.Encrypt(map[string]string{"ct": contentType})
		if err != nil {
			return "", err
		}
		s3Metadata = map[string]string{MetadataKey: encMeta}
	}

	uploadID, err := o.backend.CreateMultipartUpload(ctx, bucket, encKey, "application/octet-stream", s3Metadata)
	if err != nil {
		return "", err
	}

	// Track the encrypted key and metadata for this upload
	o.uploadsMu.Lock()
	o.uploads[uploadID] = &uploadInfo{
		encKey:   encKey,
		metadata: s3Metadata,
	}
	o.uploadsMu.Unlock()

	return uploadID, nil
}

// UploadPart uploads an encrypted part using streaming.
// Part 1 includes the encryption header, parts 2+ do not.
func (o *Operations) UploadPart(ctx context.Context, bucket, key, uploadID string, partNum int, body io.Reader, size int64) (string, error) {
	// Get encrypted key
	o.uploadsMu.RLock()
	info, ok := o.uploads[uploadID]
	o.uploadsMu.RUnlock()

	var encKey string
	if ok {
		encKey = info.encKey
	} else {
		// Fallback: encrypt the key
		var err error
		encKey, err = o.pathCrypto.Encrypt(key)
		if err != nil {
			return "", err
		}
	}

	// Create encrypting reader for streaming
	// Part 1 gets the header, subsequent parts don't (S3 concatenates parts)
	var encReader io.Reader
	if partNum == 1 {
		encReader = o.contentCrypto.EncryptReader(body)
	} else {
		encReader = o.contentCrypto.EncryptReaderNoHeader(body)
	}

	// Calculate encrypted size if plaintext size is known
	var encSize int64 = -1
	if size >= 0 {
		if partNum == 1 {
			encSize = o.contentCrypto.CalcEncryptedSize(size)
		} else {
			// Parts 2+ don't have header, so subtract header size
			encSize = o.contentCrypto.CalcEncryptedSize(size) - int64(types.HeaderSize)
		}
	}

	return o.backend.UploadPart(ctx, bucket, encKey, uploadID, partNum, encReader, encSize)
}

// CompleteMultipartUpload finalizes an encrypted multipart upload.
func (o *Operations) CompleteMultipartUpload(ctx context.Context, bucket, key, uploadID string, parts []types.CompletedPart) error {
	// Get encrypted key
	o.uploadsMu.Lock()
	info, ok := o.uploads[uploadID]
	if ok {
		delete(o.uploads, uploadID)
	}
	o.uploadsMu.Unlock()

	var encKey string
	if ok {
		encKey = info.encKey
	} else {
		var err error
		encKey, err = o.pathCrypto.Encrypt(key)
		if err != nil {
			return err
		}
	}

	return o.backend.CompleteMultipartUpload(ctx, bucket, encKey, uploadID, parts)
}

// AbortMultipartUpload cancels an encrypted multipart upload.
func (o *Operations) AbortMultipartUpload(ctx context.Context, bucket, key, uploadID string) error {
	// Get encrypted key
	o.uploadsMu.Lock()
	info, ok := o.uploads[uploadID]
	if ok {
		delete(o.uploads, uploadID)
	}
	o.uploadsMu.Unlock()

	var encKey string
	if ok {
		encKey = info.encKey
	} else {
		var err error
		encKey, err = o.pathCrypto.Encrypt(key)
		if err != nil {
			return err
		}
	}

	return o.backend.AbortMultipartUpload(ctx, bucket, encKey, uploadID)
}
