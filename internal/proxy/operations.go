package proxy

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"sync"
	"time"

	"s3lockbox/internal/backend"
	"s3lockbox/internal/crypto"
	"s3lockbox/internal/types"
)

// MetadataKey is the S3 custom metadata key for encrypted metadata.
const MetadataKey = "enc-meta"

// DefaultMinPartSize is the S3 minimum part size for non-final parts (5MB).
const DefaultMinPartSize = 5 * 1024 * 1024

// Operations provides encrypted S3 operations.
type Operations struct {
	backend       backend.S3Backend
	pathCrypto    crypto.PathEncryptor
	contentCrypto crypto.ContentEncryptor
	metaCrypto    crypto.MetadataEncryptor
	rangeCalc     *crypto.RangeCalculator
	minPartSize   int // Minimum size for non-final S3 parts (default 5MB)

	// Upload tracking for encrypted keys and metadata
	uploadsMu sync.RWMutex
	uploads   map[string]*uploadInfo // uploadID -> upload info

	// TTL cleanup for incomplete multipart uploads
	uploadTTL     time.Duration
	cleanupTicker *time.Ticker
	cleanupStop   chan struct{}
	cleanupDone   chan struct{}
}

type uploadInfo struct {
	encKey           string
	bucket           string            // Bucket name for cleanup
	metadata         map[string]string
	pendingPlain     []byte            // Partial chunk from last completed part
	pendingEncrypted []byte            // Encrypted data < minPartSize waiting to be uploaded
	lastCompletePart int               // Highest part number processed in order
	nextS3PartNum    int               // Next part number to use when uploading to S3
	waitingParts     map[int]*partData // Parts waiting for predecessor
	realParts        map[int]string    // Part number -> real S3 ETag (only for actually uploaded parts)
	headerWritten    bool              // Whether the 4-byte header has been written to S3
	createdAt        time.Time         // Upload creation time
	lastAccessedAt   time.Time         // Last activity time
}

type partData struct {
	plaintext []byte // Buffered plaintext
}

// NewOperations creates the operations handler with default settings.
func NewOperations(
	backend backend.S3Backend,
	pathCrypto crypto.PathEncryptor,
	contentCrypto crypto.ContentEncryptor,
	metaCrypto crypto.MetadataEncryptor,
) *Operations {
	return NewOperationsWithMinPartSize(backend, pathCrypto, contentCrypto, metaCrypto, DefaultMinPartSize)
}

// NewOperationsWithMinPartSize creates the operations handler with a custom minimum part size.
// The minPartSize controls when accumulated encrypted data is uploaded to S3.
// Use DefaultMinPartSize (5MB) for production with real S3.
func NewOperationsWithMinPartSize(
	backend backend.S3Backend,
	pathCrypto crypto.PathEncryptor,
	contentCrypto crypto.ContentEncryptor,
	metaCrypto crypto.MetadataEncryptor,
	minPartSize int,
) *Operations {
	return &Operations{
		backend:       backend,
		pathCrypto:    pathCrypto,
		contentCrypto: contentCrypto,
		metaCrypto:    metaCrypto,
		rangeCalc:     crypto.NewRangeCalculator(contentCrypto.ChunkSize()),
		minPartSize:   minPartSize,
		uploads:       make(map[string]*uploadInfo),
	}
}

// NewOperationsWithTTL creates the operations handler with TTL-based cleanup for multipart uploads.
// The uploadTTL specifies how long an inactive upload can remain before being cleaned up.
// The cleanupInterval specifies how often to check for expired uploads.
// Set uploadTTL to 0 to disable TTL cleanup.
func NewOperationsWithTTL(
	backend backend.S3Backend,
	pathCrypto crypto.PathEncryptor,
	contentCrypto crypto.ContentEncryptor,
	metaCrypto crypto.MetadataEncryptor,
	minPartSize int,
	uploadTTL time.Duration,
	cleanupInterval time.Duration,
) *Operations {
	ops := &Operations{
		backend:       backend,
		pathCrypto:    pathCrypto,
		contentCrypto: contentCrypto,
		metaCrypto:    metaCrypto,
		rangeCalc:     crypto.NewRangeCalculator(contentCrypto.ChunkSize()),
		minPartSize:   minPartSize,
		uploads:       make(map[string]*uploadInfo),
		uploadTTL:     uploadTTL,
	}

	if uploadTTL > 0 && cleanupInterval > 0 {
		ops.startCleanupGoroutine(cleanupInterval)
	}

	return ops
}

// startCleanupGoroutine starts the background cleanup ticker.
func (o *Operations) startCleanupGoroutine(interval time.Duration) {
	o.cleanupTicker = time.NewTicker(interval)
	o.cleanupStop = make(chan struct{})
	o.cleanupDone = make(chan struct{})

	go o.cleanupLoop()
}

// cleanupLoop runs the periodic cleanup of expired uploads.
func (o *Operations) cleanupLoop() {
	defer close(o.cleanupDone)

	for {
		select {
		case <-o.cleanupTicker.C:
			o.cleanupExpiredUploads()
		case <-o.cleanupStop:
			o.cleanupTicker.Stop()
			return
		}
	}
}

// cleanupExpiredUploads finds and aborts expired multipart uploads.
func (o *Operations) cleanupExpiredUploads() {
	now := time.Now()
	var toCleanup []struct {
		uploadID string
		bucket   string
		encKey   string
	}

	// First pass: identify expired uploads (read lock)
	o.uploadsMu.RLock()
	for uploadID, info := range o.uploads {
		if now.Sub(info.lastAccessedAt) > o.uploadTTL {
			toCleanup = append(toCleanup, struct {
				uploadID string
				bucket   string
				encKey   string
			}{uploadID, info.bucket, info.encKey})
		}
	}
	o.uploadsMu.RUnlock()

	if len(toCleanup) == 0 {
		return
	}

	log.Printf("[CLEANUP] Found %d expired multipart uploads", len(toCleanup))

	// Second pass: cleanup each expired upload
	for _, item := range toCleanup {
		// Remove from map first (write lock, brief)
		o.uploadsMu.Lock()
		info, ok := o.uploads[item.uploadID]
		if ok {
			// Double-check it's still expired (could have been accessed)
			if now.Sub(info.lastAccessedAt) > o.uploadTTL {
				delete(o.uploads, item.uploadID)
			} else {
				o.uploadsMu.Unlock()
				continue // Upload was accessed, skip
			}
		}
		o.uploadsMu.Unlock()

		if !ok {
			continue // Already removed
		}

		// Abort on S3 backend (outside of lock)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		err := o.backend.AbortMultipartUpload(ctx, item.bucket, item.encKey, item.uploadID)
		cancel()

		if err != nil {
			log.Printf("[CLEANUP] Failed to abort upload %s: %v", item.uploadID, err)
		} else {
			log.Printf("[CLEANUP] Aborted expired upload %s (bucket=%s)", item.uploadID, item.bucket)
		}
	}
}

// Stop gracefully stops the cleanup goroutine.
// Should be called during server shutdown.
// Safe to call multiple times.
func (o *Operations) Stop() {
	if o.cleanupStop == nil {
		return
	}
	close(o.cleanupStop)
	<-o.cleanupDone // Wait for cleanup goroutine to exit
	o.cleanupStop = nil
	o.cleanupDone = nil
}

// StopWithCleanup stops the cleanup goroutine and aborts all pending uploads.
// Use this for a full cleanup on shutdown.
func (o *Operations) StopWithCleanup(ctx context.Context) {
	o.Stop()

	// Cleanup all remaining uploads
	o.uploadsMu.Lock()
	uploads := make(map[string]*uploadInfo)
	for k, v := range o.uploads {
		uploads[k] = v
	}
	o.uploads = make(map[string]*uploadInfo)
	o.uploadsMu.Unlock()

	for uploadID, info := range uploads {
		err := o.backend.AbortMultipartUpload(ctx, info.bucket, info.encKey, uploadID)
		if err != nil {
			log.Printf("[SHUTDOWN] Failed to abort upload %s: %v", uploadID, err)
		} else {
			log.Printf("[SHUTDOWN] Aborted pending upload %s", uploadID)
		}
	}
}

// PendingUploadCount returns the number of active multipart uploads.
// Useful for monitoring and testing.
func (o *Operations) PendingUploadCount() int {
	o.uploadsMu.RLock()
	defer o.uploadsMu.RUnlock()
	return len(o.uploads)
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

// GetObjectRaw retrieves an object without decrypting the content.
// The path is still encrypted to find the object, but content is returned as-is.
// This is useful for downloading raw encrypted data for backup or transfer.
func (o *Operations) GetObjectRaw(ctx context.Context, bucket, key string) (io.ReadCloser, *types.ObjectMeta, error) {
	// Encrypt path to find the object
	encKey, err := o.pathCrypto.Encrypt(key)
	if err != nil {
		return nil, nil, err
	}

	log.Printf("[GET-RAW] bucket=%s path=%q -> encrypted=%q", bucket, key, encKey)

	// Get raw data from backend (no content decryption)
	return o.backend.GetObject(ctx, bucket, encKey)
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
	now := time.Now()
	o.uploads[uploadID] = &uploadInfo{
		encKey:         encKey,
		bucket:         bucket,
		metadata:       s3Metadata,
		waitingParts:   make(map[int]*partData),
		realParts:      make(map[int]string),
		createdAt:      now,
		lastAccessedAt: now,
	}
	o.uploadsMu.Unlock()

	return uploadID, nil
}

// UploadPart uploads an encrypted part with chunk alignment.
// Buffers partial chunks to ensure all chunks except the last are full-sized.
// Handles out-of-order part uploads by buffering until predecessor completes.
func (o *Operations) UploadPart(ctx context.Context, bucket, key, uploadID string, partNum int, body io.Reader, size int64) (string, error) {
	// Get upload info
	o.uploadsMu.Lock()
	info, ok := o.uploads[uploadID]
	if !ok {
		o.uploadsMu.Unlock()
		// Fallback: create new upload info
		encKey, err := o.pathCrypto.Encrypt(key)
		if err != nil {
			return "", err
		}
		now := time.Now()
		info = &uploadInfo{
			encKey:         encKey,
			bucket:         bucket,
			waitingParts:   make(map[int]*partData),
			realParts:      make(map[int]string),
			createdAt:      now,
			lastAccessedAt: now,
		}
		o.uploadsMu.Lock()
		o.uploads[uploadID] = info
	} else {
		// Update last access time
		info.lastAccessedAt = time.Now()
	}
	o.uploadsMu.Unlock()

	// Read all plaintext into memory
	allPlain, err := io.ReadAll(body)
	if err != nil {
		return "", fmt.Errorf("read part data: %w", err)
	}

	log.Printf("[UPLOAD-PART] bucket=%s uploadID=%s part=%d size=%d", bucket, uploadID, partNum, len(allPlain))

	o.uploadsMu.Lock()
	defer o.uploadsMu.Unlock()

	// If this part's predecessor isn't complete, buffer and return a generated ETag
	if partNum > info.lastCompletePart+1 {
		info.waitingParts[partNum] = &partData{plaintext: allPlain}
		// Generate deterministic ETag from plaintext (MD5)
		hash := md5.Sum(allPlain)
		etag := "\"" + hex.EncodeToString(hash[:]) + "\""
		log.Printf("[UPLOAD-PART] part %d buffered (waiting for part %d)", partNum, info.lastCompletePart+1)
		return etag, nil
	}

	// Process this part and any waiting successors
	return o.processPartChain(ctx, bucket, uploadID, info, partNum, allPlain)
}

// processPartChain processes a part and any buffered successors sequentially.
// Must be called with uploadsMu held.
//
// Key behavior: To ensure S3 compliance, we accumulate encrypted data until we have
// at least minPartSize bytes before uploading. This prevents small parts from being
// uploaded as non-final parts (which S3 rejects with EntityTooSmall).
func (o *Operations) processPartChain(ctx context.Context, bucket, uploadID string, info *uploadInfo, startPartNum int, startPlaintext []byte) (string, error) {
	var lastEtag string
	currentPart := startPartNum
	currentPlain := startPlaintext
	chunkSize := o.contentCrypto.ChunkSize()

	for {
		// Combine with pending plaintext from previous part
		combined := append(info.pendingPlain, currentPlain...)

		// Split into complete chunks + remainder
		numComplete := len(combined) / chunkSize
		toEncrypt := combined[:numComplete*chunkSize]
		info.pendingPlain = make([]byte, len(combined)-numComplete*chunkSize)
		copy(info.pendingPlain, combined[numComplete*chunkSize:])

		log.Printf("[UPLOAD-PART] part %d: %d bytes combined, %d complete chunks, %d bytes pending plain, %d bytes pending encrypted",
			currentPart, len(combined), numComplete, len(info.pendingPlain), len(info.pendingEncrypted))

		// Generate a client-facing ETag from the plaintext (MD5)
		// This is returned to the client regardless of whether we upload to S3
		hash := md5.Sum(currentPlain)
		lastEtag = "\"" + hex.EncodeToString(hash[:]) + "\""
		info.lastCompletePart = currentPart

		// If there are complete chunks, encrypt and add to pendingEncrypted
		if numComplete > 0 {
			// Encrypt complete chunks
			// Use EncryptReader (with header) for first encryption, then EncryptReaderNoHeader
			var encReader io.Reader
			if !info.headerWritten {
				encReader = o.contentCrypto.EncryptReader(bytes.NewReader(toEncrypt))
				info.headerWritten = true
			} else {
				encReader = o.contentCrypto.EncryptReaderNoHeader(bytes.NewReader(toEncrypt))
			}

			encData, err := io.ReadAll(encReader)
			if err != nil {
				return "", fmt.Errorf("encrypt part %d: %w", currentPart, err)
			}

			// Accumulate encrypted data
			info.pendingEncrypted = append(info.pendingEncrypted, encData...)
			log.Printf("[UPLOAD-PART] part %d: encrypted %d bytes, total pending encrypted: %d bytes",
				currentPart, len(encData), len(info.pendingEncrypted))
		}

		// Upload to S3 if we have accumulated enough encrypted data
		if len(info.pendingEncrypted) >= o.minPartSize {
			info.nextS3PartNum++
			etag, err := o.backend.UploadPart(ctx, bucket, info.encKey, uploadID, info.nextS3PartNum,
				bytes.NewReader(info.pendingEncrypted), int64(len(info.pendingEncrypted)))
			if err != nil {
				return "", fmt.Errorf("upload S3 part %d: %w", info.nextS3PartNum, err)
			}
			info.realParts[info.nextS3PartNum] = etag
			log.Printf("[UPLOAD-PART] uploaded S3 part %d with %d bytes", info.nextS3PartNum, len(info.pendingEncrypted))
			info.pendingEncrypted = nil // Clear the buffer
		}

		// Check if next part is waiting
		nextPart, ok := info.waitingParts[currentPart+1]
		if !ok {
			break
		}
		delete(info.waitingParts, currentPart+1)
		currentPart++
		currentPlain = nextPart.plaintext
	}

	return lastEtag, nil
}

// CompleteMultipartUpload finalizes an encrypted multipart upload.
// If there's pending plaintext from the last part, uploads it as the final part.
// Uses the real S3 ETags from actually uploaded parts, not the client's ETags.
func (o *Operations) CompleteMultipartUpload(ctx context.Context, bucket, key, uploadID string, parts []types.CompletedPart) error {
	// Get upload info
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

	// Build the real parts list using only actually uploaded parts
	var realParts []types.CompletedPart
	if ok && info.realParts != nil {
		for partNum, etag := range info.realParts {
			realParts = append(realParts, types.CompletedPart{
				PartNumber: partNum,
				ETag:       etag,
			})
		}
	}

	// Upload any remaining data as the final part
	// This includes: pendingEncrypted (buffered encrypted data < minPartSize) + pendingPlain (incomplete chunk)
	// The final part can be any size, so we combine everything and upload it
	if ok && (len(info.pendingEncrypted) > 0 || len(info.pendingPlain) > 0) {
		var finalData []byte

		// Start with any buffered encrypted data
		finalData = append(finalData, info.pendingEncrypted...)

		// Encrypt any remaining plaintext and append
		if len(info.pendingPlain) > 0 {
			var encReader io.Reader
			if !info.headerWritten {
				encReader = o.contentCrypto.EncryptReader(bytes.NewReader(info.pendingPlain))
			} else {
				encReader = o.contentCrypto.EncryptReaderNoHeader(bytes.NewReader(info.pendingPlain))
			}
			encData, err := io.ReadAll(encReader)
			if err != nil {
				return fmt.Errorf("encrypt final part: %w", err)
			}
			finalData = append(finalData, encData...)
		}

		// Upload as final part (any size is allowed for the final part)
		info.nextS3PartNum++
		log.Printf("[COMPLETE-MULTIPART] uploading final S3 part %d with %d bytes (%d pending encrypted + %d pending plain)",
			info.nextS3PartNum, len(finalData), len(info.pendingEncrypted), len(info.pendingPlain))

		etag, err := o.backend.UploadPart(ctx, bucket, encKey, uploadID, info.nextS3PartNum, bytes.NewReader(finalData), int64(len(finalData)))
		if err != nil {
			return fmt.Errorf("upload final part: %w", err)
		}

		realParts = append(realParts, types.CompletedPart{
			PartNumber: info.nextS3PartNum,
			ETag:       etag,
		})
	}

	// Sort parts by part number (S3 requires this)
	sortParts(realParts)

	log.Printf("[COMPLETE-MULTIPART] completing with %d real parts (client sent %d)", len(realParts), len(parts))
	return o.backend.CompleteMultipartUpload(ctx, bucket, encKey, uploadID, realParts)
}

// sortParts sorts parts by part number (S3 requires ascending order).
func sortParts(parts []types.CompletedPart) {
	for i := 0; i < len(parts)-1; i++ {
		for j := i + 1; j < len(parts); j++ {
			if parts[i].PartNumber > parts[j].PartNumber {
				parts[i], parts[j] = parts[j], parts[i]
			}
		}
	}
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
