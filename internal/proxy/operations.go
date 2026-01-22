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
	encKey           string
	metadata         map[string]string
	pendingPlain     []byte            // Partial chunk from last completed part
	lastCompletePart int               // Highest part number processed in order
	waitingParts     map[int]*partData // Parts waiting for predecessor
	realParts        map[int]string    // Part number -> real S3 ETag (only for actually uploaded parts)
	headerWritten    bool              // Whether the 4-byte header has been written to S3
}

type partData struct {
	plaintext []byte // Buffered plaintext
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
		encKey:       encKey,
		metadata:     s3Metadata,
		waitingParts: make(map[int]*partData),
		realParts:    make(map[int]string),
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
		info = &uploadInfo{
			encKey:       encKey,
			waitingParts: make(map[int]*partData),
			realParts:    make(map[int]string),
		}
		o.uploadsMu.Lock()
		o.uploads[uploadID] = info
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

		log.Printf("[UPLOAD-PART] part %d: %d bytes combined, %d complete chunks, %d bytes pending",
			currentPart, len(combined), numComplete, len(info.pendingPlain))

		// Skip uploading if no complete chunks (all data buffered as pending)
		if numComplete == 0 {
			log.Printf("[UPLOAD-PART] part %d: no complete chunks, data buffered as pending", currentPart)
			// Generate a fake ETag for the client (MD5 of plaintext)
			// This part won't be uploaded to S3 - data is in pendingPlain
			hash := md5.Sum(currentPlain)
			lastEtag = "\"" + hex.EncodeToString(hash[:]) + "\""
			// Note: we don't store in realParts because nothing was uploaded
			// IMPORTANT: Still mark this part as complete so waiting parts can proceed
			info.lastCompletePart = currentPart
			// Check if next part is waiting
			nextPart, ok := info.waitingParts[currentPart+1]
			if !ok {
				break
			}
			delete(info.waitingParts, currentPart+1)
			currentPart++
			currentPlain = nextPart.plaintext
			continue
		}

		// Encrypt complete chunks to buffer (must be seekable for S3 retries)
		// Use EncryptReader (with header) for first upload, then EncryptReaderNoHeader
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

		// Upload to S3 with seekable reader
		etag, err := o.backend.UploadPart(ctx, bucket, info.encKey, uploadID, currentPart, bytes.NewReader(encData), int64(len(encData)))
		if err != nil {
			return "", fmt.Errorf("upload part %d: %w", currentPart, err)
		}
		lastEtag = etag
		info.lastCompletePart = currentPart
		info.realParts[currentPart] = etag // Track the real S3 ETag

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

	// If there's pending plaintext, upload as final part
	if ok && len(info.pendingPlain) > 0 {
		finalPartNum := info.lastCompletePart + 1
		log.Printf("[COMPLETE-MULTIPART] uploading final part %d with %d pending bytes (headerWritten=%v)", finalPartNum, len(info.pendingPlain), info.headerWritten)

		// Encrypt pending data to buffer (must be seekable for S3 retries)
		// Use EncryptReader (with header) if header hasn't been written yet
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

		etag, err := o.backend.UploadPart(ctx, bucket, encKey, uploadID, finalPartNum, bytes.NewReader(encData), int64(len(encData)))
		if err != nil {
			return fmt.Errorf("upload final part: %w", err)
		}

		realParts = append(realParts, types.CompletedPart{
			PartNumber: finalPartNum,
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
