package multipart

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"time"

	"s3lockbox/internal/backend"
	"s3lockbox/internal/encryption"
	"s3lockbox/internal/types"
)

// MetadataKey is the S3 custom metadata key for encrypted metadata.
const MetadataKey = "enc-meta"

// DefaultMinPartSize is the S3 minimum part size for non-final parts (5MB).
const DefaultMinPartSize = 5 * 1024 * 1024

// Config holds configuration for the multipart manager.
type Config struct {
	MinPartSize     int           // Minimum size for non-final S3 parts (default 5MB)
	UploadTTL       time.Duration // 0 = no TTL cleanup
	CleanupInterval time.Duration // Interval for cleanup checks
}

// Manager handles multipart upload state and operations.
type Manager struct {
	backend   backend.S3Backend
	encryptor *encryption.Orchestrator
	registry  *Registry
	cleaner   *TTLCleaner
	config    Config
}

// NewManager creates a multipart upload manager.
func NewManager(backend backend.S3Backend, encryptor *encryption.Orchestrator, config Config) *Manager {
	if config.MinPartSize <= 0 {
		config.MinPartSize = DefaultMinPartSize
	}

	registry := NewRegistry()

	m := &Manager{
		backend:   backend,
		encryptor: encryptor,
		registry:  registry,
		config:    config,
	}

	// Start TTL cleaner if configured
	if config.UploadTTL > 0 && config.CleanupInterval > 0 {
		m.cleaner = NewTTLCleaner(registry, backend, config.UploadTTL)
		m.cleaner.Start(config.CleanupInterval)
	}

	return m
}

// Create initiates an encrypted multipart upload.
func (m *Manager) Create(ctx context.Context, bucket, key, contentType string) (string, error) {
	encKey, err := m.encryptor.EncryptPath(key)
	if err != nil {
		return "", err
	}

	// Encrypt metadata (ContentType)
	var s3Metadata map[string]string
	if contentType != "" {
		encMeta, err := m.encryptor.EncryptMetadata(map[string]string{"ct": contentType})
		if err != nil {
			return "", err
		}
		s3Metadata = map[string]string{MetadataKey: encMeta}
	}

	uploadID, err := m.backend.CreateMultipartUpload(ctx, bucket, encKey, "application/octet-stream", s3Metadata)
	if err != nil {
		return "", err
	}

	// Track the upload
	state := NewUploadState(uploadID, encKey, bucket, s3Metadata, m.encryptor.ChunkSize(), m.config.MinPartSize)
	m.registry.Create(state)

	log.Printf("[CREATE-MULTIPART] bucket=%s key=%q uploadID=%s", bucket, key, uploadID)

	return uploadID, nil
}

// UploadPart uploads an encrypted part with chunk alignment.
func (m *Manager) UploadPart(ctx context.Context, bucket, key, uploadID string, partNum int, body io.Reader) (string, error) {
	// Get or create upload state
	state, ok := m.registry.GetAndTouch(uploadID)
	if !ok {
		// Fallback: create new state
		encKey, err := m.encryptor.EncryptPath(key)
		if err != nil {
			return "", err
		}
		state = NewUploadState(uploadID, encKey, bucket, nil, m.encryptor.ChunkSize(), m.config.MinPartSize)
		m.registry.Create(state)
	}

	// Read all plaintext
	allPlain, err := io.ReadAll(body)
	if err != nil {
		return "", fmt.Errorf("read part data: %w", err)
	}

	log.Printf("[UPLOAD-PART] bucket=%s uploadID=%s part=%d size=%d", bucket, uploadID, partNum, len(allPlain))

	// Generate client-facing ETag
	clientETag := state.Buffer.GenerateClientETag(allPlain)

	// Check if this part can be processed immediately
	if !state.Buffer.AddPart(partNum, allPlain) {
		log.Printf("[UPLOAD-PART] part %d buffered (waiting for part %d)", partNum, state.Buffer.LastCompletePart()+1)
		return clientETag, nil
	}

	// Process this part and any waiting successors
	return m.processParts(ctx, state, partNum, allPlain, clientETag)
}

func (m *Manager) processParts(ctx context.Context, state *UploadState, partNum int, plaintext []byte, clientETag string) (string, error) {
	encryptFunc := func(data []byte) ([]byte, error) {
		var reader io.Reader
		if !state.HeaderWritten {
			reader = m.encryptor.EncryptReader(bytes.NewReader(data))
			state.HeaderWritten = true
		} else {
			reader = m.encryptor.EncryptReaderNoHeader(bytes.NewReader(data))
		}
		return io.ReadAll(reader)
	}

	dataToUpload, err := state.Buffer.ProcessParts(partNum, plaintext, encryptFunc)
	if err != nil {
		return "", fmt.Errorf("process part %d: %w", partNum, err)
	}

	// Upload to S3 if we have data
	if len(dataToUpload) > 0 {
		state.NextS3PartNum++
		etag, err := m.backend.UploadPart(ctx, state.Bucket, state.EncKey, state.UploadID, state.NextS3PartNum,
			bytes.NewReader(dataToUpload), int64(len(dataToUpload)))
		if err != nil {
			return "", fmt.Errorf("upload S3 part %d: %w", state.NextS3PartNum, err)
		}
		state.RealParts[state.NextS3PartNum] = etag
		log.Printf("[UPLOAD-PART] uploaded S3 part %d with %d bytes", state.NextS3PartNum, len(dataToUpload))
	}

	return clientETag, nil
}

// Complete finalizes an encrypted multipart upload.
func (m *Manager) Complete(ctx context.Context, bucket, key, uploadID string, parts []types.CompletedPart) error {
	state := m.registry.Delete(uploadID)

	var encKey string
	if state != nil {
		encKey = state.EncKey
	} else {
		var err error
		encKey, err = m.encryptor.EncryptPath(key)
		if err != nil {
			return err
		}
	}

	// Build real parts list
	var realParts []types.CompletedPart
	if state != nil && state.RealParts != nil {
		for partNum, etag := range state.RealParts {
			realParts = append(realParts, types.CompletedPart{
				PartNumber: partNum,
				ETag:       etag,
			})
		}
	}

	// Upload any remaining data as final part
	if state != nil && state.Buffer.HasPendingData() {
		encryptFunc := func(data []byte) ([]byte, error) {
			var reader io.Reader
			if !state.HeaderWritten {
				reader = m.encryptor.EncryptReader(bytes.NewReader(data))
				state.HeaderWritten = true
			} else {
				reader = m.encryptor.EncryptReaderNoHeader(bytes.NewReader(data))
			}
			return io.ReadAll(reader)
		}

		finalData, err := state.Buffer.Flush(encryptFunc)
		if err != nil {
			return fmt.Errorf("flush final part: %w", err)
		}

		if len(finalData) > 0 {
			state.NextS3PartNum++
			log.Printf("[COMPLETE-MULTIPART] uploading final S3 part %d with %d bytes", state.NextS3PartNum, len(finalData))

			etag, err := m.backend.UploadPart(ctx, bucket, encKey, uploadID, state.NextS3PartNum,
				bytes.NewReader(finalData), int64(len(finalData)))
			if err != nil {
				return fmt.Errorf("upload final part: %w", err)
			}

			realParts = append(realParts, types.CompletedPart{
				PartNumber: state.NextS3PartNum,
				ETag:       etag,
			})
		}
	}

	// Sort parts by part number
	sortParts(realParts)

	log.Printf("[COMPLETE-MULTIPART] completing with %d real parts (client sent %d)", len(realParts), len(parts))

	return m.backend.CompleteMultipartUpload(ctx, bucket, encKey, uploadID, realParts)
}

// Abort cancels an encrypted multipart upload.
func (m *Manager) Abort(ctx context.Context, bucket, key, uploadID string) error {
	state := m.registry.Delete(uploadID)

	var encKey string
	if state != nil {
		encKey = state.EncKey
	} else {
		var err error
		encKey, err = m.encryptor.EncryptPath(key)
		if err != nil {
			return err
		}
	}

	log.Printf("[ABORT-MULTIPART] bucket=%s uploadID=%s", bucket, uploadID)

	return m.backend.AbortMultipartUpload(ctx, bucket, encKey, uploadID)
}

// PendingCount returns the number of active multipart uploads.
func (m *Manager) PendingCount() int {
	return m.registry.Count()
}

// Stop gracefully stops the cleanup goroutine.
func (m *Manager) Stop() {
	if m.cleaner != nil {
		m.cleaner.Stop()
	}
}

// StopWithCleanup stops the cleanup goroutine and aborts all pending uploads.
func (m *Manager) StopWithCleanup(ctx context.Context) {
	m.Stop()
	if m.cleaner != nil {
		m.cleaner.CleanupAll(ctx)
	} else {
		// Manual cleanup if no cleaner
		states := m.registry.All()
		for _, state := range states {
			err := m.backend.AbortMultipartUpload(ctx, state.Bucket, state.EncKey, state.UploadID)
			if err != nil {
				log.Printf("[SHUTDOWN] Failed to abort upload %s: %v", state.UploadID, err)
			}
		}
	}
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
