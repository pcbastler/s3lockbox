package multipart

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"sort"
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
	MinPartSize     int                 // Minimum size for non-final S3 parts (default 5MB)
	UploadTTL       time.Duration       // 0 = no TTL cleanup
	CleanupInterval time.Duration       // Interval for cleanup checks
	OrphanCleanup   OrphanCleanerConfig // Orphan cleanup configuration
}

// Manager handles multipart upload state and operations.
type Manager struct {
	backend       backend.S3Backend
	encryptor     *encryption.Orchestrator
	registry      *Registry
	cleaner       *TTLCleaner
	orphanCleaner *OrphanCleaner
	config        Config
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

// NewManagerWithMetrics creates a multipart upload manager with metrics support.
func NewManagerWithMetrics(backend backend.S3Backend, encryptor *encryption.Orchestrator, config Config, orphanMetrics OrphanCleanerMetrics) *Manager {
	m := NewManager(backend, encryptor, config)

	// Setup orphan cleaner if enabled
	if config.OrphanCleanup.Enabled {
		m.orphanCleaner = NewOrphanCleaner(backend, config.OrphanCleanup, orphanMetrics)
	}

	return m
}

// RunStartupCleanup performs one-time orphan cleanup at startup.
// Should be called after NewManager but before accepting requests.
func (m *Manager) RunStartupCleanup(ctx context.Context) error {
	if m.orphanCleaner == nil {
		return nil
	}
	return m.orphanCleaner.RunOnce(ctx)
}

// StartBackgroundCleanup starts periodic cleanup goroutines (orphan cleanup).
func (m *Manager) StartBackgroundCleanup() {
	if m.orphanCleaner != nil {
		m.orphanCleaner.Start()
	}
}

// segmentSizes returns the normal and first-segment plaintext sizes.
func (m *Manager) segmentSizes() (segmentSize, firstSegPlainSize int) {
	segmentSize = m.encryptor.SegmentSize()
	firstSegPlainSize = segmentSize - types.TinkHeaderSize
	return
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
	segSize, firstSegSize := m.segmentSizes()
	state := NewUploadState(uploadID, encKey, bucket, s3Metadata, segSize, firstSegSize, m.config.MinPartSize)
	m.registry.Create(state)

	slog.Info("multipart upload created", "bucket", bucket, "key", key, "upload_id", uploadID)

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
		segSize, firstSegSize := m.segmentSizes()
		state = NewUploadState(uploadID, encKey, bucket, nil, segSize, firstSegSize, m.config.MinPartSize)
		m.registry.Create(state)
	}

	// Read all plaintext (outside lock — I/O can be slow)
	allPlain, err := io.ReadAll(body)
	if err != nil {
		return "", fmt.Errorf("read part data: %w", err)
	}

	slog.Info("upload part received", "bucket", bucket, "upload_id", uploadID, "part", partNum, "size", len(allPlain))

	// Generate client-facing ETag (deterministic, no state needed)
	clientETag := state.Buffer.GenerateClientETag(allPlain)

	// Lock state for mutation
	state.mu.Lock()
	defer state.mu.Unlock()

	// Check if this part can be processed immediately
	if !state.Buffer.AddPart(partNum, allPlain) {
		slog.Debug("part buffered", "part", partNum, "waiting_for", state.Buffer.LastCompletePart()+1)
		return clientETag, nil
	}

	// Process this part and any waiting successors
	return m.processParts(ctx, state, partNum, allPlain, clientETag)
}

// makeEncryptFunc creates an encryption function for segment-based manual encryption.
// When isFlush=true, the last segment is marked with isLast=true (for Tink streaming compatibility).
// When isFlush=false, all segments use isLast=false (more data will follow).
func (m *Manager) makeEncryptFunc(state *UploadState, isFlush bool) func([]byte) ([]byte, error) {
	segmentSize, firstSegPlainSize := m.segmentSizes()

	return func(data []byte) ([]byte, error) {
		var encrypted []byte

		if !state.TinkState.HeaderWritten {
			// Initialize Tink state for manual segment encryption
			if err := state.TinkState.InitializeForEncryption(m.encryptor.MasterKey(), m.encryptor.AAD()); err != nil {
				return nil, fmt.Errorf("init tink state: %w", err)
			}

			// Build and prepend the 40-byte Tink header
			header := state.TinkState.BuildHeader()
			encrypted = append(encrypted, header...)
			state.TinkState.HeaderWritten = true

			// First segment (reduced plaintext capacity)
			segLen := firstSegPlainSize
			if len(data) < segLen {
				segLen = len(data)
			}
			segment := data[:segLen]
			data = data[segLen:]

			isLast := isFlush && len(data) == 0
			enc, err := state.TinkState.EncryptSegment(segment, isLast)
			if err != nil {
				return nil, err
			}
			encrypted = append(encrypted, enc...)

			if isLast {
				return encrypted, nil
			}
		}

		// Normal segments
		for len(data) > 0 {
			segLen := segmentSize
			if len(data) < segLen {
				segLen = len(data)
			}
			isLast := isFlush && len(data) <= segmentSize
			segment := data[:segLen]
			data = data[segLen:]

			enc, err := state.TinkState.EncryptSegment(segment, isLast)
			if err != nil {
				return nil, err
			}
			encrypted = append(encrypted, enc...)
		}

		return encrypted, nil
	}
}

func (m *Manager) processParts(ctx context.Context, state *UploadState, partNum int, plaintext []byte, clientETag string) (string, error) {
	encryptFunc := m.makeEncryptFunc(state, false)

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
		slog.Debug("S3 part uploaded", "part", state.NextS3PartNum, "size", len(dataToUpload))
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

	// Lock state to prevent races with in-flight UploadPart calls
	if state != nil {
		state.mu.Lock()
		defer state.mu.Unlock()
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
		encryptFunc := m.makeEncryptFunc(state, true)

		finalData, err := state.Buffer.Flush(encryptFunc)
		if err != nil {
			return fmt.Errorf("flush final part: %w", err)
		}

		if len(finalData) > 0 {
			state.NextS3PartNum++
			slog.Debug("uploading final S3 part", "part", state.NextS3PartNum, "size", len(finalData))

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

	slog.Info("multipart upload completing", "real_parts", len(realParts), "client_parts", len(parts))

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

	slog.Info("multipart upload aborted", "bucket", bucket, "upload_id", uploadID)

	return m.backend.AbortMultipartUpload(ctx, bucket, encKey, uploadID)
}

// PendingCount returns the number of active multipart uploads.
func (m *Manager) PendingCount() int {
	return m.registry.Count()
}

// Stop gracefully stops the cleanup goroutines.
func (m *Manager) Stop() {
	if m.cleaner != nil {
		m.cleaner.Stop()
	}
	if m.orphanCleaner != nil {
		m.orphanCleaner.Stop()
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
				slog.Error("failed to abort upload on shutdown", "upload_id", state.UploadID, "error", err)
			}
		}
	}
}

// sortParts sorts parts by part number (S3 requires ascending order).
func sortParts(parts []types.CompletedPart) {
	sort.Slice(parts, func(i, j int) bool {
		return parts[i].PartNumber < parts[j].PartNumber
	})
}
