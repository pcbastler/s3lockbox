package multipart

import (
	"sync"
	"time"
)

// UploadState tracks the state of a single multipart upload.
type UploadState struct {
	mu sync.Mutex // Guards all mutable fields during concurrent UploadPart calls

	UploadID       string
	EncKey         string // Encrypted S3 key
	Bucket         string
	Metadata       map[string]string
	CreatedAt      time.Time
	LastAccessedAt time.Time

	// Chunk buffering state
	Buffer *ChunkBuffer

	// S3 part tracking
	NextS3PartNum int            // Next part number to use when uploading to S3
	RealParts     map[int]string // S3 part number -> ETag (only for actually uploaded parts)

	// Tink-specific state for Streaming AEAD
	TinkState *TinkMultipartState
}

// NewUploadState creates a new upload state.
// firstSegmentSize is the plaintext capacity of the first Tink segment (segmentSize - headerSize).
func NewUploadState(uploadID, encKey, bucket string, metadata map[string]string, segmentSize, firstSegmentSize, minPartSize int) *UploadState {
	now := time.Now()
	return &UploadState{
		UploadID:       uploadID,
		EncKey:         encKey,
		Bucket:         bucket,
		Metadata:       metadata,
		CreatedAt:      now,
		LastAccessedAt: now,
		Buffer:         NewChunkBuffer(segmentSize, firstSegmentSize, minPartSize),
		RealParts:      make(map[int]string),
		TinkState:      NewTinkMultipartState(),
	}
}

// Touch updates the last access time.
func (s *UploadState) Touch() {
	s.LastAccessedAt = time.Now()
}

// IsExpired checks if the upload has exceeded the TTL.
func (s *UploadState) IsExpired(ttl time.Duration) bool {
	return time.Since(s.LastAccessedAt) > ttl
}
