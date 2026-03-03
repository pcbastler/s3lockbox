package multipart

import (
	"crypto/md5"
	"encoding/hex"
)

// ChunkBuffer manages pending plaintext and encrypted data for multipart uploads.
// It ensures segments are properly aligned and S3 minimum part sizes are respected.
//
// Tink's first segment has reduced plaintext capacity (segmentSize - headerSize)
// because the header occupies space in the first ciphertextSegmentSize block.
// The buffer tracks this and splits data accordingly.
//
// To ensure the last segment is always encrypted with isLast=true during Flush,
// the buffer holds back the last complete segment when data aligns perfectly
// with segment boundaries.
type ChunkBuffer struct {
	segmentSize      int // Normal plaintext segment size (4080)
	firstSegmentSize int // First segment plaintext size (4040 = segmentSize - headerSize)
	minPartSize      int // S3 minimum part size (5MB)

	pendingPlain     []byte         // Partial or held-back segment from last processed part
	pendingEncrypted []byte         // Encrypted data < minPartSize waiting to be uploaded
	lastCompletePart int            // Highest part number processed in order
	waitingParts     map[int][]byte // Parts waiting for predecessor
	firstSegmentDone bool           // Whether the first (smaller) segment has been consumed
}

// NewChunkBuffer creates a buffer for segment-aligned multipart processing.
func NewChunkBuffer(segmentSize, firstSegmentSize, minPartSize int) *ChunkBuffer {
	return &ChunkBuffer{
		segmentSize:      segmentSize,
		firstSegmentSize: firstSegmentSize,
		minPartSize:      minPartSize,
		waitingParts:     make(map[int][]byte),
	}
}

// AddPart adds plaintext data for a part number.
// Returns true if this part can be processed immediately (predecessor is complete).
// If false, the part is buffered and will be processed when its predecessor completes.
func (b *ChunkBuffer) AddPart(partNum int, data []byte) bool {
	if partNum > b.lastCompletePart+1 {
		// Out of order - buffer for later
		b.waitingParts[partNum] = data
		return false
	}
	return true
}

// ProcessParts processes all ready parts starting from the given part.
// Returns: encrypted data ready to upload (or nil).
//
// The encryptFunc takes plaintext and returns encrypted data.
// Header handling is managed externally by the caller.
func (b *ChunkBuffer) ProcessParts(partNum int, plaintext []byte, encryptFunc func([]byte) ([]byte, error)) ([]byte, error) {
	currentPart := partNum
	currentPlain := plaintext

	var dataToUpload []byte

	for {
		// Combine with pending plaintext from previous part
		combined := append(b.pendingPlain, currentPlain...)

		// Split into complete segments, holding back the last one
		toEncrypt, remainder := b.splitSegments(combined)
		b.pendingPlain = make([]byte, len(remainder))
		copy(b.pendingPlain, remainder)

		b.lastCompletePart = currentPart

		// If there are complete segments, encrypt and add to pendingEncrypted
		if len(toEncrypt) > 0 {
			encData, err := encryptFunc(toEncrypt)
			if err != nil {
				return nil, err
			}
			b.pendingEncrypted = append(b.pendingEncrypted, encData...)
		}

		// Upload to S3 if we have accumulated enough encrypted data
		if len(b.pendingEncrypted) >= b.minPartSize {
			dataToUpload = append(dataToUpload, b.pendingEncrypted...)
			b.pendingEncrypted = nil
		}

		// Check if next part is waiting
		nextPlain, ok := b.waitingParts[currentPart+1]
		if !ok {
			break
		}
		delete(b.waitingParts, currentPart+1)
		currentPart++
		currentPlain = nextPlain
	}

	return dataToUpload, nil
}

// splitSegments splits data into complete segments and remainder.
//
// It handles the reduced first segment size and holds back the last complete
// segment (putting it in remainder) to ensure Flush can encrypt it with isLast=true.
func (b *ChunkBuffer) splitSegments(data []byte) (toEncrypt []byte, remainder []byte) {
	if !b.firstSegmentDone {
		if len(data) < b.firstSegmentSize {
			return nil, data
		}

		// First segment fits
		firstEnd := b.firstSegmentSize
		rest := data[firstEnd:]
		numNormal := len(rest) / b.segmentSize
		normalEnd := numNormal * b.segmentSize
		normalRemainder := rest[normalEnd:]

		if len(normalRemainder) == 0 {
			// Exact alignment — hold back last segment for isLast handling
			if numNormal > 0 {
				numNormal--
			} else {
				// Only first segment, no normal segments. Hold it back entirely.
				// Keep firstSegmentDone = false so the encryptFunc will handle the
				// header + first segment when eventually called.
				return nil, data
			}
		}

		b.firstSegmentDone = true
		totalEncrypt := firstEnd + numNormal*b.segmentSize
		return data[:totalEncrypt], data[totalEncrypt:]
	}

	// Normal case (first segment already done)
	numComplete := len(data) / b.segmentSize
	normalRemainder := data[numComplete*b.segmentSize:]

	if len(normalRemainder) == 0 && numComplete > 0 {
		// Exact alignment — hold back last segment for isLast handling
		numComplete--
	}

	if numComplete == 0 {
		return nil, data
	}
	return data[:numComplete*b.segmentSize], data[numComplete*b.segmentSize:]
}

// Flush returns any remaining data for the final part.
// This should be called during CompleteMultipartUpload.
//
// The encryptFunc takes plaintext and returns encrypted data.
// Header handling is managed externally by the caller.
func (b *ChunkBuffer) Flush(encryptFunc func([]byte) ([]byte, error)) ([]byte, error) {
	var finalData []byte

	// Start with any buffered encrypted data
	finalData = append(finalData, b.pendingEncrypted...)

	// Encrypt any remaining plaintext and append
	if len(b.pendingPlain) > 0 {
		encData, err := encryptFunc(b.pendingPlain)
		if err != nil {
			return nil, err
		}
		finalData = append(finalData, encData...)
		b.pendingPlain = nil
	}

	b.pendingEncrypted = nil

	if len(finalData) == 0 {
		return nil, nil
	}

	return finalData, nil
}

// FirstSegmentDone returns whether the first (smaller) segment has been consumed.
func (b *ChunkBuffer) FirstSegmentDone() bool {
	return b.firstSegmentDone
}

// GenerateClientETag returns a deterministic ETag for client response.
// This is returned to the client regardless of whether we upload to S3.
func (b *ChunkBuffer) GenerateClientETag(plaintext []byte) string {
	hash := md5.Sum(plaintext)
	return "\"" + hex.EncodeToString(hash[:]) + "\""
}

// LastCompletePart returns the highest part number processed in order.
func (b *ChunkBuffer) LastCompletePart() int {
	return b.lastCompletePart
}

// HasPendingData returns true if there's any pending data to flush.
func (b *ChunkBuffer) HasPendingData() bool {
	return len(b.pendingEncrypted) > 0 || len(b.pendingPlain) > 0
}

// PendingEncryptedSize returns the size of buffered encrypted data.
func (b *ChunkBuffer) PendingEncryptedSize() int {
	return len(b.pendingEncrypted)
}

// PendingPlainSize returns the size of buffered plaintext data.
func (b *ChunkBuffer) PendingPlainSize() int {
	return len(b.pendingPlain)
}
