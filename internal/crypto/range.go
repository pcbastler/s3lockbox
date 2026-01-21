package crypto

import "s3lockbox/internal/types"

// RangeCalculator computes encrypted ranges from plaintext ranges.
type RangeCalculator struct {
	chunkSize int
}

// ChunkRange represents a range of chunks to fetch.
type ChunkRange struct {
	StartChunk  int // First chunk index (0-based)
	EndChunk    int // Last chunk index (inclusive)
	StartOffset int // Byte offset within first chunk
	EndOffset   int // Byte offset within last chunk (exclusive)
}

// NewRangeCalculator creates a calculator for the given plaintext chunk size.
func NewRangeCalculator(chunkSize int) *RangeCalculator {
	if chunkSize <= 0 {
		chunkSize = types.ChunkSize
	}
	return &RangeCalculator{chunkSize: chunkSize}
}

// CalculateChunks determines which chunks contain the requested byte range.
// start and end are inclusive byte offsets in plaintext (0-based).
func (r *RangeCalculator) CalculateChunks(start, end int64) ChunkRange {
	if start < 0 {
		start = 0
	}
	if end < start {
		end = start
	}

	startChunk := int(start / int64(r.chunkSize))
	endChunk := int(end / int64(r.chunkSize))

	startOffset := int(start % int64(r.chunkSize))
	endOffset := int(end%int64(r.chunkSize)) + 1 // exclusive

	return ChunkRange{
		StartChunk:  startChunk,
		EndChunk:    endChunk,
		StartOffset: startOffset,
		EndOffset:   endOffset,
	}
}

// EncryptedByteRange calculates the byte range in encrypted content.
// Returns start (inclusive) and end (exclusive) byte positions.
func (r *RangeCalculator) EncryptedByteRange(cr ChunkRange) (start, end int64) {
	encChunkSize := r.chunkSize + types.ChunkOverhead

	// Start position: header + startChunk * encChunkSize
	start = int64(types.HeaderSize + cr.StartChunk*encChunkSize)

	// End position: header + (endChunk+1) * encChunkSize
	end = int64(types.HeaderSize + (cr.EndChunk+1)*encChunkSize)

	return start, end
}

// ExtractPlaintext extracts the requested bytes from decrypted chunk data.
// The decrypted data should contain chunks from StartChunk to EndChunk.
func (r *RangeCalculator) ExtractPlaintext(decrypted []byte, cr ChunkRange, requestedStart, requestedEnd int64) []byte {
	// Calculate offsets relative to the start of fetched chunks
	chunkDataStart := int64(cr.StartChunk) * int64(r.chunkSize)

	relativeStart := requestedStart - chunkDataStart
	relativeEnd := requestedEnd - chunkDataStart + 1

	if relativeStart < 0 {
		relativeStart = 0
	}
	if relativeEnd > int64(len(decrypted)) {
		relativeEnd = int64(len(decrypted))
	}
	if relativeStart >= int64(len(decrypted)) {
		return []byte{}
	}

	return decrypted[relativeStart:relativeEnd]
}

// CalcPlaintextSize converts encrypted size to plaintext size.
func CalcPlaintextSize(encryptedSize int64) int64 {
	return CalcPlaintextSizeWithChunk(encryptedSize, types.ChunkSize)
}

// CalcPlaintextSizeWithChunk converts encrypted size to plaintext size with custom chunk size.
func CalcPlaintextSizeWithChunk(encryptedSize int64, chunkSize int) int64 {
	if encryptedSize <= int64(types.HeaderSize) {
		return 0
	}

	dataSize := encryptedSize - int64(types.HeaderSize)
	encChunkSize := int64(chunkSize + types.ChunkOverhead)

	fullChunks := dataSize / encChunkSize
	remaining := dataSize % encChunkSize

	plaintextSize := fullChunks * int64(chunkSize)

	if remaining > int64(types.ChunkOverhead) {
		plaintextSize += remaining - int64(types.ChunkOverhead)
	}

	return plaintextSize
}

// CalcEncryptedSize converts plaintext size to encrypted size.
func CalcEncryptedSize(plaintextSize int64) int64 {
	return CalcEncryptedSizeWithChunk(plaintextSize, types.ChunkSize)
}

// CalcEncryptedSizeWithChunk converts plaintext size to encrypted size with custom chunk size.
func CalcEncryptedSizeWithChunk(plaintextSize int64, chunkSize int) int64 {
	if plaintextSize == 0 {
		// Empty content still has header + one chunk overhead
		return int64(types.HeaderSize + types.ChunkOverhead)
	}

	numChunks := (plaintextSize + int64(chunkSize) - 1) / int64(chunkSize)
	return int64(types.HeaderSize) + plaintextSize + numChunks*int64(types.ChunkOverhead)
}

// ParseRangeHeader parses an HTTP Range header value.
// Returns start, end (both inclusive), and whether the header was valid.
// Supports formats: "bytes=start-end", "bytes=start-", "bytes=-suffix"
func ParseRangeHeader(rangeHeader string, contentLength int64) (start, end int64, ok bool) {
	if rangeHeader == "" {
		return 0, 0, false
	}

	// Must start with "bytes="
	const prefix = "bytes="
	if len(rangeHeader) < len(prefix) || rangeHeader[:len(prefix)] != prefix {
		return 0, 0, false
	}

	spec := rangeHeader[len(prefix):]

	// Find the dash
	dashIdx := -1
	for i, c := range spec {
		if c == '-' {
			dashIdx = i
			break
		}
	}
	if dashIdx < 0 {
		return 0, 0, false
	}

	startStr := spec[:dashIdx]
	endStr := spec[dashIdx+1:]

	// Suffix range: bytes=-500 (last 500 bytes)
	if startStr == "" {
		suffix := parseInt(endStr)
		if suffix < 0 {
			return 0, 0, false
		}
		start = contentLength - suffix
		if start < 0 {
			start = 0
		}
		return start, contentLength - 1, true
	}

	start = parseInt(startStr)
	if start < 0 {
		return 0, 0, false
	}

	// Open-ended range: bytes=100-
	if endStr == "" {
		return start, contentLength - 1, true
	}

	end = parseInt(endStr)
	if end < start {
		return 0, 0, false
	}

	// Clamp to content length
	if end >= contentLength {
		end = contentLength - 1
	}

	return start, end, true
}

// parseInt parses a string as int64, returns -1 on error.
func parseInt(s string) int64 {
	if s == "" {
		return -1
	}

	var n int64
	for _, c := range s {
		if c < '0' || c > '9' {
			return -1
		}
		n = n*10 + int64(c-'0')
	}
	return n
}
