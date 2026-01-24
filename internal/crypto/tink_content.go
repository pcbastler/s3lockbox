// Package crypto provides Tink-based content encryption with custom segment decryption.
package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/tink-crypto/tink-go/v2/tink"
	"golang.org/x/crypto/hkdf"
)

// Tink AES-GCM-HKDF Streaming constants
const (
	// TinkNonceSize is the size of the nonce for AES-GCM (12 bytes)
	TinkNonceSize = 12

	// TinkTagSize is the size of the GCM authentication tag (16 bytes)
	TinkTagSize = 16

	// TinkNoncePrefixSize is the size of the nonce prefix in Tink streaming (7 bytes)
	TinkNoncePrefixSize = 7

	// TinkSaltSize is the size of the HKDF salt for AES-GCM-HKDF (32 bytes)
	TinkSaltSize = 32

	// TinkDerivedKeySize is the size of the derived key (32 bytes for AES-256)
	TinkDerivedKeySize = 32

	// TinkSegmentCounterSize is the size of the segment counter (4 bytes)
	TinkSegmentCounterSize = 4

	// TinkLastSegmentFlagSize is 1 byte
	TinkLastSegmentFlagSize = 1
)

// TinkContentEncryptor handles content encryption using Tink Streaming AEAD
// with custom segment-based decryption for efficient range requests.
type TinkContentEncryptor struct {
	streamingAEAD tink.StreamingAEAD
	masterKey     []byte // Raw key material for manual segment decryption
	segmentSize   int    // Plaintext segment size (e.g., 4096 for 4KB)
}

// NewTinkContentEncryptor creates a new Tink-based content encryptor.
func NewTinkContentEncryptor(streamingAEAD tink.StreamingAEAD, masterKey []byte, segmentSize int) *TinkContentEncryptor {
	if segmentSize <= 0 {
		segmentSize = 4080 // Default: Tink 4KB template plaintext size (4096 ciphertext - 16 tag)
	}
	return &TinkContentEncryptor{
		streamingAEAD: streamingAEAD,
		masterKey:     masterKey,
		segmentSize:   segmentSize,
	}
}

// SegmentSize returns the plaintext segment size.
func (t *TinkContentEncryptor) SegmentSize() int {
	return t.segmentSize
}

// EncryptedSegmentSize returns the ciphertext segment size (plaintext + tag).
func (t *TinkContentEncryptor) EncryptedSegmentSize() int {
	return t.segmentSize + TinkTagSize
}

// NewEncryptingWriter returns a Tink encrypting writer.
// The aad (associated data) is authenticated but not encrypted.
func (t *TinkContentEncryptor) NewEncryptingWriter(w io.Writer, aad []byte) (io.WriteCloser, error) {
	return t.streamingAEAD.NewEncryptingWriter(w, aad)
}

// NewDecryptingReader returns a Tink decrypting reader.
// Use this for full file decryption (e.g., GetObject without range).
func (t *TinkContentEncryptor) NewDecryptingReader(r io.Reader, aad []byte) (io.Reader, error) {
	return t.streamingAEAD.NewDecryptingReader(r, aad)
}

// TinkHeader contains parsed Tink streaming header information.
type TinkHeader struct {
	Salt        []byte
	NoncePrefix []byte
	HeaderSize  int
}

// ParseTinkHeader reads and parses a Tink streaming AEAD header.
// The header format is: [1 byte length][salt][nonce_prefix]
func ParseTinkHeader(r io.Reader) (*TinkHeader, error) {
	// Read header length (1 byte)
	lenBuf := make([]byte, 1)
	if _, err := io.ReadFull(r, lenBuf); err != nil {
		return nil, fmt.Errorf("read header length: %w", err)
	}
	headerLen := int(lenBuf[0])

	// Expected: salt (32 bytes) + nonce_prefix (7 bytes) = 39 bytes
	if headerLen < TinkSaltSize+TinkNoncePrefixSize {
		return nil, fmt.Errorf("invalid header length: %d", headerLen)
	}

	// Read header content
	headerContent := make([]byte, headerLen)
	if _, err := io.ReadFull(r, headerContent); err != nil {
		return nil, fmt.Errorf("read header content: %w", err)
	}

	return &TinkHeader{
		Salt:        headerContent[:TinkSaltSize],
		NoncePrefix: headerContent[TinkSaltSize : TinkSaltSize+TinkNoncePrefixSize],
		HeaderSize:  1 + headerLen,
	}, nil
}

// DeriveSegmentKey derives the encryption key for segment decryption using HKDF.
func DeriveSegmentKey(masterKey, salt, aad []byte) ([]byte, error) {
	// HKDF-SHA256 with associated data as info
	hkdfReader := hkdf.New(sha256.New, masterKey, salt, aad)
	derivedKey := make([]byte, TinkDerivedKeySize)
	if _, err := io.ReadFull(hkdfReader, derivedKey); err != nil {
		return nil, fmt.Errorf("derive key: %w", err)
	}
	return derivedKey, nil
}

// BuildSegmentNonce constructs the nonce for a specific segment.
// Format: nonce_prefix (7 bytes) + segment_counter (4 bytes, little-endian) + last_segment_flag (1 byte)
func BuildSegmentNonce(noncePrefix []byte, segmentIndex uint32, isLastSegment bool) []byte {
	nonce := make([]byte, TinkNonceSize)
	copy(nonce[:TinkNoncePrefixSize], noncePrefix)

	// Segment counter in little-endian
	binary.LittleEndian.PutUint32(nonce[TinkNoncePrefixSize:], segmentIndex)

	// Last segment flag
	if isLastSegment {
		nonce[TinkNoncePrefixSize+TinkSegmentCounterSize] = 1
	} else {
		nonce[TinkNoncePrefixSize+TinkSegmentCounterSize] = 0
	}

	return nonce
}

// DecryptSegment decrypts a single Tink streaming segment.
func DecryptSegment(derivedKey, noncePrefix []byte, segmentIndex uint32, isLastSegment bool, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(derivedKey)
	if err != nil {
		return nil, fmt.Errorf("create cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create gcm: %w", err)
	}

	nonce := BuildSegmentNonce(noncePrefix, segmentIndex, isLastSegment)

	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt segment %d: %w", segmentIndex, err)
	}

	return plaintext, nil
}

// RangeInfo contains calculated range information for segment-based decryption.
type RangeInfo struct {
	StartSegment    uint32 // First segment to decrypt
	EndSegment      uint32 // Last segment to decrypt
	StartOffset     int    // Byte offset in first segment
	EndOffset       int    // Byte offset in last segment (exclusive)
	EncryptedStart  int64  // Start byte in encrypted stream (after header)
	EncryptedEnd    int64  // End byte in encrypted stream (after header)
	TotalSegments   uint32 // Total segments needed (for last segment detection)
}

// CalculateRangeInfo calculates which segments are needed for a plaintext range.
func (t *TinkContentEncryptor) CalculateRangeInfo(plaintextStart, plaintextEnd, totalPlaintextSize int64) RangeInfo {
	segmentSize := int64(t.segmentSize)
	encSegmentSize := int64(t.EncryptedSegmentSize())

	startSegment := uint32(plaintextStart / segmentSize)
	endSegment := uint32(plaintextEnd / segmentSize)
	totalSegments := uint32((totalPlaintextSize + segmentSize - 1) / segmentSize)

	startOffset := int(plaintextStart % segmentSize)
	endOffset := int(plaintextEnd%segmentSize) + 1 // exclusive

	// Calculate encrypted byte positions (relative to after header)
	encryptedStart := int64(startSegment) * encSegmentSize
	encryptedEnd := int64(endSegment+1) * encSegmentSize

	return RangeInfo{
		StartSegment:   startSegment,
		EndSegment:     endSegment,
		StartOffset:    startOffset,
		EndOffset:      endOffset,
		EncryptedStart: encryptedStart,
		EncryptedEnd:   encryptedEnd,
		TotalSegments:  totalSegments,
	}
}

// CalcEncryptedSize calculates the total encrypted size including Tink header.
// Tink streaming format: [header (40 bytes)] [segment1] [segment2] ... [last segment]
// Each segment except the last is exactly EncryptedSegmentSize (4096) bytes.
// The last segment is marked with a "last segment" flag and contains any remaining bytes.
func (t *TinkContentEncryptor) CalcEncryptedSize(plaintextSize int64) int64 {
	if plaintextSize == 0 {
		// Empty file still has header + one empty segment with just the tag
		return int64(1 + TinkSaltSize + TinkNoncePrefixSize + TinkTagSize)
	}

	headerSize := int64(1 + TinkSaltSize + TinkNoncePrefixSize)
	segSize := int64(t.segmentSize) // Plaintext per segment (4080 for 4KB template)

	// Calculate number of full segments and remainder
	numFullSegments := plaintextSize / segSize
	remainder := plaintextSize % segSize

	if remainder == 0 {
		// Exact multiple: all segments are full, last one marked as final
		return headerSize + numFullSegments*int64(t.EncryptedSegmentSize())
	}

	// Not exact multiple: full segments + 1 partial last segment
	fullSegmentsSize := numFullSegments * int64(t.EncryptedSegmentSize())
	lastSegmentCiphertext := remainder + TinkTagSize
	return headerSize + fullSegmentsSize + lastSegmentCiphertext
}

// CalcPlaintextSize estimates plaintext size from encrypted size.
// Note: This is approximate due to variable last segment size.
func (t *TinkContentEncryptor) CalcPlaintextSize(encryptedSize int64) int64 {
	headerSize := int64(1 + TinkSaltSize + TinkNoncePrefixSize)
	if encryptedSize <= headerSize {
		return 0
	}

	dataSize := encryptedSize - headerSize
	encSegmentSize := int64(t.EncryptedSegmentSize())

	// Estimate: assume all segments are full
	numSegments := (dataSize + encSegmentSize - 1) / encSegmentSize
	return numSegments*int64(t.segmentSize) - TinkTagSize
}

// TinkRangeReader provides segment-based decryption for range requests.
// It reads segments from the source and decrypts them on demand.
type TinkRangeReader struct {
	source        io.ReaderAt // Source for reading specific byte ranges
	derivedKey    []byte
	noncePrefix   []byte
	segmentSize   int
	totalSize     int64 // Total encrypted size
	headerSize    int
	totalSegments uint32

	// Current state
	startSegment   uint32 // First segment to read (for startOffset application)
	currentSegment uint32
	endSegment     uint32
	startOffset    int
	endOffset      int
	buffer         *bytes.Buffer
	remaining      int64
	done           bool
}

// NewTinkRangeReader creates a reader for decrypting a specific range.
func NewTinkRangeReader(
	source io.ReaderAt,
	derivedKey, noncePrefix []byte,
	headerSize int,
	segmentSize int,
	totalEncryptedSize int64,
	rangeInfo RangeInfo,
	plaintextLength int64,
) *TinkRangeReader {
	return &TinkRangeReader{
		source:         source,
		derivedKey:     derivedKey,
		noncePrefix:    noncePrefix,
		segmentSize:    segmentSize,
		totalSize:      totalEncryptedSize,
		headerSize:     headerSize,
		totalSegments:  rangeInfo.TotalSegments,
		startSegment:   rangeInfo.StartSegment,
		currentSegment: rangeInfo.StartSegment,
		endSegment:     rangeInfo.EndSegment,
		startOffset:    rangeInfo.StartOffset,
		endOffset:      rangeInfo.EndOffset,
		buffer:         new(bytes.Buffer),
		remaining:      plaintextLength,
		done:           false,
	}
}

// Read implements io.Reader with segment-based decryption.
func (r *TinkRangeReader) Read(p []byte) (int, error) {
	if r.done || r.remaining <= 0 {
		return 0, io.EOF
	}

	// Fill buffer with decrypted segments as needed
	for r.buffer.Len() < len(p) && r.currentSegment <= r.endSegment {
		segment, err := r.decryptCurrentSegment()
		if err != nil {
			return 0, err
		}

		r.buffer.Write(segment)
		r.currentSegment++
	}

	// Determine how much to read
	toRead := len(p)
	if int64(toRead) > r.remaining {
		toRead = int(r.remaining)
	}
	if toRead > r.buffer.Len() {
		toRead = r.buffer.Len()
	}

	if toRead == 0 {
		r.done = true
		return 0, io.EOF
	}

	n, _ := r.buffer.Read(p[:toRead])
	r.remaining -= int64(n)

	if r.remaining <= 0 {
		r.done = true
	}

	return n, nil
}

// decryptCurrentSegment reads and decrypts the current segment.
func (r *TinkRangeReader) decryptCurrentSegment() ([]byte, error) {
	encSegmentSize := r.segmentSize + TinkTagSize
	isLastSegment := r.currentSegment == r.totalSegments-1

	// Calculate position in encrypted stream
	offset := int64(r.headerSize) + int64(r.currentSegment)*int64(encSegmentSize)

	// Read encrypted segment
	segmentBuf := make([]byte, encSegmentSize)
	n, err := r.source.ReadAt(segmentBuf, offset)
	if err != nil && err != io.EOF {
		return nil, fmt.Errorf("read segment %d: %w", r.currentSegment, err)
	}

	if n == 0 {
		return nil, io.EOF
	}

	// Decrypt
	plaintext, err := DecryptSegment(r.derivedKey, r.noncePrefix, r.currentSegment, isLastSegment, segmentBuf[:n])
	if err != nil {
		// Try with last segment flag if first attempt failed
		if !isLastSegment {
			plaintext, err = DecryptSegment(r.derivedKey, r.noncePrefix, r.currentSegment, true, segmentBuf[:n])
			if err != nil {
				return nil, err
			}
		} else {
			return nil, err
		}
	}

	// Apply offset for first segment only
	if r.currentSegment == r.startSegment && r.startOffset > 0 {
		if r.startOffset < len(plaintext) {
			plaintext = plaintext[r.startOffset:]
		}
		r.startOffset = 0 // Only apply once
	}

	return plaintext, nil
}

// DecryptRangeFromReaderAt decrypts a specific byte range using random access.
// This is the main entry point for efficient range request handling.
func (t *TinkContentEncryptor) DecryptRangeFromReaderAt(
	source io.ReaderAt,
	aad []byte,
	plaintextStart, plaintextEnd int64,
	totalEncryptedSize int64,
) (io.Reader, error) {
	// First, read and parse the header
	headerBuf := make([]byte, 1+TinkSaltSize+TinkNoncePrefixSize)
	if _, err := source.ReadAt(headerBuf, 0); err != nil {
		return nil, fmt.Errorf("read header: %w", err)
	}

	headerLen := int(headerBuf[0])
	if headerLen < TinkSaltSize+TinkNoncePrefixSize {
		return nil, fmt.Errorf("invalid header length: %d", headerLen)
	}

	salt := headerBuf[1 : 1+TinkSaltSize]
	noncePrefix := headerBuf[1+TinkSaltSize : 1+TinkSaltSize+TinkNoncePrefixSize]
	headerSize := 1 + headerLen

	// Derive encryption key
	derivedKey, err := DeriveSegmentKey(t.masterKey, salt, aad)
	if err != nil {
		return nil, fmt.Errorf("derive key: %w", err)
	}

	// Calculate total plaintext size
	totalPlaintextSize := t.CalcPlaintextSize(totalEncryptedSize)

	// Calculate range info
	rangeInfo := t.CalculateRangeInfo(plaintextStart, plaintextEnd, totalPlaintextSize)
	plaintextLength := plaintextEnd - plaintextStart + 1

	// Create range reader
	return NewTinkRangeReader(
		source,
		derivedKey,
		noncePrefix,
		headerSize,
		t.segmentSize,
		totalEncryptedSize,
		rangeInfo,
		plaintextLength,
	), nil
}

// MasterKey returns the raw key material for manual segment operations.
// Used by multipart upload to derive segment keys.
func (t *TinkContentEncryptor) MasterKey() []byte {
	return t.masterKey
}

// Encrypt encrypts plaintext and returns the ciphertext including header.
func (t *TinkContentEncryptor) Encrypt(plaintext, aad []byte) ([]byte, error) {
	var buf bytes.Buffer
	w, err := t.NewEncryptingWriter(&buf, aad)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(plaintext); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Decrypt decrypts ciphertext and returns the plaintext.
func (t *TinkContentEncryptor) Decrypt(ciphertext, aad []byte) ([]byte, error) {
	r, err := t.NewDecryptingReader(bytes.NewReader(ciphertext), aad)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

// EncryptReader returns a reader that encrypts data on-the-fly.
// This is a convenience wrapper for streaming encryption.
func (t *TinkContentEncryptor) EncryptReader(r io.Reader, aad []byte) io.Reader {
	pr, pw := io.Pipe()
	go func() {
		w, err := t.NewEncryptingWriter(pw, aad)
		if err != nil {
			pw.CloseWithError(err)
			return
		}
		_, copyErr := io.Copy(w, r)
		closeErr := w.Close()
		if copyErr != nil {
			pw.CloseWithError(copyErr)
		} else if closeErr != nil {
			pw.CloseWithError(closeErr)
		} else {
			pw.Close()
		}
	}()
	return pr
}

// DecryptReader returns a reader that decrypts data on-the-fly.
// This is a convenience wrapper for streaming decryption.
func (t *TinkContentEncryptor) DecryptReader(r io.Reader, aad []byte) (io.Reader, error) {
	return t.NewDecryptingReader(r, aad)
}

// S3ReaderAt wraps an S3 backend to provide io.ReaderAt interface.
// This is used by TinkRangeReader to fetch specific byte ranges from S3.
type S3ReaderAt struct {
	Fetch func(start, end int64) ([]byte, error)
	cache map[string][]byte
}

// NewS3ReaderAt creates a new S3ReaderAt with a fetch function.
func NewS3ReaderAt(fetch func(start, end int64) ([]byte, error)) *S3ReaderAt {
	return &S3ReaderAt{
		Fetch: fetch,
		cache: make(map[string][]byte),
	}
}

// ReadAt implements io.ReaderAt by fetching the required range from S3.
func (s *S3ReaderAt) ReadAt(p []byte, off int64) (n int, err error) {
	data, err := s.Fetch(off, off+int64(len(p))-1)
	if err != nil {
		return 0, err
	}

	n = copy(p, data)
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}
