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
// The header format is: [1 byte total_header_size][salt][nonce_prefix]
// The first byte is the total header size (including itself), which is 40 for AES-256-GCM-HKDF.
func ParseTinkHeader(r io.Reader) (*TinkHeader, error) {
	// Read header size byte (1 byte = total header size including this byte)
	lenBuf := make([]byte, 1)
	if _, err := io.ReadFull(r, lenBuf); err != nil {
		return nil, fmt.Errorf("read header length: %w", err)
	}
	totalHeaderSize := int(lenBuf[0])

	// Validate: header[0] must be exactly 40 (= 1 + 32 salt + 7 nonce prefix).
	// This matches what Tink's own encrypting writer produces.
	if totalHeaderSize != 1+TinkSaltSize+TinkNoncePrefixSize {
		return nil, fmt.Errorf("unexpected header length: %d, expected %d", totalHeaderSize, 1+TinkSaltSize+TinkNoncePrefixSize)
	}
	contentLen := totalHeaderSize - 1

	// Read remaining header content (totalHeaderSize - 1 bytes already read)
	headerContent := make([]byte, contentLen)
	if _, err := io.ReadFull(r, headerContent); err != nil {
		return nil, fmt.Errorf("read header content: %w", err)
	}

	return &TinkHeader{
		Salt:        headerContent[:TinkSaltSize],
		NoncePrefix: headerContent[TinkSaltSize : TinkSaltSize+TinkNoncePrefixSize],
		HeaderSize:  totalHeaderSize,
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
// Format: nonce_prefix (7 bytes) + segment_counter (4 bytes, big-endian) + last_segment_flag (1 byte)
func BuildSegmentNonce(noncePrefix []byte, segmentIndex uint32, isLastSegment bool) []byte {
	nonce := make([]byte, TinkNonceSize)
	copy(nonce[:TinkNoncePrefixSize], noncePrefix)

	// Segment counter in big-endian (matches Tink's noncebased implementation)
	binary.BigEndian.PutUint32(nonce[TinkNoncePrefixSize:], segmentIndex)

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
//
// Tink segment layout (AES-256-GCM-HKDF-4KB):
//
//	[header: 40 bytes][seg0: 4056 bytes][seg1: 4096 bytes][seg2: 4096 bytes]...
//
// The first segment is smaller (plaintext capacity = segmentSize - headerSize = 4040)
// so that header + first segment ciphertext aligns to ciphertextSegmentSize (4096).
func (t *TinkContentEncryptor) CalculateRangeInfo(plaintextStart, plaintextEnd, totalPlaintextSize int64) RangeInfo {
	hdrSize := int64(tinkHeaderSize)
	firstPlain := int64(t.segmentSize) - hdrSize // 4040
	normalPlain := int64(t.segmentSize)          // 4080
	firstEnc := firstPlain + TinkTagSize         // 4056
	normalEnc := int64(t.EncryptedSegmentSize()) // 4096

	// Map plaintext offset to (segment number, offset within segment)
	ptToSeg := func(off int64) (uint32, int) {
		if off < firstPlain {
			return 0, int(off)
		}
		adj := off - firstPlain
		return 1 + uint32(adj/normalPlain), int(adj % normalPlain)
	}

	startSegment, startOffset := ptToSeg(plaintextStart)
	endSegment, endOff := ptToSeg(plaintextEnd)
	endOffset := endOff + 1 // exclusive

	// Total segments
	var totalSegments uint32
	if totalPlaintextSize <= firstPlain {
		totalSegments = 1
	} else {
		remaining := totalPlaintextSize - firstPlain
		totalSegments = 1 + uint32((remaining+normalPlain-1)/normalPlain)
	}

	// Encrypted byte positions (absolute, including header)
	encryptedStart := hdrSize + segEncOffset(startSegment, firstEnc, normalEnc)
	encryptedEnd := hdrSize + segEncOffset(endSegment+1, firstEnc, normalEnc)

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

// tinkHeaderSize is the total Tink streaming header size: 1 byte length + 32 byte salt + 7 byte nonce prefix.
const tinkHeaderSize = 1 + TinkSaltSize + TinkNoncePrefixSize // 40

// segEncOffset returns the byte offset (relative to end of header) where a given segment starts.
func segEncOffset(seg uint32, firstEncSize, normalEncSize int64) int64 {
	if seg == 0 {
		return 0
	}
	return firstEncSize + int64(seg-1)*normalEncSize
}

// CalcEncryptedSize calculates the total encrypted size including Tink header.
//
// Tink streaming layout: [header (40 bytes)][seg0 (≤4056 bytes)][seg1 (≤4096 bytes)]...
// The first segment has reduced plaintext capacity (segmentSize - headerSize = 4040 bytes)
// so that header + first ciphertext segment align to ciphertextSegmentSize (4096 bytes).
func (t *TinkContentEncryptor) CalcEncryptedSize(plaintextSize int64) int64 {
	hdrSize := int64(tinkHeaderSize)
	if plaintextSize == 0 {
		// Empty file: header + empty last segment (just the GCM tag)
		return hdrSize + TinkTagSize
	}

	firstPlain := int64(t.segmentSize) - hdrSize // 4040
	normalPlain := int64(t.segmentSize)          // 4080
	normalEnc := int64(t.EncryptedSegmentSize()) // 4096

	if plaintextSize <= firstPlain {
		// Fits in a single (first) segment
		return hdrSize + plaintextSize + TinkTagSize
	}

	// First segment is full
	result := hdrSize + firstPlain + TinkTagSize // header + first ciphertext segment

	remaining := plaintextSize - firstPlain
	fullNormal := remaining / normalPlain
	lastBytes := remaining % normalPlain

	if lastBytes == 0 {
		// Exact fit into normal segments (last full segment gets isLast flag, same size)
		result += fullNormal * normalEnc
	} else {
		// Full normal segments + partial last segment
		result += fullNormal*normalEnc + lastBytes + TinkTagSize
	}
	return result
}

// CalcPlaintextSize calculates plaintext size from encrypted size.
func (t *TinkContentEncryptor) CalcPlaintextSize(encryptedSize int64) int64 {
	hdrSize := int64(tinkHeaderSize)
	if encryptedSize <= hdrSize {
		return 0
	}

	dataSize := encryptedSize - hdrSize
	firstEnc := int64(t.segmentSize) - hdrSize + TinkTagSize // 4056
	normalEnc := int64(t.EncryptedSegmentSize())             // 4096

	if dataSize <= firstEnc {
		// Single (first) segment
		return dataSize - TinkTagSize
	}

	result := int64(t.segmentSize) - hdrSize // first segment plaintext (4040)
	remaining := dataSize - firstEnc

	fullNormal := remaining / normalEnc
	lastBytes := remaining % normalEnc

	result += fullNormal * int64(t.segmentSize)
	if lastBytes > TinkTagSize {
		result += lastBytes - TinkTagSize
	}
	return result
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
	normalEncSize := r.segmentSize + TinkTagSize   // 4096
	firstPlainSize := r.segmentSize - r.headerSize // 4040
	firstEncSize := firstPlainSize + TinkTagSize   // 4056
	isLastSegment := r.currentSegment == r.totalSegments-1

	// Calculate position and max size for this segment
	var offset int64
	var maxSegBytes int
	if r.currentSegment == 0 {
		offset = int64(r.headerSize)
		maxSegBytes = firstEncSize
	} else {
		// Segment N (N≥1): header + firstEnc + (N-1) * normalEnc
		offset = int64(r.headerSize) + int64(firstEncSize) + int64(r.currentSegment-1)*int64(normalEncSize)
		maxSegBytes = normalEncSize
	}

	// Read encrypted segment
	segmentBuf := make([]byte, maxSegBytes)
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

	// NOTE: header[0] = 40 (total size incl. itself). Verified against Tink source + empirical test.
	// Some external docs incorrectly describe this as 39 (content only). See SECURITY.md.
	headerLen := int(headerBuf[0])
	if headerLen != 1+TinkSaltSize+TinkNoncePrefixSize {
		return nil, fmt.Errorf("unexpected header length: %d, expected %d", headerLen, 1+TinkSaltSize+TinkNoncePrefixSize)
	}

	salt := headerBuf[1 : 1+TinkSaltSize]
	noncePrefix := headerBuf[1+TinkSaltSize : 1+TinkSaltSize+TinkNoncePrefixSize]
	headerSize := headerLen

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
